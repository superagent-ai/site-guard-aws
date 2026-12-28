import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { originCheckHash } from "./matcher.mjs";

export const MAX_WAF_IP_SET_SIZE = 10000;
export const MAX_REGEX_PATTERNS_PER_SET = 10;
// AWS WAFv2 enforces a hard 200-char limit per regex inside a RegexPatternSet (up to 10 patterns).
export const MAX_REGEX_PATTERN_LENGTH = 195;

/**
 * Escape a literal string for AWS WAF (Rust regex syntax).
 */
function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Normalize and split a list of IPs/CIDRs into AWS WAF-valid IPv4 and IPv6 CIDR lists.
 * AWS WAFv2 rejects /0 and requires explicit CIDR prefixes.
 */
export function splitIpSets(entries) {
  const ipv4 = new Set();
  const ipv6 = new Set();
  for (const raw of entries ?? []) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const slash = trimmed.indexOf("/");
    const addr = slash === -1 ? trimmed : trimmed.slice(0, slash);
    const prefixRaw = slash === -1 ? null : Number(trimmed.slice(slash + 1));
    const version = isIP(addr);
    if (version === 4) {
      const prefix = prefixRaw === null ? 32 : prefixRaw;
      if (!Number.isInteger(prefix) || (prefix !== 8 && (prefix < 16 || prefix > 32))) {
        continue;
      }
      ipv4.add(`${addr}/${prefix}`);
    } else if (version === 6) {
      const prefix = prefixRaw === null ? 128 : prefixRaw;
      if (![24, 32, 48, 56, 64, 128].includes(prefix)) {
        continue;
      }
      ipv6.add(`${addr}/${prefix}`);
    }
  }
  return {
    ipv4: [...ipv4].sort().slice(0, MAX_WAF_IP_SET_SIZE),
    ipv6: [...ipv6].sort().slice(0, MAX_WAF_IP_SET_SIZE),
  };
}

/**
 * Pack regular (non-tokenOnly) decoy paths into compact AWS WAF RegexPatternSet
 * expressions (<= 10 patterns, <= 500 chars each).
 *
 * Evaluated after URL_DECODE + NORMALIZE_PATH_WIN + LOWERCASE on URIPath, so
 * matching `^(?:<paths>)(?:$|/|;|\.)` catches exact decoys, prefix decoys, and
 * evasion variants (extra slashes, encoded dots, matrix params, trailing dots)
 * while avoiding false positives on unrelated paths like `/environment`.
 */
export function buildDecoyRegexPatterns(decoys) {
  const bases = [
    ...new Set(
      (decoys ?? [])
        .filter((d) => !d.tokenOnly && typeof d.path === "string" && d.path.length > 0)
        .map((d) => d.path.toLowerCase().replace(/\/+$/, ""))
        .filter(Boolean),
    ),
  ].sort();

  if (bases.length === 0) return [];

  const prefix = "^(?:";
  const suffix = ")(?:$|/|;|\\.)";
  const maxInner = MAX_REGEX_PATTERN_LENGTH - prefix.length - suffix.length;

  const patterns = [];
  let current = "";
  for (const base of bases) {
    const escaped = escapeRegex(base);
    const next = current ? `${current}|${escaped}` : escaped;
    if (next.length > maxInner) {
      if (current) patterns.push(`${prefix}${current}${suffix}`);
      current = escaped;
    } else {
      current = next;
    }
  }
  if (current) patterns.push(`${prefix}${current}${suffix}`);
  return patterns.slice(0, MAX_REGEX_PATTERNS_PER_SET);
}

/**
 * Group active decoy paths + optional /robots.txt & /llms.txt into compact ALB
 * Listener Rule path-pattern batches (AWS ALB allows max 5 path-pattern values
 * per listener rule, supporting `*` wildcards).
 *
 * Collapses shared prefixes like `/.env*` and `/.git/*` so all ~31 decoys plus
 * lures fit comfortably in 4-6 rules inside a reserved priority band.
 */
export function buildAlbPathRuleBatches(config) {
  if (!config?.enabled) return [];
  const patterns = new Set();
  for (const decoy of config.decoys ?? []) {
    if (decoy.tokenOnly || typeof decoy.path !== "string" || !decoy.path) continue;
    const p = decoy.path.replace(/\/+$/, "");
    if (p.startsWith("/.env")) {
      patterns.add("/.env*");
    } else if (p.startsWith("/.git/")) {
      patterns.add("/.git/*");
    } else if (p.startsWith("/.well-known/")) {
      patterns.add("/.well-known/*");
    } else if (p.startsWith("/swagger")) {
      patterns.add("/swagger*");
    } else if (p.startsWith("/actuator/")) {
      patterns.add("/actuator/*");
    } else if (decoy.match === "prefix") {
      patterns.add(`${p}*`);
    } else {
      patterns.add(`${p}*`);
    }
  }
  if (config.robots) patterns.add("/robots.txt");
  if (config.agent_lures?.llms || config.agent_lures?.llms_file) {
    patterns.add("/llms.txt");
  }
  const sorted = [...patterns].sort();
  const batches = [];
  for (let i = 0; i < sorted.length; i += 5) {
    batches.push(sorted.slice(i, i + 5));
  }
  return batches;
}

function andOf(statements) {
  const filtered = statements.filter(Boolean);
  if (filtered.length === 0) return null;
  if (filtered.length === 1) return filtered[0];
  return { AndStatement: { Statements: filtered } };
}

function orOf(statements) {
  const filtered = statements.filter(Boolean);
  if (filtered.length === 0) return null;
  if (filtered.length === 1) return filtered[0];
  return { OrStatement: { Statements: filtered } };
}

function ipSetUnion(v4Arn, v4List, v6Arn, v6List) {
  const stmts = [];
  if (v4Arn && v4List.length > 0) {
    stmts.push({ IPSetReferenceStatement: { ARN: v4Arn } });
  }
  if (v6Arn && v6List.length > 0) {
    stmts.push({ IPSetReferenceStatement: { ARN: v6Arn } });
  }
  return orOf(stmts);
}

function singleHeaderByteMatch(headerName, constraint, value, transform = "NONE") {
  return {
    ByteMatchStatement: {
      SearchString: Buffer.from(value, "utf8"),
      FieldToMatch: { SingleHeader: { Name: headerName.toLowerCase() } },
      TextTransformations: [{ Priority: 0, Type: transform }],
      PositionalConstraint: constraint,
    },
  };
}

/**
 * Compile Site Guard config into the AWS WAFv2 Rule Group rules, RegexPatternSet
 * patterns, and IPv4/IPv6 IP sets.
 */
export function compileWafPlan({
  config,
  siteKey,
  markerSecret,
  passthroughSecret,
  ipSetArns,
  decoyRegexSetArn,
  scope = "REGIONAL",
  scopeToHostname = false,
  botControlEnabled = false,
  metricPrefix = "SuperagentSiteGuard",
}) {
  const allowlist = splitIpSets(config.allowlist);
  const unblocked = splitIpSets(config.unblocked);
  const escalatedSet = new Set(config.escalated ?? []);
  const plainBlocked = (config.blocked ?? []).filter((ip) => !escalatedSet.has(ip));
  const blocked = splitIpSets(plainBlocked);
  const escalated = splitIpSets(config.escalated);
  const decoyRegexPatterns = config.enabled ? buildDecoyRegexPatterns(config.decoys) : [];

  const rules = [];
  if (!config.enabled) {
    return {
      rules,
      decoyRegexPatterns,
      ipSets: {
        allowlist,
        unblocked,
        blocked: { ipv4: [], ipv6: [] },
        escalated: { ipv4: [], ipv6: [] },
      },
    };
  }

  const originHash = originCheckHash(siteKey);

  // Priority 0: Block any external client attempting to spoof x-amzn-waf-sa-decoy.
  rules.push({
    Name: "sa_strip_spoof",
    Priority: 0,
    Statement: {
      SizeConstraintStatement: {
        FieldToMatch: { SingleHeader: { Name: "x-amzn-waf-sa-decoy" } },
        ComparisonOperator: "GT",
        Size: 0,
        TextTransformations: [{ Priority: 0, Type: "NONE" }],
      },
    },
    Action: { Block: {} },
    VisibilityConfig: {
      SampledRequestsEnabled: true,
      CloudWatchMetricsEnabled: true,
      MetricName: `${metricPrefix}_StripSpoof`,
    },
  });

  // Priority 1: Label sanctioned traffic (allowlist, scanner secret, optional verified bots).
  // Uses Count + RuleLabel (never Allow) so customer WAF rules further down still execute.
  const sanctionedBranches = [];
  if (config.scanner_secret) {
    sanctionedBranches.push(
      singleHeaderByteMatch("x-superagent-scanner", "CONTAINS", config.scanner_secret),
    );
  }
  const allowIpStmt = ipSetUnion(
    ipSetArns.allowlistV4,
    allowlist.ipv4,
    ipSetArns.allowlistV6,
    allowlist.ipv6,
  );
  if (allowIpStmt) sanctionedBranches.push(allowIpStmt);
  if (botControlEnabled) {
    sanctionedBranches.push({
      LabelMatchStatement: {
        Scope: "LABEL",
        Key: "awswaf:managed:aws:bot-control:bot:verified",
      },
    });
  }
  const sanctionedStmt = orOf(sanctionedBranches);
  if (sanctionedStmt) {
    rules.push({
      Name: "sa_sanctioned",
      Priority: 1,
      Statement: sanctionedStmt,
      Action: { Count: {} },
      RuleLabels: [{ Name: "sa:sanctioned" }],
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: `${metricPrefix}_Sanctioned`,
      },
    });
  }

  const notSanctioned = sanctionedStmt
    ? { NotStatement: { Statement: { LabelMatchStatement: { Scope: "LABEL", Key: "sa:sanctioned" } } } }
    : null;

  if (config.mode === "enforce") {
    // Priority 2: Instant 403 block for tripped browsers carrying sa_trip=blk*
    const unblockedStmt = ipSetUnion(
      ipSetArns.unblockedV4,
      unblocked.ipv4,
      ipSetArns.unblockedV6,
      unblocked.ipv6,
    );
    const cookieMatch = {
      ByteMatchStatement: {
        SearchString: Buffer.from("blk", "utf8"),
        FieldToMatch: {
          Cookies: {
            MatchPattern: { IncludedCookies: ["sa_trip"] },
            MatchScope: "VALUE",
            OversizeHandling: "CONTINUE",
          },
        },
        TextTransformations: [{ Priority: 0, Type: "NONE" }],
        PositionalConstraint: "STARTS_WITH",
      },
    };
    const hostMatch =
      scopeToHostname && config.hostname
        ? singleHeaderByteMatch("host", "EXACTLY", config.hostname.toLowerCase(), "LOWERCASE")
        : null;

    rules.push({
      Name: "sa_block_cookie",
      Priority: 2,
      Statement: andOf([
        notSanctioned,
        unblockedStmt ? { NotStatement: { Statement: unblockedStmt } } : null,
        hostMatch,
        cookieMatch,
      ]),
      Action: { Block: {} },
      RuleLabels: [{ Name: "sa:blocked_cookie" }],
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: `${metricPrefix}_BlockCookie`,
      },
    });

    // Priority 3: Escalated IPs (login attempt, leaked token, evasion, repeat trip) -> 15m Challenge
    const escalatedStmt = ipSetUnion(
      ipSetArns.escalatedV4,
      escalated.ipv4,
      ipSetArns.escalatedV6,
      escalated.ipv6,
    );
    if (escalatedStmt) {
      rules.push({
        Name: "sa_challenge_escalated",
        Priority: 3,
        Statement: andOf([notSanctioned, hostMatch, escalatedStmt]),
        Action: { Challenge: {} },
        ChallengeConfig: { ImmunityTimeProperty: { ImmunityTime: 900 } },
        RuleLabels: [{ Name: "sa:challenged_escalated" }],
        VisibilityConfig: {
          SampledRequestsEnabled: true,
          CloudWatchMetricsEnabled: true,
          MetricName: `${metricPrefix}_ChallengeEscalated`,
        },
      });
    }

    // Priority 4: Plain-probe listed IPs -> 1h Challenge (shared-IP safe)
    const blockedStmt = ipSetUnion(
      ipSetArns.blockedV4,
      blocked.ipv4,
      ipSetArns.blockedV6,
      blocked.ipv6,
    );
    if (blockedStmt) {
      rules.push({
        Name: "sa_challenge_blocked",
        Priority: 4,
        Statement: andOf([notSanctioned, hostMatch, blockedStmt]),
        Action: { Challenge: {} },
        ChallengeConfig: { ImmunityTimeProperty: { ImmunityTime: 3600 } },
        RuleLabels: [{ Name: "sa:challenged_blocked" }],
        VisibilityConfig: {
          SampledRequestsEnabled: true,
          CloudWatchMetricsEnabled: true,
          MetricName: `${metricPrefix}_ChallengeBlocked`,
        },
      });
    }
  }

  const notOriginCheck = {
    NotStatement: {
      Statement: singleHeaderByteMatch("x-superagent-origin-check", "EXACTLY", originHash),
    },
  };
  const notPassthrough = {
    NotStatement: {
      Statement: singleHeaderByteMatch("x-sa-passthrough", "EXACTLY", passthroughSecret),
    },
  };
  const tagHostMatch =
    scopeToHostname && config.hostname
      ? singleHeaderByteMatch("host", "EXACTLY", config.hostname.toLowerCase(), "LOWERCASE")
      : null;

  // Priority 5: Tag active decoy paths (with native evasion normalization)
  if (decoyRegexPatterns.length > 0 && decoyRegexSetArn) {
    // On Regional ALB in enforce mode, ALB path-pattern rules evaluate raw URI paths
    // before WAF inserts headers. Catch disguised evasion variants (e.g. //%2eenv)
    // directly in WAF: normalized path matches decoys, raw lowercased path does not.
    if (scope === "REGIONAL" && config.mode === "enforce") {
      rules.push({
        Name: "sa_block_evasion",
        Priority: 5,
        Statement: andOf([
          notSanctioned,
          notOriginCheck,
          notPassthrough,
          tagHostMatch,
          {
            RegexPatternSetReferenceStatement: {
              ARN: decoyRegexSetArn,
              FieldToMatch: { UriPath: {} },
              TextTransformations: [
                { Priority: 0, Type: "URL_DECODE" },
                { Priority: 1, Type: "NORMALIZE_PATH_WIN" },
                { Priority: 2, Type: "LOWERCASE" },
              ],
            },
          },
          {
            NotStatement: {
              Statement: {
                RegexPatternSetReferenceStatement: {
                  ARN: decoyRegexSetArn,
                  FieldToMatch: { UriPath: {} },
                  TextTransformations: [{ Priority: 0, Type: "LOWERCASE" }],
                },
              },
            },
          },
        ]),
        Action: {
          Block: {
            CustomResponse: {
              ResponseCode: 403,
              ResponseHeaders: [
                { Name: "Cache-Control", Value: "no-store" },
                {
                  Name: "Set-Cookie",
                  Value: "sa_trip=blk; Max-Age=3600; Path=/; HttpOnly; SameSite=Lax",
                },
              ],
            },
          },
        },
        RuleLabels: [{ Name: "sa:evasion_blocked" }],
        VisibilityConfig: {
          SampledRequestsEnabled: true,
          CloudWatchMetricsEnabled: true,
          MetricName: `${metricPrefix}_BlockEvasion`,
        },
      });
    }

    rules.push({
      Name: "sa_tag_decoys",
      Priority: 6,
      Statement: andOf([
        notOriginCheck,
        notPassthrough,
        tagHostMatch,
        {
          RegexPatternSetReferenceStatement: {
            ARN: decoyRegexSetArn,
            FieldToMatch: { UriPath: {} },
            TextTransformations: [
              { Priority: 0, Type: "URL_DECODE" },
              { Priority: 1, Type: "NORMALIZE_PATH_WIN" },
              { Priority: 2, Type: "LOWERCASE" },
            ],
          },
        },
      ]),
      Action: {
        Count: {
          CustomRequestHandling: {
            InsertHeaders: [{ Name: "sa-decoy", Value: markerSecret }],
          },
        },
      },
      RuleLabels: [{ Name: "sa:decoy" }],
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: `${metricPrefix}_TagDecoys`,
      },
    });
  }

  // Priority 7: Tag tokenOnly decoys only when Authorization contains int_
  const tokenOnlyDecoys = (config.decoys ?? []).filter((d) => d.tokenOnly && d.path);
  if (tokenOnlyDecoys.length > 0) {
    const tokenPaths = orOf(
      tokenOnlyDecoys.map((d) => ({
        ByteMatchStatement: {
          SearchString: Buffer.from(d.path.toLowerCase().replace(/\/+$/, ""), "utf8"),
          FieldToMatch: { UriPath: {} },
          TextTransformations: [{ Priority: 0, Type: "LOWERCASE" }],
          PositionalConstraint: "STARTS_WITH",
        },
      })),
    );
    rules.push({
      Name: "sa_tag_token_only",
      Priority: 7,
      Statement: andOf([
        notOriginCheck,
        notPassthrough,
        tagHostMatch,
        singleHeaderByteMatch("authorization", "CONTAINS", "int_"),
        tokenPaths,
      ]),
      Action: {
        Count: {
          CustomRequestHandling: {
            InsertHeaders: [{ Name: "sa-decoy", Value: markerSecret }],
          },
        },
      },
      RuleLabels: [{ Name: "sa:decoy" }],
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: `${metricPrefix}_TagTokenOnly`,
      },
    });
  }

  // Priority 8: Tag /robots.txt and /llms.txt when lures are enabled
  const lurePaths = [];
  if (config.robots) lurePaths.push("/robots.txt");
  if (config.agent_lures) lurePaths.push("/llms.txt");
  if (lurePaths.length > 0) {
    const lureMatch = orOf(
      lurePaths.map((p) => ({
        ByteMatchStatement: {
          SearchString: Buffer.from(p, "utf8"),
          FieldToMatch: { UriPath: {} },
          TextTransformations: [{ Priority: 0, Type: "LOWERCASE" }],
          PositionalConstraint: "EXACTLY",
        },
      })),
    );
    rules.push({
      Name: "sa_tag_lures",
      Priority: 8,
      Statement: andOf([notOriginCheck, notPassthrough, tagHostMatch, lureMatch]),
      Action: {
        Count: {
          CustomRequestHandling: {
            InsertHeaders: [{ Name: "sa-decoy", Value: markerSecret }],
          },
        },
      },
      RuleLabels: [{ Name: "sa:lure" }],
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: `${metricPrefix}_TagLures`,
      },
    });
  }

  return {
    rules,
    decoyRegexPatterns,
    ipSets: { allowlist, unblocked, blocked, escalated },
  };
}

/**
 * Stable SHA-256 fingerprint of a JSON-serializable object (handling Uint8Array/Buffer).
 */
export function fingerprint(value) {
  const normalized = JSON.stringify(value, (_k, v) => {
    if (v instanceof Uint8Array || Buffer.isBuffer(v)) {
      return Buffer.from(v).toString("base64");
    }
    return v;
  });
  return createHash("sha256").update(normalized).digest("hex");
}
