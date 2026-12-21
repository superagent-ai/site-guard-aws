import { randomUUID } from "node:crypto";
import {
  WAFV2Client,
  GetIPSetCommand,
  UpdateIPSetCommand,
  GetRegexPatternSetCommand,
  UpdateRegexPatternSetCommand,
  GetRuleGroupCommand,
  UpdateRuleGroupCommand,
} from "@aws-sdk/client-wafv2";
import { CloudWatchClient, GetMetricStatisticsCommand } from "@aws-sdk/client-cloudwatch";
import { SSMClient, GetParameterCommand, PutParameterCommand } from "@aws-sdk/client-ssm";
import { buildAlbPathRuleBatches, compileWafPlan, fingerprint } from "./waf-rules.mjs";
import { originCheckHash } from "./matcher.mjs";

const SITE_GUARD_VERSION = "0.4.2";
const WAF_MUTATION_DELAY_MS = 1100; // Respect fixed 1 TPS AWS WAF Update* quota

const waf = new WAFV2Client({});
const cw = new CloudWatchClient({});
const ssm = new SSMClient({});

let cachedSiteKey = null;
let cachedSiteKeyAt = 0;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function getSiteKey(forceRefresh = false) {
  if (process.env.SUPERAGENT_SITE_KEY) return process.env.SUPERAGENT_SITE_KEY.trim();
  const paramName = process.env.SITE_KEY_SSM_PARAMETER;
  if (!paramName) throw new Error("Missing SITE_KEY_SSM_PARAMETER or SUPERAGENT_SITE_KEY");
  const now = Date.now();
  if (!forceRefresh && cachedSiteKey && now - cachedSiteKeyAt < 5 * 60_000) return cachedSiteKey;
  const res = await ssm.send(
    new GetParameterCommand({ Name: paramName, WithDecryption: true }),
  );
  const value = res.Parameter?.Value?.trim();
  if (!value) throw new Error(`Empty SSM parameter: ${paramName}`);
  cachedSiteKey = value;
  cachedSiteKeyAt = now;
  return value;
}

/**
 * Load/persist monotonic CloudWatch PassedRequests billing state in SSM so
 * retried polls never double-bill and cold starts never reset the running total.
 */
async function readBillingReport(scope, ruleGroupName, metricPrefix) {
  const stateParam = process.env.BILLING_STATE_SSM_PARAMETER;
  if (!stateParam || !ruleGroupName) return null;

  let state = {
    instanceId: randomUUID(),
    lastMinuteMs: Math.floor((Date.now() - 4 * 60_000) / 60_000) * 60_000,
    totalRequests: 0,
  };
  try {
    const res = await ssm.send(new GetParameterCommand({ Name: stateParam }));
    if (res.Parameter?.Value) {
      const parsed = JSON.parse(res.Parameter.Value);
      if (parsed.instanceId && typeof parsed.totalRequests === "number") {
        state = parsed;
      }
    }
  } catch (err) {
    if (err?.name !== "ParameterNotFound") {
      console.warn("Could not read billing state:", err?.message || err);
    }
  }

  // Query settled window ending 3 minutes ago (CloudWatch WAF metrics settle within ~2-3 min).
  const endMs = Math.floor((Date.now() - 3 * 60_000) / 60_000) * 60_000;
  const startMs = Math.max(state.lastMinuteMs, endMs - 60 * 60_000);
  if (endMs <= startMs) {
    return { instanceId: state.instanceId, requests: state.totalRequests };
  }

  try {
    const region = scope === "CLOUDFRONT" ? "Global" : process.env.AWS_REGION || "us-east-1";
    const dimensions = [
      { Name: "RuleGroup", Value: ruleGroupName },
      { Name: "Region", Value: region },
    ];
    const [passedRes, decoyRes] = await Promise.all([
      cw.send(
        new GetMetricStatisticsCommand({
          Namespace: "AWS/WAFV2",
          MetricName: "PassedRequests",
          Dimensions: dimensions,
          StartTime: new Date(startMs),
          EndTime: new Date(endMs),
          Period: 60,
          Statistics: ["Sum"],
        }),
      ),
      cw.send(
        new GetMetricStatisticsCommand({
          Namespace: "AWS/WAFV2",
          MetricName: "CountedRequests",
          Dimensions: [
            { Name: "Rule", Value: `${metricPrefix}_TagDecoys` },
            { Name: "Region", Value: region },
          ],
          StartTime: new Date(startMs),
          EndTime: new Date(endMs),
          Period: 60,
          Statistics: ["Sum"],
        }),
      ),
    ]);
    const passed = (passedRes.Datapoints ?? []).reduce((sum, dp) => sum + (dp.Sum || 0), 0);
    const decoys = (decoyRes.Datapoints ?? []).reduce((sum, dp) => sum + (dp.Sum || 0), 0);
    const delta = Math.max(0, Math.round(passed - decoys));

    state.lastMinuteMs = endMs;
    state.totalRequests += delta;
    await ssm.send(
      new PutParameterCommand({
        Name: stateParam,
        Type: "String",
        Value: JSON.stringify(state),
        Overwrite: true,
      }),
    );
  } catch (err) {
    console.warn("CloudWatch billing read failed (non-fatal):", err?.message || err);
  }

  return { instanceId: state.instanceId, requests: state.totalRequests };
}

async function withWafRetry(fn, label) {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const mutated = await fn();
      if (mutated) await sleep(WAF_MUTATION_DELAY_MS);
      return mutated;
    } catch (err) {
      const retryable =
        err?.name === "WAFOptimisticLockException" ||
        err?.name === "ThrottlingException" ||
        err?.name === "TooManyRequestsException";
      if (!retryable || attempt === 3) throw err;
      const delay = WAF_MUTATION_DELAY_MS * Math.pow(2, attempt) + Math.floor(Math.random() * 250);
      console.warn(`Retrying ${label} after ${err.name} in ${delay}ms`);
      await sleep(delay);
    }
  }
}

async function reconcileIpSet(scope, id, name, desired) {
  if (!id || !name) return false;
  return await withWafRetry(async () => {
    const current = await waf.send(new GetIPSetCommand({ Scope: scope, Id: id, Name: name }));
    const existing = [...(current.IPSet?.Addresses ?? [])].sort();
    const target = [...desired].sort();
    if (fingerprint(existing) === fingerprint(target)) return false;
    await waf.send(
      new UpdateIPSetCommand({
        Scope: scope,
        Id: id,
        Name: name,
        LockToken: current.LockToken,
        Addresses: target,
        ...(current.IPSet?.Description ? { Description: current.IPSet.Description } : {}),
      }),
    );
    console.log(`Updated IPSet ${name}: ${existing.length} -> ${target.length} entries`);
    return true;
  }, `UpdateIPSet(${name})`);
}

async function reconcileRegexSet(scope, id, name, desiredPatterns) {
  if (!id || !name) return false;
  return await withWafRetry(async () => {
    const current = await waf.send(
      new GetRegexPatternSetCommand({ Scope: scope, Id: id, Name: name }),
    );
    const existing = (current.RegexPatternSet?.RegularExpressionList ?? [])
      .map((r) => r.RegexString)
      .sort();
    const target = [...desiredPatterns].sort();
    if (fingerprint(existing) === fingerprint(target)) return false;
    await waf.send(
      new UpdateRegexPatternSetCommand({
        Scope: scope,
        Id: id,
        Name: name,
        LockToken: current.LockToken,
        RegularExpressionList: target.map((RegexString) => ({ RegexString })),
        ...(current.RegexPatternSet?.Description
          ? { Description: current.RegexPatternSet.Description }
          : {}),
      }),
    );
    console.log(`Updated RegexPatternSet ${name}: ${existing.length} -> ${target.length} patterns`);
    return true;
  }, `UpdateRegexPatternSet(${name})`);
}

async function reconcileRuleGroup(scope, id, name, desiredRules) {
  const desiredFp = fingerprint(desiredRules).slice(0, 16);
  const desiredDescription = `Superagent Site Guard ${desiredFp}`;
  return await withWafRetry(async () => {
    const current = await waf.send(
      new GetRuleGroupCommand({ Scope: scope, Id: id, Name: name }),
    );
    if (current.RuleGroup?.Description === desiredDescription) return false;
    await waf.send(
      new UpdateRuleGroupCommand({
        Scope: scope,
        Id: id,
        Name: name,
        LockToken: current.LockToken,
        Rules: desiredRules,
        VisibilityConfig: current.RuleGroup?.VisibilityConfig,
        Description: desiredDescription,
        ...(current.RuleGroup?.CustomResponseBodies &&
        Object.keys(current.RuleGroup.CustomResponseBodies).length > 0
          ? { CustomResponseBodies: current.RuleGroup.CustomResponseBodies }
          : {}),
      }),
    );
    console.log(`Updated RuleGroup ${name}: ${desiredRules.length} rules (${desiredFp})`);
    return true;
  }, `UpdateRuleGroup(${name})`);
}

function parseJsonEnv(name) {
  const raw = process.env[name];
  return raw ? JSON.parse(raw) : {};
}

/**
 * Reconcile ALB Listener Rules in a reserved priority band [basePriority .. basePriority+19]
 * when running in Regional ALB mode (AWS ALB evaluates Listener Rules before AWS WAF inserts
 * x-amzn-waf-* headers, so ALB decoy routing uses compact path-pattern rules while AWS WAF
 * handles 100% of cookie blocking and native IP Challenge enforcement).
 */
async function reconcileAlbListenerRules({
  listenerArn,
  decoyTargetGroupArn,
  originTargetGroupArn,
  config,
  siteKey,
  passthroughSecret,
  basePriority = 10,
}) {
  if (!listenerArn || !decoyTargetGroupArn || !originTargetGroupArn) return;
  const {
    ElasticLoadBalancingV2Client,
    DescribeRulesCommand,
    CreateRuleCommand,
    ModifyRuleCommand,
    DeleteRuleCommand,
  } = await import("@aws-sdk/client-elastic-load-balancing-v2");
  const elbv2 = new ElasticLoadBalancingV2Client({});

  const maxPriority = basePriority + 19;
  const existingRes = await elbv2.send(new DescribeRulesCommand({ ListenerArn: listenerArn }));
  const managed = new Map();
  for (const rule of existingRes.Rules ?? []) {
    const p = Number(rule.Priority);
    if (Number.isInteger(p) && p >= basePriority && p <= maxPriority) {
      managed.set(p, rule);
    }
  }

  const desired = new Map();
  if (config?.enabled) {
    const originHash = originCheckHash(siteKey);
    // Priority base+0: Decoy Lambda origin passthrough -> Origin TG (prevents loops)
    desired.set(basePriority, {
      conditions: [
        {
          Field: "http-header",
          HttpHeaderConfig: {
            HttpHeaderName: "x-sa-passthrough",
            Values: [passthroughSecret],
          },
        },
      ],
      targetGroupArn: originTargetGroupArn,
    });
    // Priority base+1: Superagent rotation re-probe -> Origin TG
    desired.set(basePriority + 1, {
      conditions: [
        {
          Field: "http-header",
          HttpHeaderConfig: {
            HttpHeaderName: "x-superagent-origin-check",
            Values: [originHash],
          },
        },
      ],
      targetGroupArn: originTargetGroupArn,
    });
    // Priority base+2..: Compact decoy + lure path-pattern batches (<= 5 values/rule) -> Decoy TG
    const batches = buildAlbPathRuleBatches(config);
    batches.forEach((values, idx) => {
      const p = basePriority + 2 + idx;
      if (p <= maxPriority) {
        desired.set(p, {
          conditions: [{ Field: "path-pattern", PathPatternConfig: { Values: values } }],
          targetGroupArn: decoyTargetGroupArn,
        });
      }
    });
  }

  // Delete stale managed rules no longer needed
  for (const [p, rule] of managed) {
    if (!desired.has(p)) {
      await elbv2.send(new DeleteRuleCommand({ RuleArn: rule.RuleArn }));
      console.log(`Deleted stale ALB decoy rule at priority ${p}`);
    }
  }

  // Create or update desired managed rules only on diff
  for (const [p, spec] of desired) {
    const existing = managed.get(p);
    const actions = [{ Type: "forward", TargetGroupArn: spec.targetGroupArn }];
    if (!existing) {
      await elbv2.send(
        new CreateRuleCommand({
          ListenerArn: listenerArn,
          Priority: p,
          Conditions: spec.conditions,
          Actions: actions,
        }),
      );
      console.log(`Created ALB decoy rule at priority ${p}`);
      continue;
    }
    const existingSig = fingerprint({
      c: (existing.Conditions ?? []).map((c) => ({
        f: c.Field,
        p: c.PathPatternConfig?.Values ?? null,
        h: c.HttpHeaderConfig ?? null,
      })),
      tg: existing.Actions?.[0]?.TargetGroupArn ?? existing.Actions?.[0]?.ForwardConfig?.TargetGroups?.[0]?.TargetGroupArn,
    });
    const desiredSig = fingerprint({
      c: spec.conditions.map((c) => ({
        f: c.Field,
        p: c.PathPatternConfig?.Values ?? null,
        h: c.HttpHeaderConfig ?? null,
      })),
      tg: spec.targetGroupArn,
    });
    if (existingSig !== desiredSig) {
      await elbv2.send(
        new ModifyRuleCommand({
          RuleArn: existing.RuleArn,
          Conditions: spec.conditions,
          Actions: actions,
        }),
      );
      console.log(`Updated ALB decoy rule at priority ${p}`);
    }
  }
}

export async function handler() {
  const superagentUrl = (process.env.SUPERAGENT_URL || "https://www.superagent.sh").replace(/\/+$/, "");
  const scope = process.env.WAF_SCOPE || "REGIONAL";
  const ruleGroupId = process.env.WAF_RULE_GROUP_ID;
  const ruleGroupName = process.env.WAF_RULE_GROUP_NAME;
  const regexSetId = process.env.WAF_DECOY_REGEX_SET_ID;
  const regexSetName = process.env.WAF_DECOY_REGEX_SET_NAME;
  const regexSetArn = process.env.WAF_DECOY_REGEX_SET_ARN;
  const markerSecret = process.env.DECOY_MARKER_SECRET;
  const passthroughSecret = process.env.PASSTHROUGH_SECRET;
  const metricPrefix = process.env.WAF_METRIC_PREFIX || "SuperagentSiteGuard";
  const scopeToHostname = process.env.SCOPE_TO_HOSTNAME === "true";
  const botControlEnabled = process.env.BOT_CONTROL_ENABLED === "true";
  const ipSetsMeta = parseJsonEnv("WAF_IP_SETS_JSON");

  if (!ruleGroupId || !ruleGroupName || !markerSecret || !passthroughSecret) {
    throw new Error("Missing required WAF_RULE_GROUP_* or secret environment variables");
  }

  let siteKey = await getSiteKey();
  const billing = await readBillingReport(scope, ruleGroupName, metricPrefix);

  const fetchConfig = async (key) => {
    const headers = {
      Authorization: `Bearer ${key}`,
      "x-site-guard-version": SITE_GUARD_VERSION,
    };
    if (billing) {
      headers["x-site-guard-instance"] = billing.instanceId;
      headers["x-site-guard-requests"] = String(billing.requests);
    }
    return await fetch(`${superagentUrl}/api/site-guard/v1/config`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    });
  };

  let res = await fetchConfig(siteKey);
  if (res.status === 401 && !process.env.SUPERAGENT_SITE_KEY) {
    // Key may have been rotated in SSM Parameter Store; force-refresh once before failing open.
    const refreshed = await getSiteKey(true);
    if (refreshed !== siteKey) {
      siteKey = refreshed;
      res = await fetchConfig(siteKey);
    }
  }

  if (res.status === 401) {
    console.warn("Site key rejected (401); clearing WAF Rule Group and ALB decoy rules to fail open.");
    await reconcileRuleGroup(scope, ruleGroupId, ruleGroupName, []);
    await reconcileAlbListenerRules({
      listenerArn: process.env.ALB_LISTENER_ARN,
      decoyTargetGroupArn: process.env.ALB_DECOY_TG_ARN,
      originTargetGroupArn: process.env.ALB_ORIGIN_TG_ARN,
      config: { enabled: false },
      siteKey,
      passthroughSecret,
      basePriority: Number(process.env.ALB_RULE_BASE_PRIORITY || 10),
    });
    return { status: "revoked" };
  }
  if (!res.ok) {
    // Fail-open on transient Superagent outage: keep last known WAF rules intact.
    console.error(`Config fetch returned ${res.status}; retaining existing WAF rules.`);
    return { status: "deferred", httpStatus: res.status };
  }

  const config = await res.json();
  const ipSetArns = {
    allowlistV4: ipSetsMeta.allowlistV4?.arn,
    allowlistV6: ipSetsMeta.allowlistV6?.arn,
    unblockedV4: ipSetsMeta.unblockedV4?.arn,
    unblockedV6: ipSetsMeta.unblockedV6?.arn,
    blockedV4: ipSetsMeta.blockedV4?.arn,
    blockedV6: ipSetsMeta.blockedV6?.arn,
    escalatedV4: ipSetsMeta.escalatedV4?.arn,
    escalatedV6: ipSetsMeta.escalatedV6?.arn,
  };

  const plan = compileWafPlan({
    config,
    siteKey,
    markerSecret,
    passthroughSecret,
    ipSetArns,
    decoyRegexSetArn: regexSetArn,
    scope,
    scopeToHostname,
    botControlEnabled,
    metricPrefix,
  });

  // Update RegexPatternSet and IP sets BEFORE updating RuleGroup rules so references stay valid.
  await reconcileRegexSet(scope, regexSetId, regexSetName, plan.decoyRegexPatterns);

  const ipReconciles = [
    ["allowlistV4", plan.ipSets.allowlist.ipv4],
    ["allowlistV6", plan.ipSets.allowlist.ipv6],
    ["unblockedV4", plan.ipSets.unblocked.ipv4],
    ["unblockedV6", plan.ipSets.unblocked.ipv6],
    ["blockedV4", plan.ipSets.blocked.ipv4],
    ["blockedV6", plan.ipSets.blocked.ipv6],
    ["escalatedV4", plan.ipSets.escalated.ipv4],
    ["escalatedV6", plan.ipSets.escalated.ipv6],
  ];
  for (const [key, addresses] of ipReconciles) {
    const meta = ipSetsMeta[key];
    if (meta?.id && meta?.name) {
      await reconcileIpSet(scope, meta.id, meta.name, addresses);
    }
  }

  await reconcileRuleGroup(scope, ruleGroupId, ruleGroupName, plan.rules);

  if (scope === "REGIONAL") {
    await reconcileAlbListenerRules({
      listenerArn: process.env.ALB_LISTENER_ARN,
      decoyTargetGroupArn: process.env.ALB_DECOY_TG_ARN,
      originTargetGroupArn: process.env.ALB_ORIGIN_TG_ARN,
      config,
      siteKey,
      passthroughSecret,
      basePriority: Number(process.env.ALB_RULE_BASE_PRIORITY || 10),
    });
  }

  return {
    status: "ok",
    enabled: Boolean(config.enabled),
    mode: config.mode,
    ruleCount: plan.rules.length,
    decoyCount: (config.decoys ?? []).length,
    blockedCount: plan.ipSets.blocked.ipv4.length + plan.ipSets.blocked.ipv6.length,
    escalatedCount: plan.ipSets.escalated.ipv4.length + plan.ipSets.escalated.ipv6.length,
  };
}
