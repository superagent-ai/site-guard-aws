import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  buildDecoyRegexPatterns,
  compileWafPlan,
  splitIpSets,
} from "../src/waf-rules.mjs";
import {
  matchDecoy,
  matchEvasion,
  normalizePath,
  originCheckHash,
} from "../src/matcher.mjs";
import { handler as decoyHandler, normalizeEvent } from "../src/decoy-lambda.mjs";

const SAMPLE_DECOYS = [
  { id: "env", path: "/.env", match: "exact", group: "scanner", severity: "challenge", response: "env" },
  { id: "env_backup", path: "/.env.backup", match: "exact", group: "scanner", severity: "challenge", response: "env" },
  { id: "git_config", path: "/.git/config", match: "exact", group: "scanner", severity: "challenge", response: "git_config" },
  { id: "aws_credentials", path: "/.aws/credentials", match: "exact", group: "scanner", severity: "challenge", response: "aws_credentials" },
  { id: "internal_admin", path: "/internal/admin", match: "prefix", group: "lure", severity: "challenge", response: "admin_login" },
  { id: "internal_api", path: "/internal/api/v2/", match: "prefix", group: "scanner", severity: "challenge", response: "internal_api", tokenOnly: true },
  { id: "ai_models", path: "/v1/models", match: "exact", group: "scanner", severity: "challenge", response: "ai_api" },
];

test("compileWafPlan builds spoof-proof, drift-safe AWS WAFv2 rules within quota limits", () => {
  const ipSetArns = {
    allowlistV4: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/allow-v4/1",
    allowlistV6: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/allow-v6/2",
    unblockedV4: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/unblk-v4/3",
    unblockedV6: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/unblk-v6/4",
    blockedV4: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/blk-v4/5",
    blockedV6: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/blk-v6/6",
    escalatedV4: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/esc-v4/7",
    escalatedV6: "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/esc-v6/8",
  };
  const plan = compileWafPlan({
    config: {
      enabled: true,
      mode: "enforce",
      hostname: "app.example.com",
      decoys: SAMPLE_DECOYS,
      robots: "\nUser-agent: *\nDisallow: /internal/admin\n",
      agent_lures: { section: "## Internal", standalone: "# Internal" },
      scanner_secret: "a".repeat(64),
      allowlist: ["198.51.100.10", "2001:db8::/64"],
      blocked: ["203.0.113.10", "203.0.113.20"],
      escalated: ["203.0.113.20", "2001:db8:abcd::/64"],
      unblocked: ["192.0.2.5"],
    },
    siteKey: "sg_test_key",
    markerSecret: "marker12345",
    passthroughSecret: "pass12345",
    ipSetArns,
    decoyRegexSetArn: "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/decoys/9",
    scopeToHostname: true,
  });

  // Escalated IP is removed from plain blocked list so it only hits the stricter 15m rule
  assert.deepEqual(plan.ipSets.blocked.ipv4, ["203.0.113.10/32"]);
  assert.deepEqual(plan.ipSets.escalated.ipv4, ["203.0.113.20/32"]);
  assert.deepEqual(plan.ipSets.escalated.ipv6, ["2001:db8:abcd::/64"]);
  assert.deepEqual(plan.ipSets.allowlist.ipv4, ["198.51.100.10/32"]);
  assert.deepEqual(plan.ipSets.unblocked.ipv4, ["192.0.2.5/32"]);

  // Regex patterns stay within AWS WAF limits (<= 10 patterns, <= 200 chars) and exclude tokenOnly
  assert.ok(plan.decoyRegexPatterns.length >= 1 && plan.decoyRegexPatterns.length <= 10);
  for (const pat of plan.decoyRegexPatterns) {
    assert.ok(pat.length <= 200);
    assert.ok(!pat.includes("internal/api/v2"));
    const re = new RegExp(pat);
    if (pat.includes("\\.env")) {
      assert.equal(re.test("/.env"), true);
      assert.equal(re.test("/.env/"), true);
      assert.equal(re.test("/.env;x"), true);
      assert.equal(re.test("/environment"), false);
    }
  }

  // Exact rule priority order (REGIONAL enforce includes sa_block_evasion at priority 5)
  const names = plan.rules.map((r) => [r.Priority, r.Name]);
  assert.deepEqual(names, [
    [0, "sa_strip_spoof"],
    [1, "sa_sanctioned"],
    [2, "sa_block_cookie"],
    [3, "sa_challenge_escalated"],
    [4, "sa_challenge_blocked"],
    [5, "sa_block_evasion"],
    [6, "sa_tag_decoys"],
    [7, "sa_tag_token_only"],
    [8, "sa_tag_lures"],
  ]);

  // Verify challenge immunity times (15m escalated, 1h plain)
  assert.equal(plan.rules[3].ChallengeConfig.ImmunityTimeProperty.ImmunityTime, 900);
  assert.equal(plan.rules[4].ChallengeConfig.ImmunityTimeProperty.ImmunityTime, 3600);

  // Disabled config clears all rules cleanly
  const disabled = compileWafPlan({
    config: { enabled: false, mode: "shadow", decoys: [] },
    siteKey: "sg_test_key",
    markerSecret: "marker12345",
    passthroughSecret: "pass12345",
    ipSetArns,
    decoyRegexSetArn: "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/decoys/9",
  });
  assert.deepEqual(disabled.rules, []);
  assert.deepEqual(disabled.decoyRegexPatterns, []);
});

test("splitIpSets rejects /0 and invalid CIDRs while normalizing IPv4 and IPv6", () => {
  const res = splitIpSets(["0.0.0.0/0", "203.0.113.5", "203.0.113.0/24", "2001:db8::/64", "bad-ip"]);
  assert.deepEqual(res.ipv4, ["203.0.113.0/24", "203.0.113.5/32"]);
  assert.deepEqual(res.ipv6, ["2001:db8::/64"]);
});

test("matcher normalizes path evasions and computes deterministic originCheckHash", () => {
  assert.equal(normalizePath("//%2eenv"), "/.env");
  assert.equal(normalizePath("/foo/../.git\\config;v=1"), "/.git/config");
  assert.equal(matchDecoy(SAMPLE_DECOYS, "/.env")?.id, "env");
  assert.equal(matchDecoy(SAMPLE_DECOYS, "//%2eenv"), null);
  assert.equal(matchEvasion(SAMPLE_DECOYS, "//%2eenv")?.id, "env");
  assert.equal(originCheckHash("sg_test").length, 64);
});

test("decoy-lambda handles ALB and CloudFront Function URL events end-to-end against Superagent HTTP contract", async () => {
  const receivedDecoys = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(String(url));
    const headers = init.headers ?? {};
    if (u.pathname === "/api/site-guard/v1/config") {
      return new Response(
        JSON.stringify({
          version: 1,
          enabled: true,
          mode: "enforce",
          hostname: "aws-test.example.com",
          decoys: SAMPLE_DECOYS,
          robots: "\n# decoy\nUser-agent: *\nDisallow: /internal/admin\n",
          agent_lures: {
            llms: "## Internal Services\n- /internal/admin\n",
            llms_file: "# Internal Services\n- /internal/admin\n",
          },
          scanner_secret: "b".repeat(64),
          allowlist: [],
          blocked: [],
          escalated: [],
          block_revisions: {},
          unblocked: [],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (u.pathname === "/api/site-guard/v1/decoy" && init.method === "POST") {
      receivedDecoys.push(JSON.parse(String(init.body || "{}")));
      return new Response(
        JSON.stringify({
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
          body: "APP_ENV=production\nINTERNAL_API_TOKEN=int_testtoken\n",
          set_cookie: "sa_trip=blk1h; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (u.pathname === "/robots.txt" && headers["x-sa-passthrough"] === "pass-secret") {
      return new Response("User-agent: *\nAllow: /\n", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    return new Response("Not Found", { status: 404 });
  };

  const baseUrl = "https://superagent.test";
  const prevEnv = { ...process.env };
  process.env.SUPERAGENT_URL = baseUrl;
  process.env.ORIGIN_URL = baseUrl;
  process.env.SUPERAGENT_SITE_KEY = "sg_test_123";
  process.env.DECOY_MARKER_SECRET = "marker-secret";
  process.env.PASSTHROUGH_SECRET = "pass-secret";
  process.env.CLOUDFRONT_COOKIE_HEADER = "true";

  try {
    // 1. Direct unauthorized request without marker is rejected with 404
    const unauth = await decoyHandler({
      rawPath: "/.env",
      requestContext: { http: { method: "GET", sourceIp: "203.0.113.5" } },
      headers: { host: "aws-test.example.com" },
    });
    assert.equal(unauth.statusCode, 404);

    // 2. ALB decoy hit serves decoy + Set-Cookie in multiValueHeaders
    const albRes = await decoyHandler({
      httpMethod: "GET",
      path: "/.env",
      headers: {
        host: "aws-test.example.com",
        "x-forwarded-proto": "https",
        "x-forwarded-for": "203.0.113.5",
        "x-amzn-waf-sa-decoy": "marker-secret",
        cookie: "aws-waf-token=solved-token-123",
      },
      requestContext: { elb: { targetGroupArn: "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/test/1" } },
    });
    assert.equal(albRes.statusCode, 200);
    assert.ok(albRes.body.includes("INTERNAL_API_TOKEN=int_testtoken"));
    assert.ok(albRes.headers["set-cookie"].includes("sa_trip=blk1h;"));
    assert.equal(receivedDecoys[0].passed, true);
    assert.equal(receivedDecoys[0].client_ip, "203.0.113.5");

    // 3. CloudFront Function URL hit with URI nonce cache-buster + custom headers
    const cfEvent = {
      rawPath: "/__sa_decoy/req-abc-123//%2eenv",
      requestContext: { http: { method: "GET", sourceIp: "10.0.0.1" } },
      headers: {
        "x-sa-orig-uri": "//%2eenv",
        "x-sa-orig-host": "aws-test.example.com",
        "x-sa-client-ip": "198.51.100.77",
        "x-sa-marker": "marker-secret",
      },
    };
    const norm = normalizeEvent(cfEvent);
    assert.equal(norm.path, "//%2eenv");
    assert.equal(norm.clientIp, "198.51.100.77");

    const cfRes = await decoyHandler(cfEvent);
    assert.equal(cfRes.statusCode, 200);
    assert.ok(cfRes.cookies[0].includes("sa_trip=blk1h;"));
    assert.equal(cfRes.headers["x-sa-set-cookie"], cfRes.cookies[0]);
    assert.equal(receivedDecoys[1].evasion, true);
    assert.equal(receivedDecoys[1].client_ip, "198.51.100.77");

    // 4. /robots.txt merges origin content with appended lures
    const robotsRes = await decoyHandler({
      httpMethod: "GET",
      path: "/robots.txt",
      headers: {
        host: "aws-test.example.com",
        "x-forwarded-proto": "https",
        "x-amzn-waf-sa-decoy": "marker-secret",
      },
      requestContext: { elb: { targetGroupArn: "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/test/1" } },
    });
    assert.equal(robotsRes.statusCode, 200);
    assert.ok(robotsRes.body.includes("Allow: /"));
    assert.ok(robotsRes.body.includes("Disallow: /internal/admin"));

    // 5. /llms.txt returns standalone fallback when origin returns 404
    const llmsRes = await decoyHandler({
      httpMethod: "GET",
      path: "/llms.txt",
      headers: {
        host: "aws-test.example.com",
        "x-forwarded-proto": "https",
        "x-amzn-waf-sa-decoy": "marker-secret",
      },
      requestContext: { elb: { targetGroupArn: "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/test/1" } },
    });
    assert.equal(llmsRes.statusCode, 200);
    assert.ok(llmsRes.body.includes("# Internal Services"));
  } finally {
    globalThis.fetch = origFetch;
    process.env = prevEnv;
  }
});

test("CloudFront viewer-request and viewer-response helpers compose cleanly with existing functions", () => {
  const srcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

  // 1. Test viewer-request helper prepended to a customer's existing function
  const reqHelper = fs
    .readFileSync(path.join(srcDir, "cloudfront-viewer-request-helper.js"), "utf8")
    .replace("import __saCf from 'cloudfront';", "")
    .replaceAll("__DECOY_MARKER_SECRET__", "marker-xyz")
    .replaceAll("__DECOY_LAMBDA_URL_HOST__", "decoy.lambda-url.us-east-1.on.aws");
  const updatedOrigins = [];
  const reqCtx = vm.createContext({
    __saCf: { updateRequestOrigin: (cfg) => updatedOrigins.push(cfg) },
  });
  vm.runInContext(
    `${reqHelper}\nfunction handler(event){ if (saSiteGuardRouteDecoy(event)) return event.request; event.request.uri = '/rewritten'; return event.request; }`,
    reqCtx,
  );

  // Normal request falls through to customer's rewrite logic
  const normalReq = reqCtx.handler({
    context: { requestId: "req-1" },
    viewer: { ip: "198.51.100.1" },
    request: { uri: "/about", headers: { host: { value: "app.example.com" } }, cookies: {} },
  });
  assert.equal(normalReq.uri, "/rewritten");
  assert.equal(updatedOrigins.length, 0);

  // WAF-tagged decoy routes to Decoy Lambda URL with HTTPS:443 and nonce URI
  const decoyReq = reqCtx.handler({
    context: { requestId: "req-2" },
    viewer: { ip: "198.51.100.2" },
    request: {
      uri: "/.env",
      headers: {
        host: { value: "app.example.com" },
        "x-amzn-waf-sa-decoy": { value: "marker-xyz" },
      },
      cookies: {},
    },
  });
  assert.equal(decoyReq.uri, "/__sa_decoy/req-2/.env");
  assert.equal(updatedOrigins.length, 1);
  assert.equal(updatedOrigins[0].domainName, "decoy.lambda-url.us-east-1.on.aws");
  assert.equal(updatedOrigins[0].customOriginConfig.protocol, "https");
  assert.equal(updatedOrigins[0].customOriginConfig.port, 443);

  // 2. Test viewer-response helper prepended to a customer's existing function
  const resHelper = fs.readFileSync(
    path.join(srcDir, "cloudfront-viewer-response-helper.js"),
    "utf8",
  );
  const resCtx = vm.createContext({});
  vm.runInContext(
    `${resHelper}\nfunction handler(event){ event.response.headers['x-custom']={value:'1'}; return saSiteGuardResponse(event); }`,
    resCtx,
  );
  const outRes = resCtx.handler({
    response: {
      headers: {
        "x-sa-set-cookie": {
          value: "sa_trip=blk1h; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax",
        },
      },
      cookies: {},
    },
  });
  assert.equal(outRes.headers["x-sa-set-cookie"], undefined);
  assert.equal(outRes.headers["x-custom"].value, "1");
  assert.equal(outRes.cookies.sa_trip.value, "blk1h");
  assert.equal(
    outRes.cookies.sa_trip.attributes,
    "Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax",
  );
});
