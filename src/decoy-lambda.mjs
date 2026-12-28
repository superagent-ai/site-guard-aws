import {
  BODY_RESPONSES,
  MAX_FORWARDED_BODY_BYTES,
  ORIGIN_FIRST_RESPONSES,
  TOKEN_RESPONSES,
  carriesDecoyToken,
  hasScannerHeader,
  hasWafChallengeToken,
  isCrossSiteRequest,
  isJsonContentType,
  matchDecoy,
  matchEvasion,
  originHasNothing,
  safeEqual,
  tripCookieValue,
} from "./matcher.mjs";

const SITE_GUARD_VERSION = "0.4.3";
const CONFIG_TTL_MS = Number(process.env.CONFIG_TTL_SECONDS || 60) * 1000;
const LURE_CACHE_TTL_MS = 5 * 60_000;

let ssmClient = null;
let sqsClient = null;

let cachedSiteKey = null;
let cachedSiteKeyAt = 0;
let cachedConfig = null;
let cachedConfigAt = 0;
const originLureCache = new Map();

async function getSiteKey(forceRefresh = false) {
  if (process.env.SUPERAGENT_SITE_KEY) return process.env.SUPERAGENT_SITE_KEY.trim();
  const paramName = process.env.SITE_KEY_SSM_PARAMETER;
  if (!paramName) throw new Error("Missing SITE_KEY_SSM_PARAMETER or SUPERAGENT_SITE_KEY");
  const now = Date.now();
  if (!forceRefresh && cachedSiteKey && now - cachedSiteKeyAt < 5 * 60_000) return cachedSiteKey;
  const { SSMClient, GetParameterCommand } = await import("@aws-sdk/client-ssm");
  ssmClient ??= new SSMClient({});
  const res = await ssmClient.send(
    new GetParameterCommand({ Name: paramName, WithDecryption: true }),
  );
  const value = res.Parameter?.Value?.trim();
  if (!value) throw new Error(`Empty SSM parameter: ${paramName}`);
  cachedSiteKey = value;
  cachedSiteKeyAt = now;
  return value;
}

async function loadConfig(superagentUrl, siteKey) {
  const now = Date.now();
  if (cachedConfig && now - cachedConfigAt < CONFIG_TTL_MS) return cachedConfig;
  let activeKey = siteKey;
  let res = await fetch(`${superagentUrl}/api/site-guard/v1/config`, {
    headers: {
      Authorization: `Bearer ${activeKey}`,
      "x-site-guard-version": SITE_GUARD_VERSION,
    },
    signal: AbortSignal.timeout(5_000),
  });
  if (res.status === 401 && !process.env.SUPERAGENT_SITE_KEY) {
    const refreshed = await getSiteKey(true);
    if (refreshed !== activeKey) {
      activeKey = refreshed;
      res = await fetch(`${superagentUrl}/api/site-guard/v1/config`, {
        headers: {
          Authorization: `Bearer ${activeKey}`,
          "x-site-guard-version": SITE_GUARD_VERSION,
        },
        signal: AbortSignal.timeout(5_000),
      });
    }
  }
  if (res.status === 401) {
    cachedConfig = { enabled: false, decoys: [] };
    cachedConfigAt = now;
    return cachedConfig;
  }
  if (!res.ok) {
    if (cachedConfig) return cachedConfig;
    throw new Error(`Config fetch failed: ${res.status}`);
  }
  cachedConfig = await res.json();
  cachedConfigAt = now;
  return cachedConfig;
}

function getHeader(headers, name) {
  if (!headers) return null;
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] ?? null : typeof v === "string" ? v : null;
    }
  }
  return null;
}

function firstForwardedIp(xff) {
  if (!xff) return null;
  const first = xff.split(",")[0]?.trim();
  return first || null;
}

function decodeBoundedBody(event, maxBytes) {
  const raw = event?.body;
  if (typeof raw !== "string" || raw.length === 0) return null;
  if (event.isBase64Encoded) {
    // Reject obviously oversized base64 payloads before decoding.
    if (raw.length > Math.ceil((maxBytes + 2) / 3) * 4 + 4) return null;
    const buf = Buffer.from(raw, "base64");
    if (buf.byteLength > maxBytes) return null;
    return buf.toString("utf8");
  }
  if (Buffer.byteLength(raw, "utf8") > maxBytes) return null;
  return raw;
}

function rawBodyBuffer(event) {
  const raw = event?.body;
  if (typeof raw !== "string" || raw.length === 0) return undefined;
  return event.isBase64Encoded ? Buffer.from(raw, "base64") : Buffer.from(raw, "utf8");
}

/**
 * Normalize either an ALB Target Group event or a Lambda Function URL event
 * (used by CloudFront cf.updateRequestOrigin) into a single request shape.
 */
export function normalizeEvent(event) {
  const isAlb = Boolean(event?.requestContext?.elb);
  const headers = event?.headers ?? {};

  if (isAlb) {
    const path = event.path || "/";
    const query = event.queryStringParameters
      ? `?${new URLSearchParams(event.queryStringParameters).toString()}`
      : "";
    const host = getHeader(headers, "host") || "localhost";
    const proto = getHeader(headers, "x-forwarded-proto") || "https";
    return {
      isAlb: true,
      method: (event.httpMethod || "GET").toUpperCase(),
      path,
      query,
      host,
      proto,
      marker: getHeader(headers, "x-amzn-waf-sa-decoy"),
      clientIp: firstForwardedIp(getHeader(headers, "x-forwarded-for")),
      country: getHeader(headers, "cloudfront-viewer-country"),
      userAgent: getHeader(headers, "user-agent"),
      authorization: getHeader(headers, "authorization"),
      contentType: getHeader(headers, "content-type"),
      origin: getHeader(headers, "origin"),
      secFetchSite: getHeader(headers, "sec-fetch-site"),
      cookie: getHeader(headers, "cookie"),
      scannerHeader: getHeader(headers, "x-superagent-scanner"),
      rawEvent: event,
    };
  }

  // Lambda Function URL (behind CloudFront cf.updateRequestOrigin)
  const rawPath = event?.rawPath || "/";
  const origUri =
    getHeader(headers, "x-sa-orig-uri") ||
    rawPath.replace(/^\/__sa_decoy\/[^/]+/, "") ||
    "/";
  const query = event?.rawQueryString ? `?${event.rawQueryString}` : "";
  const host =
    getHeader(headers, "x-sa-orig-host") || getHeader(headers, "host") || "localhost";
  const tripHeader = getHeader(headers, "x-sa-trip");
  const cookieHeader =
    getHeader(headers, "cookie") ||
    (Array.isArray(event?.cookies) ? event.cookies.join("; ") : null) ||
    (tripHeader ? `sa_trip=${tripHeader}` : null);

  return {
    isAlb: false,
    method: (event?.requestContext?.http?.method || "GET").toUpperCase(),
    path: origUri,
    query,
    host,
    proto: "https",
    marker: getHeader(headers, "x-sa-marker") || getHeader(headers, "x-amzn-waf-sa-decoy"),
    clientIp:
      getHeader(headers, "x-sa-client-ip") ||
      firstForwardedIp(getHeader(headers, "x-forwarded-for")) ||
      event?.requestContext?.http?.sourceIp ||
      null,
    country: getHeader(headers, "cloudfront-viewer-country"),
    userAgent: getHeader(headers, "x-sa-user-agent") || getHeader(headers, "user-agent"),
    authorization: getHeader(headers, "x-sa-auth") || getHeader(headers, "authorization"),
    contentType: getHeader(headers, "x-sa-content-type") || getHeader(headers, "content-type"),
    origin: getHeader(headers, "x-sa-origin") || getHeader(headers, "origin"),
    secFetchSite: getHeader(headers, "x-sa-sec-fetch-site") || getHeader(headers, "sec-fetch-site"),
    cookie: cookieHeader,
    scannerHeader: getHeader(headers, "x-sa-scanner") || getHeader(headers, "x-superagent-scanner"),
    rawEvent: event,
  };
}

function buildResponse(isAlb, statusCode, headers, body, setCookies = []) {
  const outHeaders = { ...headers };
  if (isAlb) {
    // Use standard `headers` so ALB targets work without requiring
    // lambda.multi_value_headers.enabled=true on the target group.
    if (setCookies.length > 0) {
      outHeaders["set-cookie"] = setCookies[0];
    }
    return {
      statusCode,
      headers: outHeaders,
      body: body ?? "",
      isBase64Encoded: false,
    };
  }

  // Mirror the trip cookie into x-sa-set-cookie when configured so the
  // viewer-response CloudFront Function can emit Set-Cookie even on
  // distributions whose Cache/Origin Request Policy strips origin Set-Cookie
  // headers (such as CachingOptimized or CachingDisabled without cookies).
  if (setCookies.length > 0 && process.env.CLOUDFRONT_COOKIE_HEADER === "true") {
    outHeaders["x-sa-set-cookie"] = setCookies[0];
  }

  return {
    statusCode,
    headers: outHeaders,
    ...(setCookies.length > 0 ? { cookies: setCookies } : {}),
    body: body ?? "",
    isBase64Encoded: false,
  };
}

async function fetchOriginPassthrough(originBaseUrl, passthroughSecret, req, pathOverride) {
  if (!originBaseUrl) return null;
  const targetPath = pathOverride ?? `${req.path}${req.query}`;
  const url = `${originBaseUrl.replace(/\/+$/, "")}${targetPath}`;
  const fwdHeaders = {
    "x-sa-passthrough": passthroughSecret,
    host: req.host,
  };
  if (req.userAgent) fwdHeaders["user-agent"] = req.userAgent;
  if (req.authorization) fwdHeaders.authorization = req.authorization;
  if (req.contentType) fwdHeaders["content-type"] = req.contentType;
  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  const body = hasBody ? rawBodyBuffer(req.rawEvent) : undefined;
  try {
    const res = await fetch(url, {
      method: req.method === "HEAD" ? "HEAD" : req.method,
      headers: fwdHeaders,
      ...(body !== undefined ? { body } : {}),
      redirect: "manual",
      signal: AbortSignal.timeout(4_000),
    });
    const text = req.method === "HEAD" ? "" : await res.text();
    return {
      status: res.status,
      contentType: res.headers.get("content-type") || "text/plain; charset=utf-8",
      cacheControl: res.headers.get("cache-control") || "no-store",
      body: text,
    };
  } catch {
    return null;
  }
}

async function serveLureFile(originBaseUrl, passthroughSecret, req, path, appendText, fallbackText) {
  const cacheKey = `${req.host}:${path}`;
  const now = Date.now();
  let cached = originLureCache.get(cacheKey);
  if (!cached || now - cached.at > LURE_CACHE_TTL_MS) {
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, {
      ...req,
      method: "GET",
    }, path);
    cached = { at: now, originRes };
    originLureCache.set(cacheKey, cached);
  }
  const originRes = cached.originRes;
  if (originRes && originRes.status >= 200 && originRes.status < 300) {
    const merged = `${originRes.body.replace(/\s*$/, "\n")}${appendText}`;
    return buildResponse(
      req.isAlb,
      200,
      {
        "content-type": originRes.contentType || "text/plain; charset=utf-8",
        "cache-control": "no-store",
      },
      req.method === "HEAD" ? "" : merged,
    );
  }
  if (fallbackText) {
    return buildResponse(
      req.isAlb,
      200,
      {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
      },
      req.method === "HEAD" ? "" : fallbackText,
    );
  }
  return buildResponse(
    req.isAlb,
    404,
    { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    "Not Found\n",
  );
}

async function nudgeFastSync(reason) {
  const queueUrl = process.env.FAST_SYNC_SQS_URL;
  if (!queueUrl) return;
  try {
    const { SQSClient, SendMessageCommand } = await import("@aws-sdk/client-sqs");
    sqsClient ??= new SQSClient({});
    await sqsClient.send(
      new SendMessageCommand({
        QueueUrl: queueUrl,
        MessageBody: JSON.stringify({ reason, at: Date.now() }),
      }),
    );
  } catch (err) {
    console.warn("Fast-sync SQS nudge failed (non-fatal):", err?.message || err);
  }
}

export async function handler(event) {
  const superagentUrl = (process.env.SUPERAGENT_URL || "https://www.superagent.sh").replace(/\/+$/, "");
  const originBaseUrl = process.env.ORIGIN_URL || "";
  const markerSecret = process.env.DECOY_MARKER_SECRET || "";
  const passthroughSecret = process.env.PASSTHROUGH_SECRET || "";

  const req = normalizeEvent(event);

  // Defense-in-depth: for Lambda Function URL (CloudFront), always require the
  // WAF/CloudFront marker secret so direct public probes get 404. For ALB targets,
  // Lambda is only invocable by the ALB target group; when ALB_PATH_ROUTING=true,
  // ALB Listener Rules route decoy paths directly (AWS WAF inserts x-amzn-waf-*
  // headers after ALB Listener Rules evaluate).
  const requireMarker = !req.isAlb || process.env.ALB_PATH_ROUTING !== "true";
  if (requireMarker && markerSecret && !safeEqual(req.marker, markerSecret)) {
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  let siteKey;
  let config;
  try {
    siteKey = await getSiteKey();
    config = await loadConfig(superagentUrl, siteKey);
    if (cachedSiteKey) siteKey = cachedSiteKey;
  } catch (err) {
    console.error("Site Guard fail-open on config error:", err?.message || err);
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, req);
    if (originRes) {
      return buildResponse(
        req.isAlb,
        originRes.status,
        { "content-type": originRes.contentType, "cache-control": originRes.cacheControl },
        originRes.body,
      );
    }
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  if (!config?.enabled) {
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, req);
    if (originRes) {
      return buildResponse(
        req.isAlb,
        originRes.status,
        { "content-type": originRes.contentType, "cache-control": originRes.cacheControl },
        originRes.body,
      );
    }
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  const lowerPath = req.path.toLowerCase();
  if (lowerPath === "/robots.txt" && config.robots) {
    return await serveLureFile(
      originBaseUrl,
      passthroughSecret,
      req,
      "/robots.txt",
      config.robots,
      `User-agent: *\n${config.robots.trimStart()}`,
    );
  }
  const llmsSection = config.agent_lures?.llms || config.agent_lures?.section;
  const llmsStandalone = config.agent_lures?.llms_file || config.agent_lures?.standalone || llmsSection;
  if (lowerPath === "/llms.txt" && llmsSection) {
    return await serveLureFile(
      originBaseUrl,
      passthroughSecret,
      req,
      "/llms.txt",
      `\n${llmsSection}`,
      llmsStandalone,
    );
  }

  const decoys = config.decoys ?? [];
  let decoy = matchDecoy(decoys, req.path);
  let evasion = false;
  if (!decoy) {
    decoy = matchEvasion(decoys, req.path);
    if (decoy) evasion = true;
  }

  // Token-only decoys pass through unless the request carries a decoy token.
  if (decoy?.tokenOnly && !carriesDecoyToken(decoy, req.authorization)) {
    decoy = null;
  }

  // Non-GET API decoys verify origin first so real POST endpoints are never shadowed.
  if (
    decoy &&
    !decoy.tokenOnly &&
    ORIGIN_FIRST_RESPONSES.has(decoy.response) &&
    req.method !== "GET" &&
    req.method !== "HEAD" &&
    originBaseUrl
  ) {
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, req);
    if (originRes && !originHasNothing(originRes.status, originRes.contentType, decoy)) {
      return buildResponse(
        req.isAlb,
        originRes.status,
        { "content-type": originRes.contentType, "cache-control": originRes.cacheControl },
        originRes.body,
      );
    }
  }

  if (!decoy) {
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, req);
    if (originRes) {
      return buildResponse(
        req.isAlb,
        originRes.status,
        { "content-type": originRes.contentType, "cache-control": originRes.cacheControl },
        originRes.body,
      );
    }
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  const trip = tripCookieValue(req.cookie);
  const passed = hasWafChallengeToken(req.cookie);
  const scanner = hasScannerHeader(req.scannerHeader, config.scanner_secret);
  const fullUrl = `${req.proto}://${req.host}${req.path}${req.query}`;
  const shouldForwardBody =
    req.method === "POST" &&
    BODY_RESPONSES.has(decoy.response) &&
    (decoy.response !== "mcp" ||
      (isJsonContentType(req.contentType) &&
        !isCrossSiteRequest(req.host, req.origin, req.secFetchSite)));
  const decoyBody = shouldForwardBody
    ? decodeBoundedBody(req.rawEvent, MAX_FORWARDED_BODY_BYTES)
    : null;

  let decoyRes;
  try {
    decoyRes = await fetch(`${superagentUrl}/api/site-guard/v1/decoy`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${siteKey}`,
        "content-type": "application/json",
        "x-site-guard-version": SITE_GUARD_VERSION,
      },
      body: JSON.stringify({
        decoy_id: decoy.id,
        evasion,
        method: req.method,
        url: fullUrl,
        client_ip: req.clientIp,
        country: req.country,
        user_agent: req.userAgent,
        authorization: TOKEN_RESPONSES.has(decoy.response) ? req.authorization : null,
        body: decoyBody,
        content_type: req.contentType,
        origin: req.origin,
        sec_fetch_site: req.secFetchSite,
        trip,
        passed,
        scanner,
      }),
      signal: AbortSignal.timeout(5_000),
    });
  } catch (err) {
    console.error("Decoy render failed (fail-open):", err?.message || err);
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  if (!decoyRes.ok) {
    // 404 means decoy rotated away or tokenOnly rejected -> fall through to origin.
    const originRes = await fetchOriginPassthrough(originBaseUrl, passthroughSecret, req);
    if (originRes) {
      return buildResponse(
        req.isAlb,
        originRes.status,
        { "content-type": originRes.contentType, "cache-control": originRes.cacheControl },
        originRes.body,
      );
    }
    return buildResponse(
      req.isAlb,
      404,
      { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      "Not Found\n",
    );
  }

  const payload = await decoyRes.json();
  const setCookies = [];
  if (payload.set_cookie) {
    // On HTTP-only test ALBs (without TLS), drop the Secure attribute so local curl tests receive it;
    // on HTTPS, always preserve Secure.
    const cookieStr =
      req.proto === "http"
        ? payload.set_cookie.replace(/;\s*Secure\b/i, "")
        : payload.set_cookie;
    setCookies.push(cookieStr);
  }

  if (config.mode === "enforce" && (payload.set_cookie || payload.escalate_ip)) {
    await nudgeFastSync(payload.escalate_ip ? "escalated_hit" : "enforced_hit");
  }

  return buildResponse(
    req.isAlb,
    payload.status ?? 200,
    {
      "cache-control": "no-store",
      ...(payload.headers ?? {}),
    },
    payload.body ?? "",
    setCookies,
  );
}
