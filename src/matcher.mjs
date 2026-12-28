import { createHash, timingSafeEqual } from "node:crypto";

export const TOKEN_PREFIX = "int_";
export const MAX_FORWARDED_BODY_BYTES = 8192;
export const ORIGIN_FIRST_RESPONSES = new Set([
  "ai_api",
  "mcp",
  "internal_api",
  "ollama_api",
  "graphql",
]);
export const JSON_404_REAL_RESPONSES = new Set([
  "ai_api",
  "mcp",
  "ollama_api",
  "graphql",
]);
export const TOKEN_RESPONSES = new Set([
  "internal_api",
  "mcp",
  "debug_json",
  "graphql",
]);
export const BODY_RESPONSES = new Set(["mcp", "graphql"]);

/**
 * Exact or prefix match against live Site Guard decoys.
 */
export function matchDecoy(decoys, pathname) {
  for (const decoy of decoys) {
    if (decoy.match === "exact") {
      if (pathname === decoy.path) return decoy;
      continue;
    }
    const base = decoy.path.replace(/\/+$/, "");
    if (pathname === base || pathname.startsWith(`${base}/`)) return decoy;
  }
  return null;
}

/**
 * Normalize path evasions identically to Superagent's Cloudflare Worker and
 * Vercel/GCP packages: up to 3 decode rounds, backslashes to slashes,
 * matrix ";params" stripped, dot segments collapsed, trailing whitespace/NUL/dots
 * trimmed per segment, lowercased.
 */
export function normalizePath(raw) {
  let path = String(raw || "/");
  for (let round = 0; round < 3; round++) {
    let next;
    try {
      next = decodeURIComponent(path);
    } catch {
      next = path.replace(/%([0-9a-f]{2})/gi, (_m, hex) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
    }
    if (next === path) break;
    path = next;
  }
  const out = [];
  for (const part of path.replace(/\\/g, "/").split("/")) {
    const segment = part.split(";")[0];
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      out.pop();
      continue;
    }
    const trimmed = segment.replace(/[\s\u0000.]+$/, "");
    if (trimmed) out.push(trimmed);
  }
  return `/${out.join("/")}`.toLowerCase();
}

/**
 * Match a path reached only via evasion tricks (encoding, extra slashes,
 * trailing dots, case changes, or extra suffix on an exact decoy).
 */
export function matchEvasion(decoys, pathname) {
  const normalized = normalizePath(pathname);
  for (const decoy of decoys) {
    const base = decoy.path.toLowerCase().replace(/\/+$/, "");
    if (normalized === base || normalized.startsWith(`${base}/`)) {
      return decoy;
    }
  }
  return null;
}

/**
 * Parse Cookie header into a simple name->value map (first wins per RFC).
 */
export function parseCookies(cookieHeader) {
  const result = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== "string") return result;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name && !(name in result)) result[name] = value;
  }
  return result;
}

/**
 * Extract the Site Guard trip cookie value ("blk" | "blk1h" | null).
 */
export function tripCookieValue(cookieHeader) {
  const cookies = parseCookies(cookieHeader);
  const raw = cookies.sa_trip;
  if (raw === "blk" || raw === "blk1h") return raw;
  return null;
}

/**
 * Whether the request carries an AWS WAF Challenge/CAPTCHA immunity token.
 * Hitting another decoy while holding aws-waf-token escalates the IP immediately.
 */
export function hasWafChallengeToken(cookieHeader) {
  const cookies = parseCookies(cookieHeader);
  return typeof cookies["aws-waf-token"] === "string" && cookies["aws-waf-token"].length > 0;
}

/**
 * Extract Bearer token from an Authorization header.
 */
export function bearerToken(authorization) {
  if (!authorization || typeof authorization !== "string") return "";
  return authorization.replace(/^Bearer\s+/i, "").trim();
}

/**
 * Quick syntactic check that an Authorization header carries a Site Guard canary token.
 */
export function looksLikeDecoyToken(authorization) {
  const token = bearerToken(authorization);
  return token.startsWith(TOKEN_PREFIX) && token.length === TOKEN_PREFIX.length + 38;
}

/**
 * Whether this decoy response accepts minted canary tokens and the request carries one.
 */
export function carriesDecoyToken(decoy, authorization) {
  if (!decoy || !TOKEN_RESPONSES.has(decoy.response)) return false;
  return looksLikeDecoyToken(authorization);
}

/**
 * Match application/json or application/*+json media types.
 */
export function isJsonContentType(value) {
  if (typeof value !== "string") return false;
  const media = value.split(";")[0].trim().toLowerCase();
  return media === "application/json" || (media.startsWith("application/") && media.endsWith("+json"));
}

/**
 * Extract lowercase hostname without port from a Host header value.
 */
function stripHostPort(host) {
  const raw = String(host || "").trim();
  if (!raw) return "";
  try {
    return new URL(`https://${raw}`).hostname.toLowerCase();
  } catch {
    return raw.toLowerCase();
  }
}

/**
 * True when browser metadata signals a cross-site request (blocks cross-site
 * browser CSRF from triggering interactive MCP tools/call lockouts).
 */
export function isCrossSiteRequest(host, origin, secFetchSite) {
  if (typeof secFetchSite === "string" && secFetchSite.trim().toLowerCase() === "cross-site") {
    return true;
  }
  if (typeof origin !== "string" || !origin.trim()) return false;
  const trimmed = origin.trim();
  if (trimmed.toLowerCase() === "null") return true;
  try {
    return new URL(trimmed).hostname.toLowerCase() !== stripHostPort(host);
  } catch {
    return true;
  }
}

/**
 * Decide whether an origin probe response indicates nothing real lives at the
 * path (so Site Guard may serve the decoy). For AI/MCP/Ollama/GraphQL APIs,
 * a JSON 404 means a real API is present while 405 means no handler exists.
 */
export function originHasNothing(statusCode, contentType, decoy) {
  if (JSON_404_REAL_RESPONSES.has(decoy?.response)) {
    if (statusCode === 405) return true;
    if (statusCode !== 404 && statusCode !== 410) return false;
    return !String(contentType || "").toLowerCase().includes("json");
  }
  return statusCode === 404 || statusCode === 410;
}

/**
 * Constant-time check for the site's scanner bypass header (may contain comma-separated secrets).
 */
export function hasScannerHeader(headerValue, scannerSecret) {
  if (!headerValue || !scannerSecret || typeof headerValue !== "string") return false;
  const expected = Buffer.from(scannerSecret, "utf8");
  for (const candidate of headerValue.split(",")) {
    const trimmed = candidate.trim();
    const buf = Buffer.from(trimmed, "utf8");
    if (buf.length === expected.length && timingSafeEqual(buf, expected)) {
      return true;
    }
  }
  return false;
}

/**
 * SHA-256 hash used by Superagent rotation re-probes in x-superagent-origin-check.
 */
export function originCheckHash(siteKey) {
  return createHash("sha256")
    .update(`superagent-origin:${siteKey}`)
    .digest("hex");
}

/**
 * Constant-time string equality.
 */
export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}
