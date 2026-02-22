/**
 * Supabase Security Scanner - Core Engine
 *
 * How it works:
 * 1. Fetches the target website HTML
 * 2. Finds all <script src="..."> tags and inline scripts
 * 3. Searches JS bundles for the Supabase URL + anon key using regex
 * 4. Hits PostgREST's OpenAPI endpoint to enumerate ALL exposed tables
 * 5. Attempts a SELECT on each table using only the anon key
 * 6. Reports which tables leak data (missing RLS) vs which are protected
 */

const axios = require("axios");
const cheerio = require("cheerio");

// ─── Regex Patterns ────────────────────────────────────────────────────────────
// Supabase project URLs always follow this pattern: https://<ref>.supabase.co
const SUPABASE_URL_REGEX = /https?:\/\/[a-z0-9-]{20,}\.supabase\.co/gi;

// The anon key is a JWT. All JWTs start with "eyJ" (base64 of '{"').
// The first part (header) is short. The second part (payload) is longer.
// We look for "eyJ" followed by at least 20 chars, a dot, then at least 20 chars.
// Some keys may also use "sb_publishable_" or "sb_secret_" prefix formats.
const JWT_PATTERN = "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}";
const SB_PUBLISHABLE_PATTERN = "sb_publishable_[A-Za-z0-9_-]{20,}";
const SB_SECRET_PATTERN = "sb_secret_[A-Za-z0-9_-]{20,}";
const SUPABASE_KEY_REGEX = new RegExp(`(?:${JWT_PATTERN}|${SB_PUBLISHABLE_PATTERN}|${SB_SECRET_PATTERN})`, "g");

const SUPABASE_URL_KEYS = [
  "SUPABASE_URL",
  "VITE_SUPABASE_URL",
  "NEXT_PUBLIC_SUPABASE_URL",
  "REACT_APP_SUPABASE_URL",
  "SUPABASE_PROJECT_URL",
  "SUPABASE_PROJECT_REF",
  "SUPABASE_PROJECT_ID",
  "supabaseUrl",
  "supabase_url",
];

const SUPABASE_KEY_KEYS = [
  "SUPABASE_ANON_KEY",
  "VITE_SUPABASE_ANON_KEY",
  "NEXT_PUBLIC_SUPABASE_ANON_KEY",
  "REACT_APP_SUPABASE_ANON_KEY",
  "SUPABASE_PUBLIC_KEY",
  "SUPABASE_KEY",
  "supabaseKey",
  "supabase_key",
  "anonKey",
  "anon_key",
  "apikey",
  "apiKey",
  "api_key",
];

const SUPABASE_URL_KV_REGEX = new RegExp(
  `(?:${SUPABASE_URL_KEYS.join("|")})\\s*[:=]\\s*["'](https?:\\/\\/[a-z0-9-]{20,}\\.supabase\\.co)["']`,
  "gi"
);
const SUPABASE_KEY_KV_REGEX = new RegExp(
  `(?:${SUPABASE_KEY_KEYS.join("|")})\\s*[:=]\\s*["']((?:${JWT_PATTERN})|(?:${SB_PUBLISHABLE_PATTERN})|(?:${SB_SECRET_PATTERN}))["']`,
  "gi"
);

function createScannerError(message, code, meta) {
  const err = new Error(message);
  err.code = code;
  if (meta) err.meta = meta;
  return err;
}

function toNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function isTruthy(value) {
  if (typeof value !== "string") return Boolean(value);
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes" || normalized === "on";
}

function isBrowserCrawlerEnabled() {
  return isTruthy(process.env.ENABLE_BROWSER_CRAWLER);
}

function isBlockedStatus(status) {
  return [403, 429, 503, 520, 521, 522].includes(status);
}

function normalizeContent(content) {
  return content
    .replace(/\\u002f/gi, "/")
    .replace(/\\x2f/gi, "/")
    .replace(/\\\//g, "/");
}

function uniqueMatches(regex, text) {
  regex.lastIndex = 0;
  const matches = [];
  let match;
  while ((match = regex.exec(text)) !== null) {
    matches.push(match[1] || match[0]);
  }
  return [...new Set(matches)];
}

function sanitizePreviewValue(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (depth > 2) return "[truncated]";

  if (typeof value === "string") {
    if (value.length > 160) return `${value.slice(0, 157)}...`;
    return value;
  }

  if (typeof value === "number" || typeof value === "boolean") return value;

  if (Array.isArray(value)) {
    return value.slice(0, 5).map((item) => sanitizePreviewValue(item, depth + 1));
  }

  if (typeof value === "object") {
    const entries = Object.entries(value).slice(0, 12);
    const out = {};
    entries.forEach(([key, inner]) => {
      out[key] = sanitizePreviewValue(inner, depth + 1);
    });
    return out;
  }

  return String(value);
}

function resolveScriptUrl(baseUrl, src) {
  if (!src) return null;
  if (src.startsWith("http")) return src;
  if (src.startsWith("//")) return `https:${src}`;
  try {
    return new URL(src, baseUrl).toString();
  } catch {
    return null;
  }
}

function extractCredentialMatches(contentParts) {
  const combined = contentParts.join("\n");
  const normalizedCombined = normalizeContent(combined);

  const urlMatches = [
    ...uniqueMatches(SUPABASE_URL_KV_REGEX, combined),
    ...uniqueMatches(SUPABASE_URL_REGEX, combined),
    ...uniqueMatches(SUPABASE_URL_KV_REGEX, normalizedCombined),
    ...uniqueMatches(SUPABASE_URL_REGEX, normalizedCombined),
  ];

  const keyMatches = [
    ...uniqueMatches(SUPABASE_KEY_KV_REGEX, combined),
    ...uniqueMatches(SUPABASE_KEY_REGEX, combined),
    ...uniqueMatches(SUPABASE_KEY_KV_REGEX, normalizedCombined),
    ...uniqueMatches(SUPABASE_KEY_REGEX, normalizedCombined),
  ];

  return {
    urls: [...new Set(urlMatches)],
    keys: [...new Set(keyMatches)],
  };
}

async function fetchScriptContents(urls, maxBundles, requestLabel = "static") {
  const stats = {
    blocked: 0,
    failed: 0,
    fetched: 0,
  };

  const bundleFetches = urls.slice(0, maxBundles).map(async (url) => {
    try {
      const res = await axios.get(url, {
        timeout: 10000,
        headers: { "User-Agent": "Mozilla/5.0 (compatible; SupabaseSecurityScanner/1.0)" },
        validateStatus: () => true,
      });
      if (res.status >= 400) {
        if (isBlockedStatus(res.status)) {
          stats.blocked += 1;
          return "";
        }
        stats.failed += 1;
        return "";
      }
      stats.fetched += 1;
      return typeof res.data === "string" ? res.data : JSON.stringify(res.data);
    } catch {
      stats.failed += 1;
      return "";
    }
  });

  const contents = await Promise.all(bundleFetches);
  if (stats.blocked > 0 || stats.failed > 0) {
    console.log(
      `[Scanner] ${requestLabel} bundle fetch summary: fetched=${stats.fetched}, blocked=${stats.blocked}, failed=${stats.failed}`
    );
  }
  return { contents, stats };
}

async function extractCredentialsWithBrowser(baseUrl) {
  if (!isBrowserCrawlerEnabled()) {
    throw createScannerError(
      "Browser crawler disabled. Set ENABLE_BROWSER_CRAWLER=true to enable dynamic SPA crawling.",
      "BROWSER_CRAWLER_DISABLED"
    );
  }

  let playwright;
  try {
    playwright = require("playwright");
  } catch {
    try {
      playwright = require("playwright-core");
    } catch {
      throw createScannerError(
        "Browser crawler enabled but Playwright is not installed on the server.",
        "BROWSER_CRAWLER_UNAVAILABLE"
      );
    }
  }

  const timeoutMs = Math.max(5000, toNumber(process.env.BROWSER_CRAWLER_TIMEOUT_MS, 25000));
  const maxBundles = Math.max(1, toNumber(process.env.MAX_SCRIPT_BUNDLES, 10));
  const browser = await playwright.chromium.launch({
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });

  try {
    const page = await browser.newPage({
      userAgent:
        "Mozilla/5.0 (compatible; SupabaseSecurityScanner/1.0; +https://supabasescanner.com)",
    });
    await page.goto(baseUrl, { waitUntil: "domcontentloaded", timeout: timeoutMs });
    try {
      await page.waitForLoadState("networkidle", { timeout: Math.min(10000, timeoutMs) });
    } catch {
      // Network idle is best effort; continue with current DOM/resource state.
    }

    const runtimeData = await page.evaluate(() => {
      const scriptSrcs = Array.from(document.querySelectorAll("script[src]"))
        .map((el) => el.getAttribute("src"))
        .filter(Boolean);
      const inlineScripts = Array.from(document.querySelectorAll("script:not([src])"))
        .map((el) => el.textContent || "");
      const preloadScripts = Array.from(
        document.querySelectorAll(
          'link[rel="modulepreload"][href], link[rel="preload"][as="script"][href]'
        )
      )
        .map((el) => el.getAttribute("href"))
        .filter(Boolean);
      const performanceScripts =
        typeof performance !== "undefined"
          ? performance
              .getEntriesByType("resource")
              .filter((entry) => entry && entry.initiatorType === "script")
              .map((entry) => entry.name)
          : [];
      return { scriptSrcs, inlineScripts, preloadScripts, performanceScripts };
    });

    const renderedHtml = await page.content();
    const scriptUrlSet = new Set();
    for (const src of [
      ...runtimeData.scriptSrcs,
      ...runtimeData.preloadScripts,
      ...runtimeData.performanceScripts,
    ]) {
      const absolute = resolveScriptUrl(baseUrl, src);
      if (absolute) scriptUrlSet.add(absolute);
    }
    const scriptUrls = [...scriptUrlSet];

    console.log(
      `[Scanner] Browser crawler found ${scriptUrls.length} scripts/resources, ${runtimeData.inlineScripts.length} inline scripts`
    );

    const allContent = [renderedHtml, ...runtimeData.inlineScripts];
    const { contents } = await fetchScriptContents(scriptUrls, maxBundles, "browser");
    allContent.push(...contents);

    const { urls, keys } = extractCredentialMatches(allContent);
    if (urls.length === 0 || keys.length === 0) {
      throw createScannerError(
        "Browser crawler executed but could not find Supabase credentials.",
        "CREDENTIALS_NOT_FOUND"
      );
    }

    console.log(`[Scanner] Browser crawler found Supabase URL: ${urls[0]}`);
    console.log(`[Scanner] Browser crawler found anon key: ${keys[0].substring(0, 30)}...`);

    return {
      supabaseUrl: urls[0],
      anonKey: keys[0],
    };
  } finally {
    await browser.close();
  }
}

// Sensitive table name patterns to flag with higher severity
const SENSITIVE_TABLE_PATTERNS = [
  /user/i, /account/i, /profile/i, /customer/i, /payment/i,
  /order/i, /invoice/i, /subscription/i, /secret/i, /token/i,
  /key/i, /credential/i, /password/i, /email/i, /phone/i,
  /address/i, /card/i, /billing/i, /transaction/i, /private/i,
];

// ─── Step 1: Credential Extraction ────────────────────────────────────────────
/**
 * Fetches the website and all its JS bundles, then extracts the Supabase
 * URL and anon key. Vite/Next/CRA all bundle these as plain strings in the JS.
 */
async function extractSupabaseCredentials(domain) {
  const baseUrl = domain.startsWith("http") ? domain : `https://${domain}`;

  console.log(`[Scanner] Fetching ${baseUrl}...`);

  let html;
  try {
    const res = await axios.get(baseUrl, {
      timeout: 15000,
      headers: {
        "User-Agent":
          "Mozilla/5.0 (compatible; SupabaseSecurityScanner/1.0; +https://supabasescanner.com)",
      },
      validateStatus: () => true,
    });
    if (res.status >= 400) {
      if (isBlockedStatus(res.status)) {
        throw createScannerError(
          `Target blocked the scanner (HTTP ${res.status}).`,
          "TARGET_BLOCKED",
          { status: res.status }
        );
      }
      throw createScannerError(
        `Unexpected response from target (HTTP ${res.status}).`,
        "TARGET_UNREACHABLE",
        { status: res.status }
      );
    }
    html = typeof res.data === "string" ? res.data : JSON.stringify(res.data);
  } catch (err) {
    if (err.code === "TARGET_BLOCKED" || err.code === "TARGET_UNREACHABLE") {
      throw err;
    }
    throw createScannerError(`Could not reach website: ${err.message}`, "TARGET_UNREACHABLE");
  }

  // Parse the HTML to find all external script sources
  const $ = cheerio.load(html);
  const scriptUrlSet = new Set();
  const inlineScripts = [];

  $("script").each((_, el) => {
    const src = $(el).attr("src");
    if (src) {
      const absolute = resolveScriptUrl(baseUrl, src);
      if (absolute) scriptUrlSet.add(absolute);
    } else {
      // Collect inline script content too
      inlineScripts.push($(el).html() || "");
    }
  });

  const scriptUrls = [...scriptUrlSet];
  console.log(`[Scanner] Found ${scriptUrls.length} external scripts, ${inlineScripts.length} inline scripts`);

  // Search inline scripts first (fastest)
  const allContent = [html, ...inlineScripts];

  // Then fetch and search external JS bundles
  // Limit to 10 bundles to avoid hammering the site
  const MAX_BUNDLES = Math.max(1, toNumber(process.env.MAX_SCRIPT_BUNDLES, 10));
  const { contents: bundles, stats } = await fetchScriptContents(scriptUrls, MAX_BUNDLES, "static");
  allContent.push(...bundles);
  const matches = extractCredentialMatches(allContent);
  const uniqueUrls = matches.urls;
  const uniqueKeys = matches.keys;

  if (uniqueUrls.length > 0 && uniqueKeys.length > 0) {
    console.log(`[Scanner] Found Supabase URL: ${uniqueUrls[0]}`);
    console.log(`[Scanner] Found anon key: ${uniqueKeys[0].substring(0, 30)}...`);
    return {
      supabaseUrl: uniqueUrls[0],
      anonKey: uniqueKeys[0],
    };
  }

  const missingUrl = uniqueUrls.length === 0;
  const missingKey = uniqueKeys.length === 0;
  const blockedBundleCount = stats.blocked;
  const fetchedBundleCount = stats.fetched;
  let browserFallbackError = null;

  if (missingUrl || missingKey) {
    try {
      console.log("[Scanner] Static extraction incomplete. Trying browser crawler fallback...");
      return await extractCredentialsWithBrowser(baseUrl);
    } catch (err) {
      browserFallbackError = err;
      if (err?.code !== "BROWSER_CRAWLER_DISABLED") {
        console.log(`[Scanner] Browser crawler fallback failed: ${err.message}`);
      }
    }
  }

  if (uniqueUrls.length === 0) {
    const hint =
      blockedBundleCount > 0
        ? " Script bundles appear blocked (HTTP 403/429)."
        : "";
    const browserHint =
      browserFallbackError?.code === "BROWSER_CRAWLER_UNAVAILABLE"
        ? " Browser crawler is enabled but Playwright is not installed."
        : "";
    throw createScannerError(
      `No Supabase project URL found.${hint}${browserHint}`,
      "CREDENTIALS_NOT_FOUND"
    );
  }
  if (uniqueKeys.length === 0) {
    const hint =
      blockedBundleCount > 0 || fetchedBundleCount === 0
        ? " Target may be blocking script access (HTTP 403/429)."
        : "";
    const browserHint =
      browserFallbackError?.code === "BROWSER_CRAWLER_UNAVAILABLE"
        ? " Browser crawler is enabled but Playwright is not installed."
        : "";
    const code = blockedBundleCount > 0 ? "TARGET_BLOCKED" : "CREDENTIALS_NOT_FOUND";
    throw createScannerError(
      `Supabase URL found but no anon key detected in any script bundle.${hint}${browserHint}`,
      code
    );
  }
}

// ─── Step 2: Table Enumeration via PostgREST OpenAPI ──────────────────────────
/**
 * PostgREST exposes an OpenAPI spec at GET /rest/v1/
 * This lists every table and view that is exposed to the API.
 * This is completely standard and intentional behavior — it's how Supabase clients
 * know what tables exist. The problem is when those tables have no RLS.
 */
async function enumerateTables(supabaseUrl, anonKey) {
  const apiUrl = `${supabaseUrl}/rest/v1/`;

  console.log(`[Scanner] Fetching PostgREST schema from ${apiUrl}...`);

  let schema;
  try {
    const res = await axios.get(apiUrl, {
      timeout: 10000,
      headers: {
        apikey: anonKey,
        Authorization: `Bearer ${anonKey}`,
        Accept: "application/openapi+json",
      },
      validateStatus: () => true,
    });
    if (res.status >= 400) {
      const code =
        res.status === 401 || res.status === 403
          ? "SUPABASE_API_UNAUTHORIZED"
          : "SUPABASE_API_ERROR";
      throw createScannerError(
        `Supabase API returned HTTP ${res.status} when fetching schema.`,
        code,
        { status: res.status }
      );
    }
    schema = res.data;
  } catch (err) {
    if (err.code && err.code.startsWith("SUPABASE_API")) {
      throw err;
    }
    throw createScannerError(`Could not reach Supabase API: ${err.message}`, "SUPABASE_API_ERROR");
  }

  // The OpenAPI spec's `paths` object has one key per table, e.g. "/users", "/profiles"
  const paths = schema.paths || {};
  const tables = Object.keys(paths)
    .filter((p) => p !== "/") // exclude the root path
    .map((p) => p.replace(/^\//, "")); // strip leading slash

  console.log(`[Scanner] Discovered ${tables.length} tables: ${tables.join(", ")}`);

  return tables;
}

// ─── Step 3: RLS Testing ──────────────────────────────────────────────────────
/**
 * For each table, we make a GET request using only the anon key.
 * - If we get data back (even 1 row), RLS is either disabled or has a permissive policy.
 * - If we get a 401/403, RLS is working correctly.
 * - We also check if the response contains obviously sensitive fields.
 *
 * We add `?limit=1` so we only fetch a tiny preview row when exposed.
 */
async function testTableRLS(supabaseUrl, anonKey, tableName) {
  const url = `${supabaseUrl}/rest/v1/${tableName}?limit=1`;

  try {
    const res = await axios.get(url, {
      timeout: 8000,
      headers: {
        apikey: anonKey,
        Authorization: `Bearer ${anonKey}`,
        Accept: "application/json",
      },
      // Don't throw on 4xx — we want to inspect the status code
      validateStatus: () => true,
    });

    if (res.status === 200 && Array.isArray(res.data)) {
      const rowCount = res.data.length;
      const columns = rowCount > 0 ? Object.keys(res.data[0]) : [];
      const previewRow = rowCount > 0 ? sanitizePreviewValue(res.data[0]) : null;

      // Check if any column names look sensitive
      const sensitiveColumns = columns.filter((col) =>
        SENSITIVE_TABLE_PATTERNS.some((pattern) => pattern.test(col))
      );

      // Determine severity
      const isSensitiveTable = SENSITIVE_TABLE_PATTERNS.some((p) => p.test(tableName));
      const severity =
        sensitiveColumns.length > 0 || isSensitiveTable ? "critical" : "high";

      return {
        table: tableName,
        vulnerable: true,
        status: res.status,
        rowsReturned: rowCount,
        columnsExposed: columns,
        previewRow,
        sensitiveColumns,
        severity,
        message:
          rowCount > 0
            ? `Table is publicly readable. ${rowCount} row(s) returned with columns: ${columns.join(", ")}`
            : "Table exists and is readable (0 rows currently, but no RLS protection).",
      };
    } else if (res.status === 401 || res.status === 403) {
      return {
        table: tableName,
        vulnerable: false,
        status: res.status,
        severity: "safe",
        message: "Protected by RLS — anon requests are blocked.",
      };
    } else if (res.status === 200 && !Array.isArray(res.data)) {
      // Edge case: returned something but not an array
      return {
        table: tableName,
        vulnerable: false,
        status: res.status,
        severity: "info",
        message: "Responded but returned non-array data. Manual review recommended.",
      };
    } else {
      return {
        table: tableName,
        vulnerable: false,
        status: res.status,
        severity: "unknown",
        message: `Unexpected status ${res.status}. Manual review recommended.`,
      };
    }
  } catch (err) {
    return {
      table: tableName,
      vulnerable: false,
      status: null,
      severity: "error",
      message: `Request failed: ${err.message}`,
    };
  }
}

// ─── Step 4: Check Auth Endpoints ─────────────────────────────────────────────
/**
 * Also checks if the auth API is exposed and if user enumeration is possible.
 * For example, some projects accidentally expose the admin API.
 */
async function checkAuthEndpoints(supabaseUrl, anonKey) {
  const checks = [];

  // Check if the /auth/v1/admin/users endpoint is accessible (it shouldn't be with anon key)
  try {
    const res = await axios.get(`${supabaseUrl}/auth/v1/admin/users`, {
      timeout: 5000,
      headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}` },
      validateStatus: () => true,
    });

    checks.push({
      endpoint: "/auth/v1/admin/users",
      vulnerable: res.status === 200,
      status: res.status,
      severity: res.status === 200 ? "critical" : "safe",
      message:
        res.status === 200
          ? "CRITICAL: Admin user list is publicly accessible!"
          : "Admin endpoint correctly requires service_role key.",
    });
  } catch {
    checks.push({ endpoint: "/auth/v1/admin/users", severity: "error", message: "Could not reach auth endpoint." });
  }

  return checks;
}

// ─── Main Scanner Function ────────────────────────────────────────────────────
async function scanWithCredentials({ domainLabel, supabaseUrl, anonKey }) {
  const startTime = Date.now();
  const timings = {};
  const result = {
    domain: domainLabel,
    scannedAt: new Date().toISOString(),
    supabaseUrl,
    findings: [],
    authChecks: [],
    summary: {},
    durationMs: 0,
    timings,
  };

  // Step 1: Enumerate tables
  const enumerateStart = Date.now();
  const tables = await enumerateTables(supabaseUrl, anonKey);
  timings.enumerateMs = Date.now() - enumerateStart;
  result.tablesFound = tables.length;

  // Step 2: Test each table — run in parallel but cap concurrency to avoid rate limits
  console.log(`[Scanner] Testing RLS on ${tables.length} tables...`);
  const CONCURRENCY = Math.max(1, toNumber(process.env.SCAN_CONCURRENCY, 5));
  const testStart = Date.now();
  for (let i = 0; i < tables.length; i += CONCURRENCY) {
    const batch = tables.slice(i, i + CONCURRENCY);
    const batchResults = await Promise.all(
      batch.map((table) => testTableRLS(supabaseUrl, anonKey, table))
    );
    result.findings.push(...batchResults);
  }
  timings.testMs = Date.now() - testStart;

  // Step 3: Auth endpoint checks
  const authStart = Date.now();
  result.authChecks = await checkAuthEndpoints(supabaseUrl, anonKey);
  timings.authCheckMs = Date.now() - authStart;

  // Summary
  const vulnerable = result.findings.filter((f) => f.vulnerable);
  const critical = [...result.findings, ...result.authChecks].filter((f) => f.severity === "critical");

  result.summary = {
    totalTables: tables.length,
    vulnerableTables: vulnerable.length,
    criticalFindings: critical.length,
    riskLevel:
      critical.length > 0 ? "CRITICAL" :
      vulnerable.length > 0 ? "HIGH" :
      "SAFE",
  };

  result.durationMs = Date.now() - startTime;
  return result;
}

async function scanDomain(domain) {
  const extractStart = Date.now();
  const credentials = await extractSupabaseCredentials(domain);
  const result = await scanWithCredentials({
    domainLabel: domain,
    supabaseUrl: credentials.supabaseUrl,
    anonKey: credentials.anonKey,
  });
  if (result && result.timings) {
    result.timings.extractMs = Date.now() - extractStart;
  }
  return result;
}

module.exports = { scanDomain, scanWithCredentials, extractSupabaseCredentials };
