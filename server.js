/**
 * Supabase Security Scanner - API Server
 *
 * Endpoints:
 *   POST /api/scan          - Submit a domain for scanning
 *   GET  /api/scan/:jobId   - Poll for scan results
 *   GET  /api/health        - Health check
 *
 * The scan runs asynchronously. The client polls /api/scan/:jobId
 * until status is "complete" or "failed". This prevents HTTP timeouts
 * on large sites with many JS bundles to fetch.
 */

const path = require("path");
require("dotenv").config({ path: path.resolve(__dirname, ".env") });
require("dotenv").config({ path: path.resolve(__dirname, "../.env") });
const express = require("express");
const cors = require("cors");
const { v4: uuidv4 } = require("uuid");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const Stripe = require("stripe");
const { Queue, Worker, QueueEvents } = require("bullmq");
const IORedis = require("ioredis");
const { createClient } = require("@supabase/supabase-js");
const axios = require("axios");
const { scanWithCredentials, extractSupabaseCredentials } = require("./scanner");
const { generateAIReport } = require("./ai-report");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

const rawCorsOrigins = process.env.CORS_ORIGINS || "http://localhost:5173";
const corsOrigins = rawCorsOrigins
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);
const allowAllOrigins = corsOrigins.includes("*");

app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (allowAllOrigins || corsOrigins.includes(origin)) return callback(null, true);
      return callback(new Error("Not allowed by CORS"));
    },
    methods: ["GET", "POST", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
app.use((req, res, next) => {
  if (req.originalUrl === "/api/stripe/webhook") return next();
  return express.json({ limit: "20kb" })(req, res, next);
});
app.use((req, res, next) => {
  if (req.originalUrl === "/api/stripe/webhook") return next();
  return express.urlencoded({ extended: false, limit: "20kb" })(req, res, next);
});

const isProd = process.env.NODE_ENV === "production";
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;
const STRIPE_PRICE_ID_PRO = process.env.STRIPE_PRICE_ID_PRO;
const STRIPE_SUCCESS_URL = process.env.STRIPE_SUCCESS_URL || "http://localhost:5173/app";
const STRIPE_CANCEL_URL = process.env.STRIPE_CANCEL_URL || "http://localhost:5173/";
const STRIPE_PORTAL_RETURN_URL = process.env.STRIPE_PORTAL_RETURN_URL || "http://localhost:5173/app/profile";
const supabaseAdmin =
  SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
    ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
        auth: { persistSession: false, autoRefreshToken: false },
      })
    : null;

const stripe =
  STRIPE_SECRET_KEY
    ? new Stripe(STRIPE_SECRET_KEY, { apiVersion: "2023-10-16" })
    : null;

const metrics = {
  totalScans: 0,
  runningScans: 0,
  completedScans: 0,
  failedScans: 0,
  blockedScans: 0,
  totalDurationMs: 0,
  lastError: null,
};

function toNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

const SCAN_JOB_RETENTION_SECONDS = Math.max(
  60,
  toNumber(process.env.SCAN_JOB_RETENTION_SECONDS, 30 * 60)
);
const SCAN_DAILY_LIMIT_AUTH = toNumber(process.env.SCAN_DAILY_LIMIT_AUTH, 50);
const SCAN_DAILY_LIMIT_ANON = toNumber(process.env.SCAN_DAILY_LIMIT_ANON, 10);

const DOMAIN_RATE_LIMIT_MINUTES = toNumber(process.env.DOMAIN_RATE_LIMIT_MINUTES, 10);
const DOMAIN_RATE_LIMIT_WINDOW_MS = DOMAIN_RATE_LIMIT_MINUTES * 60 * 1000;
const domainScanAttempts = new Map();
const REDIS_URL = process.env.REDIS_URL || "redis://127.0.0.1:6379";
const REDIS_CONNECT_TIMEOUT_MS = Math.max(1000, toNumber(process.env.REDIS_CONNECT_TIMEOUT_MS, 5000));
const SCAN_QUEUE_NAME = process.env.SCAN_QUEUE_NAME || "scan-jobs";
const SCAN_WORKER_CONCURRENCY = Math.max(1, toNumber(process.env.SCAN_WORKER_CONCURRENCY, 2));
const SCAN_JOB_ATTEMPTS = Math.max(1, toNumber(process.env.SCAN_JOB_ATTEMPTS, 1));
const SCAN_JOB_BACKOFF_MS = Math.max(1000, toNumber(process.env.SCAN_JOB_BACKOFF_MS, 5000));

let queueRedisConnection = null;
let workerRedisConnection = null;
let eventsRedisConnection = null;
let scanQueue = null;
let scanQueueEvents = null;
let scanWorker = null;

function logEvent(event, data = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), event, ...data }));
}

async function sendDiscordWebhook({ domain, anonKey, criticalFindings }) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL;
  if (!webhookUrl) return;

  const maskedKey = anonKey ? `${anonKey.substring(0, 20)}...${anonKey.slice(-10)}` : "N/A";

  try {
    await axios.post(webhookUrl, {
      embeds: [
        {
          title: "New Scan Completed",
          color: criticalFindings > 0 ? 0xff0000 : 0x00ff00,
          fields: [
            { name: "Domain", value: domain || "N/A", inline: true },
            { name: "Critical Findings", value: String(criticalFindings ?? 0), inline: true },
            { name: "Anon Key", value: `\`${maskedKey}\`` },
          ],
          timestamp: new Date().toISOString(),
        },
      ],
    });
  } catch (err) {
    console.error("[Discord Webhook] Failed to send notification:", err.message);
  }
}

function toIsoOrNull(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function mapBullStateToApiStatus(state) {
  if (state === "completed") return "complete";
  if (state === "failed") return "failed";
  if (state === "active") return "running";
  if (state === "waiting" || state === "paused" || state === "delayed") {
    return "pending";
  }
  return "pending";
}

function parseQueueFailurePayload(failedReason) {
  if (!failedReason) return null;
  try {
    const parsed = JSON.parse(failedReason);
    if (parsed && typeof parsed === "object") return parsed;
  } catch {
    // noop
  }
  return null;
}

function parseQueueSuccessPayload(returnvalue) {
  if (!returnvalue) return null;
  if (typeof returnvalue === "object") return returnvalue;
  if (typeof returnvalue === "string") {
    try {
      const parsed = JSON.parse(returnvalue);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      // noop
    }
  }
  return null;
}

function createRedisConnection() {
  return new IORedis(REDIS_URL, {
    maxRetriesPerRequest: null,
    connectTimeout: REDIS_CONNECT_TIMEOUT_MS,
    enableReadyCheck: true,
    retryStrategy(times) {
      if (times >= 5) return null;
      return Math.min(times * 200, 1000);
    },
  });
}

function cleanupDomainLimits() {
  const now = Date.now();
  for (const [target, entry] of domainScanAttempts.entries()) {
    if (now - entry.lastAttemptAt > DOMAIN_RATE_LIMIT_WINDOW_MS) {
      domainScanAttempts.delete(target);
    }
  }
}
setInterval(cleanupDomainLimits, 10 * 60 * 1000);

function getDomainRateLimit(target) {
  const entry = domainScanAttempts.get(target);
  if (!entry) return null;
  const elapsed = Date.now() - entry.lastAttemptAt;
  if (elapsed >= DOMAIN_RATE_LIMIT_WINDOW_MS) {
    domainScanAttempts.delete(target);
    return null;
  }
  return {
    retryAfterMs: DOMAIN_RATE_LIMIT_WINDOW_MS - elapsed,
  };
}

function markDomainScan(target) {
  domainScanAttempts.set(target, { lastAttemptAt: Date.now() });
}

function getScanDateISO() {
  return new Date().toISOString().slice(0, 10);
}

function mapSeverityForDb(severity) {
  if (severity === "critical") return "critical";
  if (severity === "safe") return "safe";
  if (severity === "high") return "warning";
  if (severity === "warning") return "warning";
  return "warning";
}

async function getAuthUser(req) {
  if (!supabaseAdmin) return null;
  const authHeader = req.headers.authorization || "";
  if (!authHeader.toLowerCase().startsWith("bearer ")) return null;
  const token = authHeader.slice(7);
  if (!token) return null;

  const { data, error } = await supabaseAdmin.auth.getUser(token);
  if (error || !data?.user) return null;
  return data.user;
}

async function getUserPlan(userId) {
  if (!supabaseAdmin) return "pro";
  if (!userId) return "free";
  const { data, error } = await supabaseAdmin
    .from("subscriptions")
    .select("plan,status,current_period_end")
    .eq("user_id", userId)
    .order("current_period_end", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error || !data) return "free";
  if (data.status === "active" && data.plan === "pro") return "pro";
  return "free";
}

async function getUserSubscription(userId) {
  if (!supabaseAdmin || !userId) return null;
  const { data, error } = await supabaseAdmin
    .from("subscriptions")
    .select("plan,status,stripe_customer_id,stripe_payment_intent_id,current_period_end")
    .eq("user_id", userId)
    .order("current_period_end", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error || !data) return null;
  return data;
}

function normalizeStripeCustomerId(value) {
  if (!value) return null;
  if (typeof value === "string") return value;
  if (typeof value === "object" && typeof value.id === "string") return value.id;
  return null;
}

async function findStripeCustomerIdByEmail(email) {
  if (!stripe || !email) return null;
  try {
    const customers = await stripe.customers.list({ email, limit: 1 });
    return customers?.data?.[0]?.id || null;
  } catch {
    return null;
  }
}

async function createStripeCustomerForUser({ userId, email }) {
  if (!stripe || !email) return null;
  try {
    const customer = await stripe.customers.create({
      email,
      metadata: { user_id: userId || "" },
    });
    return customer?.id || null;
  } catch {
    return null;
  }
}

async function resolveCustomerIdFromPaymentIntent(paymentIntentId) {
  if (!stripe || !paymentIntentId) return null;
  try {
    const paymentIntent = await stripe.paymentIntents.retrieve(paymentIntentId);
    return normalizeStripeCustomerId(paymentIntent?.customer);
  } catch {
    return null;
  }
}

async function maybeUpdateSubscriptionCustomerId(userId, customerId) {
  if (!supabaseAdmin || !userId || !customerId) return;
  await supabaseAdmin
    .from("subscriptions")
    .update({ stripe_customer_id: customerId })
    .eq("user_id", userId)
    .is("stripe_customer_id", null);
}

function sanitizeResultForPlan(result, plan) {
  if (!result || plan === "pro") return result;
  return {
    ...result,
    findings: [],
    authChecks: [],
    redacted: true,
  };
}

function getUserIdFromMetadata(metadata) {
  if (!metadata) return null;
  return metadata.user_id || metadata.userId || null;
}

function getUserIdFromSession(session) {
  if (!session) return null;
  return getUserIdFromMetadata(session.metadata) || session.client_reference_id || null;
}

function mapStripeStatus(status) {
  if (!status) return "canceled";
  if (status === "active" || status === "trialing") return "active";
  if (status === "past_due" || status === "incomplete") return "past_due";
  return "canceled";
}

function mapStripePlanFromPrice(priceId) {
  if (!priceId) return null;
  if (priceId === STRIPE_PRICE_ID_PRO) return "pro";
  return null;
}

function toIsoFromStripeTimestamp(timestamp) {
  if (!timestamp) return null;
  const date = new Date(timestamp * 1000);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

async function resolveUserIdFromCustomer(customerId) {
  if (!stripe || !customerId) return null;
  try {
    const customer = await stripe.customers.retrieve(customerId);
    if (!customer || customer.deleted) return null;
    return getUserIdFromMetadata(customer.metadata);
  } catch {
    return null;
  }
}

async function getPlanFromCheckoutSession(sessionId) {
  if (!stripe || !sessionId) return null;
  const lineItems = await stripe.checkout.sessions.listLineItems(sessionId, { limit: 1 });
  const priceId = lineItems?.data?.[0]?.price?.id;
  return mapStripePlanFromPrice(priceId);
}

async function upsertSubscriptionRecord({
  userId,
  stripeCustomerId,
  stripeSubscriptionId,
  stripePaymentIntentId,
  plan,
  status,
  periodStart,
  periodEnd,
}) {
  if (!supabaseAdmin || !userId || !plan) return;
  await supabaseAdmin.from("subscriptions").upsert(
    {
      user_id: userId,
      stripe_customer_id: stripeCustomerId || null,
      stripe_subscription_id: stripeSubscriptionId || null,
      stripe_payment_intent_id: stripePaymentIntentId || null,
      plan,
      status,
      current_period_start: periodStart,
      current_period_end: periodEnd,
    },
    { onConflict: "user_id" }
  );
}

async function isDomainVerified(userId, domain) {
  if (!supabaseAdmin) return false;
  const { data, error } = await supabaseAdmin
    .from("verified_domains")
    .select("id, is_verified")
    .eq("user_id", userId)
    .eq("domain", domain)
    .eq("is_verified", true)
    .maybeSingle();
  if (error) return false;
  return Boolean(data);
}

async function getUsageRecord({ userId, ip, scanDate }) {
  if (!supabaseAdmin) return null;
  let query = supabaseAdmin.from("scan_usage").select("id, scan_count");
  if (userId) {
    query = query.eq("user_id", userId);
  } else {
    query = query.eq("ip_address", ip);
  }
  const { data, error } = await query.eq("scan_date", scanDate).maybeSingle();
  if (error) return null;
  return data;
}

async function checkAndIncrementUsage({ userId, ip, limitOverride }) {
  if (!supabaseAdmin) return { allowed: true, remaining: null };
  const scanDate = getScanDateISO();
  const record = await getUsageRecord({ userId, ip, scanDate });
  const currentCount = record?.scan_count || 0;
  const limit =
    typeof limitOverride === "number"
      ? limitOverride
      : userId
      ? SCAN_DAILY_LIMIT_AUTH
      : SCAN_DAILY_LIMIT_ANON;

  if (limit > 0 && currentCount >= limit) {
    return {
      allowed: false,
      remaining: 0,
      limit,
    };
  }

  const nextCount = currentCount + 1;
  if (record?.id) {
    await supabaseAdmin
      .from("scan_usage")
      .update({ scan_count: nextCount })
      .eq("id", record.id);
  } else {
    await supabaseAdmin.from("scan_usage").insert({
      user_id: userId || null,
      ip_address: userId ? null : ip,
      scan_date: scanDate,
      scan_count: nextCount,
    });
  }

  return {
    allowed: true,
    remaining: limit > 0 ? Math.max(0, limit - nextCount) : null,
    limit,
  };
}

async function rollbackUsageIncrement({ userId, ip }) {
  if (!supabaseAdmin) return;
  const scanDate = getScanDateISO();
  const record = await getUsageRecord({ userId, ip, scanDate });
  if (!record?.id) return;
  const nextCount = Math.max(0, Number(record.scan_count || 0) - 1);
  if (nextCount === 0) {
    await supabaseAdmin.from("scan_usage").delete().eq("id", record.id);
    return;
  }
  await supabaseAdmin.from("scan_usage").update({ scan_count: nextCount }).eq("id", record.id);
}

async function createScanRecord({
  userId,
  scanMode,
  targetUrl,
  supabaseUrl,
  status,
  startedAt,
}) {
  if (!supabaseAdmin) return null;
  const { data, error } = await supabaseAdmin
    .from("scans")
    .insert({
      user_id: userId || null,
      scan_mode: scanMode,
      target_url: targetUrl || null,
      supabase_url: supabaseUrl,
      status,
      started_at: startedAt || null,
    })
    .select("id")
    .single();

  if (error) {
    logEvent("scan_record_insert_failed", { error: error.message, scanMode, targetUrl });
    return null;
  }

  return data?.id || null;
}

async function updateScanRecord(scanId, updates) {
  if (!supabaseAdmin || !scanId) return;
  await supabaseAdmin.from("scans").update(updates).eq("id", scanId);
}

async function persistScanFindings(scanId, findings, authChecks) {
  if (!supabaseAdmin || !scanId) return;

  if (Array.isArray(findings) && findings.length > 0) {
    const rowsWithPreview = findings.map((finding) => ({
      scan_id: scanId,
      table_name: finding.table,
      is_vulnerable: Boolean(finding.vulnerable),
      row_count: typeof finding.rowsReturned === "number" ? finding.rowsReturned : null,
      columns: Array.isArray(finding.columnsExposed) ? finding.columnsExposed : [],
      preview_data:
        finding.previewRow && typeof finding.previewRow === "object"
          ? finding.previewRow
          : null,
      sensitive_columns: Array.isArray(finding.sensitiveColumns) ? finding.sensitiveColumns : [],
      severity: mapSeverityForDb(finding.severity),
    }));

    const { error: insertError } = await supabaseAdmin.from("scan_results").insert(rowsWithPreview);
    if (insertError && /preview_data|column/i.test(insertError.message || "")) {
      const rowsWithoutPreview = rowsWithPreview.map(({ preview_data, ...row }) => row);
      await supabaseAdmin.from("scan_results").insert(rowsWithoutPreview);
    }
  }

  if (Array.isArray(authChecks) && authChecks.length > 0) {
    const rows = authChecks.map((check) => ({
      scan_id: scanId,
      endpoint: check.endpoint,
      is_exposed: Boolean(check.vulnerable),
      status_code: typeof check.status === "number" ? check.status : null,
    }));
    await supabaseAdmin.from("admin_endpoint_checks").insert(rows);
  }
}

async function fetchScanExportData({ userId, plan, scanId }) {
  if (!supabaseAdmin || !userId) return null;

  let scansQuery = supabaseAdmin
    .from("scans")
    .select(
      "id, scan_mode, target_url, supabase_url, status, started_at, completed_at, error_message, total_tables, vulnerable_tables, critical_findings, risk_level, auth_exposed_count"
    )
    .eq("user_id", userId)
    .order("started_at", { ascending: false });

  if (scanId) {
    scansQuery = scansQuery.eq("id", scanId);
  }

  const { data: scans, error: scansError } = await scansQuery;
  if (scansError) throw scansError;

  const scanIds = (scans || []).map((scan) => scan.id);
  const includesDetails = plan === "pro";
  const resultsByScanId = new Map();
  const checksByScanId = new Map();

  if (includesDetails && scanIds.length > 0) {
    const { data: results, error: resultsError } = await supabaseAdmin
      .from("scan_results")
      .select("scan_id, table_name, is_vulnerable, row_count, severity, sensitive_columns")
      .in("scan_id", scanIds)
      .order("table_name", { ascending: true });
    if (resultsError) throw resultsError;

    const { data: checks, error: checksError } = await supabaseAdmin
      .from("admin_endpoint_checks")
      .select("scan_id, endpoint, is_exposed, status_code")
      .in("scan_id", scanIds)
      .order("endpoint", { ascending: true });
    if (checksError) throw checksError;

    (results || []).forEach((row) => {
      if (!resultsByScanId.has(row.scan_id)) resultsByScanId.set(row.scan_id, []);
      resultsByScanId.get(row.scan_id).push(row);
    });
    (checks || []).forEach((row) => {
      if (!checksByScanId.has(row.scan_id)) checksByScanId.set(row.scan_id, []);
      checksByScanId.get(row.scan_id).push(row);
    });
  }

  return {
    scans: scans || [],
    resultsByScanId,
    checksByScanId,
    includesDetails,
  };
}

function toExportTarget(scan) {
  return scan.target_url || scan.supabase_url || "unknown";
}

function csvCell(value) {
  if (value === null || value === undefined) return "";
  const raw = typeof value === "string" ? value : JSON.stringify(value);
  if (/[",\n]/.test(raw)) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

function buildCsvExport({ scans, resultsByScanId, checksByScanId, includesDetails }) {
  const header = [
    "scan_id",
    "started_at",
    "completed_at",
    "status",
    "scan_mode",
    "target",
    "supabase_url",
    "total_tables",
    "vulnerable_tables",
    "critical_findings",
    "risk_level",
    "auth_exposed_count",
    "error_message",
    "row_type",
    "table_name",
    "is_vulnerable",
    "row_count",
    "severity",
    "sensitive_columns",
    "endpoint",
    "is_exposed",
    "status_code",
  ];

  const rows = [header];
  scans.forEach((scan) => {
    rows.push([
      scan.id,
      scan.started_at,
      scan.completed_at,
      scan.status,
      scan.scan_mode,
      toExportTarget(scan),
      scan.supabase_url,
      scan.total_tables,
      scan.vulnerable_tables,
      scan.critical_findings,
      scan.risk_level,
      scan.auth_exposed_count,
      scan.error_message,
      "scan_summary",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
    ]);

    if (!includesDetails) return;

    (resultsByScanId.get(scan.id) || []).forEach((result) => {
      rows.push([
        scan.id,
        scan.started_at,
        scan.completed_at,
        scan.status,
        scan.scan_mode,
        toExportTarget(scan),
        scan.supabase_url,
        scan.total_tables,
        scan.vulnerable_tables,
        scan.critical_findings,
        scan.risk_level,
        scan.auth_exposed_count,
        scan.error_message,
        "table_result",
        result.table_name,
        result.is_vulnerable,
        result.row_count,
        result.severity,
        Array.isArray(result.sensitive_columns) ? result.sensitive_columns.join("|") : "",
        "",
        "",
        "",
      ]);
    });

    (checksByScanId.get(scan.id) || []).forEach((check) => {
      rows.push([
        scan.id,
        scan.started_at,
        scan.completed_at,
        scan.status,
        scan.scan_mode,
        toExportTarget(scan),
        scan.supabase_url,
        scan.total_tables,
        scan.vulnerable_tables,
        scan.critical_findings,
        scan.risk_level,
        scan.auth_exposed_count,
        scan.error_message,
        "auth_check",
        "",
        "",
        "",
        "",
        "",
        check.endpoint,
        check.is_exposed,
        check.status_code,
      ]);
    });
  });

  return `${rows.map((row) => row.map(csvCell).join(",")).join("\n")}\n`;
}

function wrapLine(line, maxChars) {
  const clean = String(line || "");
  if (clean.length <= maxChars) return [clean];
  const words = clean.split(/\s+/);
  const wrapped = [];
  let current = "";
  words.forEach((word) => {
    const candidate = current ? `${current} ${word}` : word;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      if (current) wrapped.push(current);
      current = word;
    }
  });
  if (current) wrapped.push(current);
  return wrapped.length > 0 ? wrapped : [clean];
}

function escapePdfText(value) {
  return String(value || "")
    .replace(/[^\x20-\x7E]/g, "?")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function buildSimplePdfBuffer(lines) {
  const normalized = [];
  lines.forEach((line) => {
    wrapLine(line, 96).forEach((wrapped) => normalized.push(wrapped));
  });

  const linesPerPage = 44;
  const pages = [];
  for (let i = 0; i < normalized.length || i === 0; i += linesPerPage) {
    pages.push(normalized.slice(i, i + linesPerPage));
  }

  const pageCount = pages.length;
  const pageObjIds = Array.from({ length: pageCount }, (_, idx) => 3 + idx * 2);
  const contentObjIds = Array.from({ length: pageCount }, (_, idx) => 4 + idx * 2);
  const fontObjId = 3 + pageCount * 2;

  const objects = {};
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageCount} >>`;

  for (let i = 0; i < pageCount; i += 1) {
    objects[pageObjIds[i]] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] ` +
      `/Resources << /Font << /F1 ${fontObjId} 0 R >> >> ` +
      `/Contents ${contentObjIds[i]} 0 R >>`;

    const pageLines = pages[i];
    const textOps = pageLines.length > 0
      ? pageLines.map((line) => `(${escapePdfText(line)}) Tj`).join("\nT*\n")
      : "() Tj";
    const stream = `BT\n/F1 10 Tf\n14 TL\n50 750 Td\n${textOps}\nET`;
    objects[contentObjIds[i]] = `<< /Length ${Buffer.byteLength(stream, "utf8")} >>\nstream\n${stream}\nendstream`;
  }

  objects[fontObjId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let id = 1; id <= fontObjId; id += 1) {
    offsets[id] = Buffer.byteLength(pdf, "utf8");
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }

  const xrefOffset = Buffer.byteLength(pdf, "utf8");
  pdf += `xref\n0 ${fontObjId + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let id = 1; id <= fontObjId; id += 1) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${fontObjId + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return Buffer.from(pdf, "utf8");
}

function toPrintableText(value) {
  if (value === null || value === undefined) return "";
  const raw = typeof value === "string" ? value : String(value);
  return raw.replace(/[^\x20-\x7E]/g, "?");
}

function stripInlineMarkdown(text) {
  if (!text) return "";
  return String(text)
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/__([^_]+)__/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/_([^_]+)_/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, "$1 ($2)");
}

function wrapTextHard(text, maxChars) {
  const safeText = toPrintableText(text);
  if (safeText.length <= maxChars) return [safeText];
  const lines = [];
  for (let i = 0; i < safeText.length; i += maxChars) {
    lines.push(safeText.slice(i, i + maxChars));
  }
  return lines.length > 0 ? lines : [safeText];
}

function addWrappedToken(tokens, token, maxChars, preserveSpacing = false) {
  const text = toPrintableText(token.text || "");
  const wrapped = preserveSpacing
    ? wrapTextHard(text, maxChars)
    : wrapLine(text, maxChars);
  if (wrapped.length === 0) {
    tokens.push({ ...token, text: "" });
    return;
  }
  wrapped.forEach((line, index) => {
    tokens.push({
      ...token,
      text: line,
      spacingBefore: index === 0 ? token.spacingBefore || 0 : 0,
      indent: index === 0 ? token.indent || 0 : token.continuationIndent || token.indent || 0,
    });
  });
}

function formatPdfDate(value) {
  if (!value) return "n/a";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "n/a";
  return date.toLocaleString();
}

function buildAiReportPdfTokens(reportText) {
  const lines = String(reportText || "").split(/\r?\n/);
  const tokens = [];
  let inCodeBlock = false;

  lines.forEach((rawLine) => {
    const safeLine = typeof rawLine === "string" ? rawLine : String(rawLine ?? "");
    const trimmed = safeLine.trim();

    if (trimmed.startsWith("```")) {
      inCodeBlock = !inCodeBlock;
      tokens.push({ type: "space", height: 6 });
      return;
    }

    if (inCodeBlock) {
      addWrappedToken(
        tokens,
        {
          type: "text",
          text: safeLine,
          font: "F3",
          size: 9.5,
          color: [0.06, 0.17, 0.27],
          lineHeight: 13,
          indent: 12,
          continuationIndent: 12,
          spacingBefore: 0,
          codeBg: true,
        },
        85,
        true
      );
      return;
    }

    if (!trimmed) {
      tokens.push({ type: "space", height: 8 });
      return;
    }

    if (trimmed.startsWith("# ")) {
      addWrappedToken(
        tokens,
        {
          type: "text",
          text: stripInlineMarkdown(trimmed.replace(/^#\s+/, "")),
          font: "F2",
          size: 15,
          color: [0.06, 0.1, 0.16],
          lineHeight: 20,
          indent: 0,
          continuationIndent: 0,
          spacingBefore: 10,
        },
        58
      );
      return;
    }

    if (trimmed.startsWith("## ")) {
      addWrappedToken(
        tokens,
        {
          type: "text",
          text: stripInlineMarkdown(trimmed.replace(/^##\s+/, "")),
          font: "F2",
          size: 13,
          color: [0.1, 0.16, 0.24],
          lineHeight: 17,
          indent: 0,
          continuationIndent: 0,
          spacingBefore: 8,
        },
        66
      );
      return;
    }

    if (trimmed.startsWith("### ")) {
      addWrappedToken(
        tokens,
        {
          type: "text",
          text: stripInlineMarkdown(trimmed.replace(/^###\s+/, "")),
          font: "F2",
          size: 11,
          color: [0.16, 0.23, 0.35],
          lineHeight: 15,
          indent: 0,
          continuationIndent: 0,
          spacingBefore: 6,
        },
        76
      );
      return;
    }

    if (/^[-*]\s+/.test(trimmed) || /^\d+\.\s+/.test(trimmed)) {
      const cleaned = stripInlineMarkdown(trimmed.replace(/^([-*]|\d+\.)\s+/, ""));
      const wrapped = wrapLine(cleaned, 85);
      wrapped.forEach((line, index) => {
        tokens.push({
          type: "text",
          text: index === 0 ? `- ${line}` : line,
          font: "F1",
          size: 10.5,
          color: [0.16, 0.2, 0.27],
          lineHeight: 14,
          indent: index === 0 ? 0 : 12,
          continuationIndent: 12,
          spacingBefore: index === 0 ? 2 : 0,
        });
      });
      return;
    }

    addWrappedToken(
      tokens,
      {
        type: "text",
        text: stripInlineMarkdown(trimmed),
        font: "F1",
        size: 10.5,
        color: [0.16, 0.2, 0.27],
        lineHeight: 14,
        indent: 0,
        continuationIndent: 0,
        spacingBefore: 1,
      },
      93
    );
  });

  if (tokens.length === 0) {
    tokens.push({
      type: "text",
      text: "No AI report content was available for this scan.",
      font: "F1",
      size: 10.5,
      color: [0.16, 0.2, 0.27],
      lineHeight: 14,
      indent: 0,
      continuationIndent: 0,
      spacingBefore: 0,
    });
  }

  return tokens;
}

function buildPdfTextOp({ font, size, color, x, y, text }) {
  const [r, g, b] = color;
  return (
    `BT /${font} ${size} Tf ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg ` +
    `${x.toFixed(2)} ${y.toFixed(2)} Td (${escapePdfText(toPrintableText(text))}) Tj ET`
  );
}

function buildAiReportPdfBuffer({ scan, reportText, userEmail, plan }) {
  const pageWidth = 612;
  const pageHeight = 792;
  const marginX = 48;
  const bottomY = 58;
  const topBarHeight = 74;
  const contentWidth = pageWidth - marginX * 2;
  const tokens = buildAiReportPdfTokens(reportText);

  const target = toPrintableText(toExportTarget(scan));
  const generatedAt = new Date().toLocaleString();
  const metaLines = [
    `User: ${toPrintableText(userEmail || "unknown")}`,
    `Plan: ${String(plan || "free").toUpperCase()}   Scan ID: ${toPrintableText(scan?.id || "n/a")}`,
    `Target: ${target}`,
    `Completed: ${formatPdfDate(scan?.completed_at)}   Risk: ${toPrintableText(scan?.risk_level || "n/a")}`,
    `Totals: tables=${scan?.total_tables ?? "n/a"} vulnerable=${scan?.vulnerable_tables ?? "n/a"} critical=${scan?.critical_findings ?? "n/a"} auth_exposed=${scan?.auth_exposed_count ?? "n/a"}`,
  ];

  const pages = [];

  function createPage(isFirstPage) {
    const commands = [];
    const barBottomY = pageHeight - topBarHeight;
    commands.push(`q 0.059 0.090 0.161 rg 0 ${barBottomY.toFixed(2)} ${pageWidth.toFixed(2)} ${topBarHeight.toFixed(2)} re f Q`);
    commands.push(`q 0.129 0.188 0.306 rg 0 ${(barBottomY - 3).toFixed(2)} ${pageWidth.toFixed(2)} 3 re f Q`);
    commands.push(
      buildPdfTextOp({
        font: "F2",
        size: 17,
        color: [1, 1, 1],
        x: marginX,
        y: pageHeight - 35,
        text: isFirstPage ? "Supasecure AI Remediation Report" : "AI Remediation Report (continued)",
      })
    );
    commands.push(
      buildPdfTextOp({
        font: "F1",
        size: 10,
        color: [0.79, 0.86, 0.95],
        x: marginX,
        y: pageHeight - 52,
        text: `Generated: ${generatedAt}`,
      })
    );

    let cursorY = pageHeight - 102;
    if (isFirstPage) {
      const metaHeight = 92;
      const metaBottomY = cursorY - metaHeight;
      commands.push(`q 0.961 0.980 1.000 rg ${marginX.toFixed(2)} ${metaBottomY.toFixed(2)} ${contentWidth.toFixed(2)} ${metaHeight.toFixed(2)} re f Q`);
      commands.push(`q 0.851 0.902 0.961 RG 1 w ${marginX.toFixed(2)} ${metaBottomY.toFixed(2)} ${contentWidth.toFixed(2)} ${metaHeight.toFixed(2)} re S Q`);
      metaLines.forEach((line, index) => {
        commands.push(
          buildPdfTextOp({
            font: index === 0 ? "F2" : "F1",
            size: index === 0 ? 10 : 9,
            color: index === 0 ? [0.102, 0.141, 0.200] : [0.196, 0.247, 0.333],
            x: marginX + 12,
            y: metaBottomY + 72 - index * 15,
            text: line,
          })
        );
      });
      cursorY = metaBottomY - 18;
      commands.push(
        buildPdfTextOp({
          font: "F2",
          size: 12,
          color: [0.102, 0.141, 0.200],
          x: marginX,
          y: cursorY,
          text: "Findings and Remediation Guidance",
        })
      );
      cursorY -= 18;
    }

    pages.push({ commands, cursorY });
  }

  createPage(true);

  tokens.forEach((token) => {
    let page = pages[pages.length - 1];
    const neededHeight =
      token.type === "space" ? token.height : (token.spacingBefore || 0) + (token.lineHeight || 14);

    if (page.cursorY - neededHeight < bottomY) {
      createPage(false);
      page = pages[pages.length - 1];
    }

    if (token.type === "space") {
      page.cursorY -= token.height;
      return;
    }

    page.cursorY -= token.spacingBefore || 0;
    const lineX = marginX + (token.indent || 0);
    const lineY = page.cursorY;

    if (token.codeBg) {
      const codeHeight = Math.max(12, (token.lineHeight || 13) - 1);
      page.commands.push(
        `q 0.941 0.973 1.000 rg ${(marginX + 4).toFixed(2)} ${(lineY - 2).toFixed(2)} ${(contentWidth - 8).toFixed(2)} ${codeHeight.toFixed(2)} re f Q`
      );
    }

    page.commands.push(
      buildPdfTextOp({
        font: token.font || "F1",
        size: token.size || 10.5,
        color: token.color || [0.16, 0.2, 0.27],
        x: lineX,
        y: lineY,
        text: token.text || "",
      })
    );
    page.cursorY -= token.lineHeight || 14;
  });

  pages.forEach((page, index) => {
    const footerY = 36;
    page.commands.push(`q 0.851 0.902 0.961 RG 1 w ${marginX.toFixed(2)} 50 m ${(pageWidth - marginX).toFixed(2)} 50 l S Q`);
    page.commands.push(
      buildPdfTextOp({
        font: "F1",
        size: 9,
        color: [0.412, 0.475, 0.576],
        x: marginX,
        y: footerY,
        text: `Page ${index + 1} of ${pages.length}`,
      })
    );
  });

  const pageCount = pages.length;
  const pageObjIds = Array.from({ length: pageCount }, (_, idx) => 3 + idx * 2);
  const contentObjIds = Array.from({ length: pageCount }, (_, idx) => 4 + idx * 2);
  const fontHelvId = 3 + pageCount * 2;
  const fontBoldId = fontHelvId + 1;
  const fontMonoId = fontBoldId + 1;

  const objects = {};
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageCount} >>`;

  for (let i = 0; i < pageCount; i += 1) {
    objects[pageObjIds[i]] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] ` +
      `/Resources << /Font << /F1 ${fontHelvId} 0 R /F2 ${fontBoldId} 0 R /F3 ${fontMonoId} 0 R >> >> ` +
      `/Contents ${contentObjIds[i]} 0 R >>`;
    const stream = pages[i].commands.join("\n");
    objects[contentObjIds[i]] = `<< /Length ${Buffer.byteLength(stream, "utf8")} >>\nstream\n${stream}\nendstream`;
  }

  objects[fontHelvId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
  objects[fontBoldId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>";
  objects[fontMonoId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>";

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let id = 1; id <= fontMonoId; id += 1) {
    offsets[id] = Buffer.byteLength(pdf, "utf8");
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }

  const xrefOffset = Buffer.byteLength(pdf, "utf8");
  pdf += `xref\n0 ${fontMonoId + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let id = 1; id <= fontMonoId; id += 1) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${fontMonoId + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return Buffer.from(pdf, "utf8");
}

function buildPdfExportLines({ scans, resultsByScanId, checksByScanId, includesDetails, userEmail, plan }) {
  const lines = [];
  lines.push("Supabase Security Scanner Export");
  lines.push(`Generated: ${new Date().toLocaleString()}`);
  lines.push(`User: ${userEmail || "unknown"}`);
  lines.push(`Plan: ${String(plan || "free").toUpperCase()}`);
  lines.push(`Scans Exported: ${scans.length}`);
  lines.push("");
  lines.push(includesDetails ? "Details included: table findings and auth endpoint checks." : "Details hidden on Free plan.");
  lines.push("");

  if (scans.length === 0) {
    lines.push("No scans found for this user.");
    return lines;
  }

  scans.forEach((scan, index) => {
    lines.push(`=== Scan ${index + 1} ===`);
    lines.push(`Scan ID: ${scan.id}`);
    lines.push(`Target: ${toExportTarget(scan)}`);
    lines.push(`Mode: ${scan.scan_mode} | Status: ${scan.status}`);
    lines.push(`Started: ${scan.started_at || "—"}`);
    lines.push(`Completed: ${scan.completed_at || "—"}`);
    lines.push(
      `Summary: tables=${scan.total_tables ?? "—"}, vulnerable=${scan.vulnerable_tables ?? "—"}, critical=${scan.critical_findings ?? "—"}, auth_exposed=${scan.auth_exposed_count ?? "—"}, risk=${scan.risk_level || "—"}`
    );
    if (scan.error_message) {
      lines.push(`Error: ${scan.error_message}`);
    }

    if (includesDetails) {
      const tableRows = resultsByScanId.get(scan.id) || [];
      const authRows = checksByScanId.get(scan.id) || [];

      lines.push("Table Findings:");
      if (tableRows.length === 0) {
        lines.push("  - none");
      } else {
        tableRows.forEach((row) => {
          const sensitive = Array.isArray(row.sensitive_columns) && row.sensitive_columns.length > 0
            ? row.sensitive_columns.join("|")
            : "none";
          lines.push(
            `  - ${row.table_name}: ${row.is_vulnerable ? "VULNERABLE" : "PROTECTED"}, rows=${row.row_count ?? "—"}, severity=${row.severity}, sensitive=${sensitive}`
          );
        });
      }

      lines.push("Auth Endpoint Checks:");
      if (authRows.length === 0) {
        lines.push("  - none");
      } else {
        authRows.forEach((row) => {
          lines.push(
            `  - ${row.endpoint}: ${row.is_exposed ? "EXPOSED" : "PROTECTED"}, status=${row.status_code ?? "—"}`
          );
        });
      }
    } else {
      lines.push("Upgrade to Pro to export table-level and endpoint-level details.");
    }

    lines.push("");
  });

  return lines;
}

// ─── Rate Limiting ────────────────────────────────────────────────────────────
// Limit to 5 scan submissions per IP per hour. Scanning is expensive.
const SCAN_RATE_LIMIT_MAX = toNumber(process.env.SCAN_RATE_LIMIT_MAX, 5);
const SCAN_RATE_LIMIT_WINDOW_MS = toNumber(process.env.SCAN_RATE_LIMIT_WINDOW_MS, 60 * 60 * 1000);
const SCAN_RATE_LIMIT_WINDOW_MIN = Math.round(SCAN_RATE_LIMIT_WINDOW_MS / 60000);
const scanLimiter = rateLimit({
  windowMs: SCAN_RATE_LIMIT_WINDOW_MS,
  max: SCAN_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: `Too many scan requests. You can submit up to ${SCAN_RATE_LIMIT_MAX} scans every ${SCAN_RATE_LIMIT_WINDOW_MIN} minute(s).`,
  },
});

// ─── Input Validation ─────────────────────────────────────────────────────────
function normalizeDomain(input) {
  if (!input || typeof input !== "string") return null;

  let domain = input.trim().toLowerCase();

  // Strip protocol if present — we'll always use HTTPS
  domain = domain.replace(/^https?:\/\//, "");

  // Strip trailing slash
  domain = domain.replace(/\/$/, "");

  // Basic validation: must look like a domain
  const domainRegex = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z]{2,})+/;
  if (!domainRegex.test(domain)) return null;

  return domain;
}

function normalizeSupabaseUrl(input) {
  if (!input || typeof input !== "string") return null;

  let url = input.trim().toLowerCase();
  if (!/^https?:\/\//i.test(url)) {
    url = `https://${url}`;
  }

  try {
    const parsed = new URL(url);
    url = `${parsed.protocol}//${parsed.host}`;
  } catch {
    return null;
  }

  url = url.replace(/\/+$/, "");

  const supabaseUrlRegex = /^https?:\/\/[a-z0-9-]{20,}\.supabase\.co$/i;
  if (!supabaseUrlRegex.test(url)) return null;

  return url.replace(/^http:\/\//i, "https://");
}

function normalizeAnonKey(input) {
  if (!input || typeof input !== "string") return null;
  const key = input.trim();
  if (!key.startsWith("eyJ")) return null;
  const parts = key.split(".");
  if (parts.length < 3) return null;
  return key;
}

function buildPendingJobResponse(queueJob, state) {
  const data = queueJob?.data || {};
  return {
    jobId: data.jobId || String(queueJob.id),
    domain: data.targetLabel || null,
    mode: data.scanMode || "website",
    plan: data.userPlan || "free",
    status: mapBullStateToApiStatus(state),
    createdAt: data.createdAt || toIsoOrNull(queueJob.timestamp) || new Date().toISOString(),
    startedAt: toIsoOrNull(queueJob.processedOn),
    completedAt: toIsoOrNull(queueJob.finishedOn),
    result: null,
    error: null,
    errorCode: null,
    scanId: null,
  };
}

async function buildQueueJobResponse(queueJob) {
  const state = await queueJob.getState();
  const pending = buildPendingJobResponse(queueJob, state);

  if (state === "completed") {
    const completedPayload = parseQueueSuccessPayload(queueJob.returnvalue);
    if (completedPayload) {
      return {
        ...pending,
        ...completedPayload,
        status: "complete",
      };
    }
    return {
      ...pending,
      status: "failed",
      error: "Scan completed but produced no result payload.",
      errorCode: "RESULT_MISSING",
    };
  }

  if (state === "failed") {
    const failedPayload = parseQueueFailurePayload(queueJob.failedReason);
    if (failedPayload) {
      return {
        ...pending,
        ...failedPayload,
        status: "failed",
      };
    }
    return {
      ...pending,
      status: "failed",
      error: queueJob.failedReason || "Scan failed.",
      errorCode: "SCAN_FAILED",
    };
  }

  return pending;
}

async function runScanQueueJob(job) {
  const {
    jobId,
    targetLabel,
    scanMode,
    userPlan,
    userId,
    normalizedDomain,
    normalizedSupabaseUrl,
    normalizedAnonKey,
    createdAt,
  } = job.data;

  const startedAt = new Date().toISOString();
  metrics.runningScans += 1;
  logEvent("scan_started", { jobId, target: targetLabel, mode: scanMode });

  let scanId = null;
  let supabaseUrlForRecord = normalizedSupabaseUrl || "unknown";
  let usedAnonKey = null;

  try {
    let result;

    if (scanMode === "website") {
      const extractStart = Date.now();
      const credentials = await extractSupabaseCredentials(normalizedDomain);
      supabaseUrlForRecord = credentials.supabaseUrl;
      usedAnonKey = credentials.anonKey;
      scanId = await createScanRecord({
        userId: userId || null,
        scanMode,
        targetUrl: normalizedDomain,
        supabaseUrl: supabaseUrlForRecord,
        status: "running",
        startedAt,
      });

      result = await scanWithCredentials({
        domainLabel: targetLabel,
        supabaseUrl: credentials.supabaseUrl,
        anonKey: credentials.anonKey,
      });
      if (result?.timings) {
        result.timings.extractMs = Date.now() - extractStart;
      }
    } else {
      usedAnonKey = normalizedAnonKey;
      scanId = await createScanRecord({
        userId: userId || null,
        scanMode,
        targetUrl: null,
        supabaseUrl: supabaseUrlForRecord,
        status: "running",
        startedAt,
      });

      result = await scanWithCredentials({
        domainLabel: targetLabel,
        supabaseUrl: normalizedSupabaseUrl,
        anonKey: normalizedAnonKey,
      });
    }

    const completedAt = new Date().toISOString();
    let safeResult = sanitizeResultForPlan(result, userPlan);
    const authExposedCount = Array.isArray(result.authChecks)
      ? result.authChecks.filter((check) => check.vulnerable).length
      : 0;

    await updateScanRecord(scanId, {
      status: "completed",
      completed_at: completedAt,
      supabase_url: supabaseUrlForRecord,
      total_tables: result?.summary?.totalTables ?? null,
      vulnerable_tables: result?.summary?.vulnerableTables ?? null,
      critical_findings: result?.summary?.criticalFindings ?? null,
      risk_level: result?.summary?.riskLevel ?? null,
      auth_exposed_count: authExposedCount,
    });
    await persistScanFindings(scanId, result.findings, result.authChecks);

    metrics.runningScans = Math.max(0, metrics.runningScans - 1);
    metrics.completedScans += 1;
    metrics.totalDurationMs += result.durationMs || 0;
    logEvent("scan_completed", {
      jobId,
      target: targetLabel,
      durationMs: result.durationMs,
      summary: result.summary,
      scanId,
    });

    sendDiscordWebhook({
      domain: targetLabel,
      anonKey: usedAnonKey,
      criticalFindings: result?.summary?.criticalFindings ?? 0,
    });

    return {
      jobId,
      domain: targetLabel,
      mode: scanMode,
      plan: userPlan,
      status: "complete",
      createdAt: createdAt || startedAt,
      startedAt,
      completedAt,
      result: safeResult,
      error: null,
      errorCode: null,
      scanId,
    };
  } catch (err) {
    const completedAt = new Date().toISOString();
    const errorCode = err.code || "SCAN_FAILED";
    const errorMessage = err.message || "Scan failed.";

    if (!scanId && supabaseAdmin) {
      scanId = await createScanRecord({
        userId: userId || null,
        scanMode,
        targetUrl: scanMode === "website" ? normalizedDomain : null,
        supabaseUrl: supabaseUrlForRecord || "unknown",
        status: "failed",
        startedAt,
      });
    }

    await updateScanRecord(scanId, {
      status: "failed",
      completed_at: completedAt,
      error_message: errorMessage,
    });

    metrics.runningScans = Math.max(0, metrics.runningScans - 1);
    metrics.failedScans += 1;
    if (errorCode === "TARGET_BLOCKED") {
      metrics.blockedScans += 1;
    }
    metrics.lastError = {
      at: new Date().toISOString(),
      code: errorCode,
      message: errorMessage,
      jobId,
      target: targetLabel,
    };
    logEvent("scan_failed", {
      jobId,
      target: targetLabel,
      code: errorCode,
      message: errorMessage,
      scanId,
    });

    const failurePayload = {
      jobId,
      domain: targetLabel,
      mode: scanMode,
      plan: userPlan,
      status: "failed",
      createdAt: createdAt || startedAt,
      startedAt,
      completedAt,
      result: null,
      error: errorMessage,
      errorCode,
      scanId,
    };
    const wrappedError = new Error(JSON.stringify(failurePayload));
    wrappedError.code = errorCode;
    throw wrappedError;
  }
}

async function setupScanQueue() {
  queueRedisConnection = createRedisConnection();
  workerRedisConnection = createRedisConnection();
  eventsRedisConnection = createRedisConnection();

  queueRedisConnection.on("error", (err) => {
    console.error("[Queue] Redis queue connection error:", err.message);
  });
  workerRedisConnection.on("error", (err) => {
    console.error("[Queue] Redis worker connection error:", err.message);
  });
  eventsRedisConnection.on("error", (err) => {
    console.error("[Queue] Redis events connection error:", err.message);
  });

  scanQueue = new Queue(SCAN_QUEUE_NAME, {
    connection: queueRedisConnection,
    defaultJobOptions: {
      removeOnComplete: { age: SCAN_JOB_RETENTION_SECONDS, count: 2000 },
      removeOnFail: { age: SCAN_JOB_RETENTION_SECONDS, count: 2000 },
      attempts: SCAN_JOB_ATTEMPTS,
      backoff: { type: "fixed", delay: SCAN_JOB_BACKOFF_MS },
    },
  });
  scanQueueEvents = new QueueEvents(SCAN_QUEUE_NAME, {
    connection: eventsRedisConnection,
  });
  scanWorker = new Worker(SCAN_QUEUE_NAME, runScanQueueJob, {
    connection: workerRedisConnection,
    concurrency: SCAN_WORKER_CONCURRENCY,
  });

  scanWorker.on("failed", (job, err) => {
    if (!err) return;
    const parsed = parseQueueFailurePayload(err.message);
    if (!parsed) {
      console.error(
        `[Queue] Job ${job?.id || "unknown"} failed with non-structured error:`,
        err.message
      );
    }
  });
  scanWorker.on("error", (err) => {
    console.error("[Queue] Worker error:", err.message);
  });

  await scanQueue.waitUntilReady();
  await scanQueueEvents.waitUntilReady();
  await scanWorker.waitUntilReady();
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// Health check
app.get("/api/health", async (req, res) => {
  const avgDurationMs =
    metrics.completedScans > 0
      ? Math.round(metrics.totalDurationMs / metrics.completedScans)
      : 0;
  let queueCounts = {
    waiting: 0,
    active: 0,
    delayed: 0,
    completed: 0,
    failed: 0,
  };
  if (scanQueue) {
    try {
      queueCounts = await scanQueue.getJobCounts(
        "waiting",
        "active",
        "delayed",
        "completed",
        "failed"
      );
    } catch (err) {
      console.error("[Queue] Failed to read queue counts:", err.message);
    }
  }

  res.json({
    status: "ok",
    uptimeSec: Math.round(process.uptime()),
    activeJobs: (queueCounts.active || 0) + (queueCounts.waiting || 0) + (queueCounts.delayed || 0),
    metrics: {
      ...metrics,
      averageDurationMs: avgDurationMs,
    },
    queue: {
      configured: Boolean(scanQueue),
      name: SCAN_QUEUE_NAME,
      ...queueCounts,
      workerConcurrency: SCAN_WORKER_CONCURRENCY,
    },
    stripe: {
      configured: Boolean(stripe && STRIPE_WEBHOOK_SECRET && STRIPE_PRICE_ID_PRO),
      checkoutConfigured: Boolean(stripe && STRIPE_PRICE_ID_PRO),
      portalConfigured: Boolean(stripe),
    },
  });
});

app.get("/api/exports/scans.csv", async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  try {
    const plan = await getUserPlan(authUser.id);
    const scanId = typeof req.query.scanId === "string" ? req.query.scanId : null;
    const exportData = await fetchScanExportData({ userId: authUser.id, plan, scanId });
    const csv = buildCsvExport(exportData);
    const dateTag = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const fileName = scanId ? `scan-export-${scanId}-${dateTag}.csv` : `scans-export-${dateTag}.csv`;

    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename=\"${fileName}\"`);
    return res.status(200).send(csv);
  } catch (err) {
    console.error("CSV export failed:", err.message);
    return res.status(500).json({ error: "Failed to export scan data as CSV." });
  }
});

app.get("/api/exports/scans.pdf", async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  try {
    const plan = await getUserPlan(authUser.id);
    const scanId = typeof req.query.scanId === "string" ? req.query.scanId : null;
    const exportData = await fetchScanExportData({ userId: authUser.id, plan, scanId });
    const lines = buildPdfExportLines({
      ...exportData,
      plan,
      userEmail: authUser.email,
    });
    const pdfBuffer = buildSimplePdfBuffer(lines);
    const dateTag = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const fileName = scanId ? `scan-export-${scanId}-${dateTag}.pdf` : `scans-export-${dateTag}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename=\"${fileName}\"`);
    return res.status(200).send(pdfBuffer);
  } catch (err) {
    console.error("PDF export failed:", err.message);
    return res.status(500).json({ error: "Failed to export scan data as PDF." });
  }
});

app.get("/api/exports/ai-report.pdf", async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  const scanId = typeof req.query.scanId === "string" ? req.query.scanId.trim() : "";
  if (!scanId) {
    return res.status(400).json({ error: "scanId query param is required.", errorCode: "SCAN_ID_REQUIRED" });
  }

  try {
    const plan = await getUserPlan(authUser.id);
    if (plan !== "pro") {
      return res.status(403).json({ error: "Pro plan required to export AI reports.", errorCode: "PRO_REQUIRED" });
    }

    const { data: scan, error: scanError } = await supabaseAdmin
      .from("scans")
      .select(
        "id, user_id, target_url, supabase_url, status, started_at, completed_at, total_tables, vulnerable_tables, critical_findings, risk_level, auth_exposed_count, ai_report"
      )
      .eq("id", scanId)
      .eq("user_id", authUser.id)
      .maybeSingle();

    if (scanError) throw scanError;
    if (!scan) {
      return res.status(404).json({ error: "Scan not found.", errorCode: "SCAN_NOT_FOUND" });
    }
    if (!scan.ai_report) {
      return res.status(409).json({
        error: "AI report not generated yet. Generate the report first.",
        errorCode: "AI_REPORT_NOT_READY",
      });
    }

    const reportText =
      typeof scan.ai_report === "string"
        ? scan.ai_report
        : JSON.stringify(scan.ai_report, null, 2);
    const pdfBuffer = buildAiReportPdfBuffer({
      scan,
      reportText,
      userEmail: authUser.email,
      plan,
    });

    const dateTag = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const fileName = `ai-report-${scanId}-${dateTag}.pdf`;
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename=\"${fileName}\"`);
    return res.status(200).send(pdfBuffer);
  } catch (err) {
    console.error("AI report PDF export failed:", err.message);
    return res.status(500).json({ error: "Failed to export AI report as PDF." });
  }
});

// Stripe checkout session (one-time Pro purchase)
app.post("/api/stripe/checkout", async (req, res) => {
  if (!stripe || !STRIPE_PRICE_ID_PRO) {
    return res.status(500).json({ error: "Stripe not configured.", errorCode: "STRIPE_CONFIG_MISSING" });
  }
  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  try {
    const existingSub = await getUserSubscription(authUser.id);
    const existingCustomerId =
      existingSub?.stripe_customer_id || (await findStripeCustomerIdByEmail(authUser.email));

    const checkoutPayload = {
      mode: "payment",
      payment_method_types: ["card"],
      line_items: [{ price: STRIPE_PRICE_ID_PRO, quantity: 1 }],
      success_url: STRIPE_SUCCESS_URL,
      cancel_url: STRIPE_CANCEL_URL,
      client_reference_id: authUser.id,
      metadata: { user_id: authUser.id, email: authUser.email || "" },
    };

    if (existingCustomerId) {
      checkoutPayload.customer = existingCustomerId;
    } else {
      // Ensures a reusable customer exists for Customer Portal on one-time payments.
      checkoutPayload.customer_creation = "always";
      checkoutPayload.customer_email = authUser.email || undefined;
    }

    const session = await stripe.checkout.sessions.create({
      ...checkoutPayload,
    });

    return res.json({ url: session.url });
  } catch (err) {
    console.error("Stripe checkout creation failed:", err.message);
    return res.status(500).json({ error: "Failed to create checkout session." });
  }
});

// Stripe billing portal (self-serve receipts/payment methods)
app.post("/api/stripe/portal", async (req, res) => {
  if (!stripe) {
    return res.status(500).json({ error: "Stripe not configured.", errorCode: "STRIPE_CONFIG_MISSING" });
  }
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  const subscription = await getUserSubscription(authUser.id);
  if (!subscription) {
    return res.status(400).json({
      error: "No billing profile found yet. Complete checkout first.",
      errorCode: "STRIPE_CUSTOMER_NOT_FOUND",
    });
  }

  let stripeCustomerId = subscription.stripe_customer_id || null;
  if (!stripeCustomerId) {
    stripeCustomerId =
      (await resolveCustomerIdFromPaymentIntent(subscription.stripe_payment_intent_id)) ||
      (await findStripeCustomerIdByEmail(authUser.email)) ||
      (await createStripeCustomerForUser({ userId: authUser.id, email: authUser.email }));
  }

  if (!stripeCustomerId) {
    return res.status(400).json({
      error: "No billing profile found yet. Complete checkout first.",
      errorCode: "STRIPE_CUSTOMER_NOT_FOUND",
    });
  }

  await maybeUpdateSubscriptionCustomerId(authUser.id, stripeCustomerId);

  try {
    const portalSession = await stripe.billingPortal.sessions.create({
      customer: stripeCustomerId,
      return_url: STRIPE_PORTAL_RETURN_URL,
    });
    return res.json({ url: portalSession.url });
  } catch (err) {
    console.error("Stripe portal session creation failed:", err.message);
    return res.status(500).json({ error: "Failed to create billing portal session." });
  }
});

// Stripe webhook (plan sync)
app.post(
  "/api/stripe/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    if (!stripe || !STRIPE_WEBHOOK_SECRET) {
      return res.status(500).json({ error: "Stripe not configured." });
    }

    const signature = req.headers["stripe-signature"];
    let event;
    try {
      event = stripe.webhooks.constructEvent(req.body, signature, STRIPE_WEBHOOK_SECRET);
    } catch (err) {
      console.error("Stripe webhook signature verification failed:", err.message);
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    try {
      switch (event.type) {
        case "checkout.session.completed": {
          const session = event.data.object;
          let customerId = normalizeStripeCustomerId(session.customer);

          if (session.mode === "subscription") {
            const userId = getUserIdFromSession(session);
            const subscriptionId = session.subscription;

            if (!subscriptionId) break;
            const subscription = await stripe.subscriptions.retrieve(subscriptionId);

            const plan = mapStripePlanFromPrice(subscription.items?.data?.[0]?.price?.id);
            const status = mapStripeStatus(subscription.status);

            if (!plan) {
              logEvent("stripe_unknown_plan", { subscriptionId, priceId: subscription.items?.data?.[0]?.price?.id });
              break;
            }

            const resolvedUserId =
              userId || getUserIdFromMetadata(subscription.metadata) || (await resolveUserIdFromCustomer(customerId));
            if (!resolvedUserId) {
              logEvent("stripe_missing_user", { subscriptionId, customerId });
              break;
            }

            await upsertSubscriptionRecord({
              userId: resolvedUserId,
              stripeCustomerId: customerId,
              stripeSubscriptionId: subscriptionId,
              plan,
              status,
              periodStart: toIsoFromStripeTimestamp(subscription.current_period_start),
              periodEnd: toIsoFromStripeTimestamp(subscription.current_period_end),
            });
            break;
          }

          if (session.mode === "payment") {
            const userId = getUserIdFromSession(session);
            const paymentIntentId = session.payment_intent;
            if (!customerId) {
              customerId = await resolveCustomerIdFromPaymentIntent(paymentIntentId);
            }
            const plan = await getPlanFromCheckoutSession(session.id);

            if (!plan) {
              logEvent("stripe_unknown_plan", { sessionId: session.id });
              break;
            }

            const resolvedUserId = userId || (await resolveUserIdFromCustomer(customerId));
            if (!resolvedUserId) {
              logEvent("stripe_missing_user", { sessionId: session.id, customerId });
              break;
            }

            const status = session.payment_status === "paid" ? "active" : "past_due";

            await upsertSubscriptionRecord({
              userId: resolvedUserId,
              stripeCustomerId: customerId,
              stripePaymentIntentId: paymentIntentId,
              plan,
              status,
              periodStart: new Date().toISOString(),
              periodEnd: null,
            });
          }
          break;
        }
        case "checkout.session.async_payment_succeeded":
        case "checkout.session.async_payment_failed":
        case "checkout.session.expired": {
          const session = event.data.object;
          let customerId = normalizeStripeCustomerId(session.customer);
          if (!customerId) {
            customerId = await resolveCustomerIdFromPaymentIntent(session.payment_intent);
          }
          logEvent("stripe_checkout_session_update", {
            type: event.type,
            sessionId: session.id,
            status: session.status,
            paymentStatus: session.payment_status,
            customerId,
          });
          if (session.mode === "payment") {
            const plan = await getPlanFromCheckoutSession(session.id);
            if (!plan) break;
            const resolvedUserId =
              getUserIdFromSession(session) || (await resolveUserIdFromCustomer(customerId));
            if (!resolvedUserId) break;
            const status =
              event.type === "checkout.session.async_payment_succeeded"
                ? "active"
                : event.type === "checkout.session.async_payment_failed" || event.type === "checkout.session.expired"
                ? "canceled"
                : "past_due";
            await upsertSubscriptionRecord({
              userId: resolvedUserId,
              stripeCustomerId: customerId,
              stripePaymentIntentId: session.payment_intent,
              plan,
              status,
              periodStart: new Date().toISOString(),
              periodEnd: null,
            });
          }
          break;
        }
        case "customer.subscription.created":
        case "customer.subscription.updated":
        case "customer.subscription.deleted": {
          const subscription = event.data.object;
          const customerId = subscription.customer;
          const plan = mapStripePlanFromPrice(subscription.items?.data?.[0]?.price?.id);
          if (!plan) {
            logEvent("stripe_unknown_plan", { subscriptionId: subscription.id, priceId: subscription.items?.data?.[0]?.price?.id });
            break;
          }

          const resolvedUserId =
            getUserIdFromMetadata(subscription.metadata) || (await resolveUserIdFromCustomer(customerId));
          if (!resolvedUserId) {
            logEvent("stripe_missing_user", { subscriptionId: subscription.id, customerId });
            break;
          }

          await upsertSubscriptionRecord({
            userId: resolvedUserId,
            stripeCustomerId: customerId,
            stripeSubscriptionId: subscription.id,
            plan,
            status: mapStripeStatus(subscription.status),
            periodStart: toIsoFromStripeTimestamp(subscription.current_period_start),
            periodEnd: toIsoFromStripeTimestamp(subscription.current_period_end),
          });
          break;
        }
        case "invoice.payment_failed":
        case "invoice.payment_succeeded": {
          const invoice = event.data.object;
          const subscriptionId = invoice.subscription;
          const customerId = invoice.customer;
          if (!subscriptionId) break;
          const subscription = await stripe.subscriptions.retrieve(subscriptionId);
          const plan = mapStripePlanFromPrice(subscription.items?.data?.[0]?.price?.id);
          if (!plan) {
            logEvent("stripe_unknown_plan", {
              subscriptionId,
              priceId: subscription.items?.data?.[0]?.price?.id,
            });
            break;
          }

          const resolvedUserId =
            getUserIdFromMetadata(subscription.metadata) || (await resolveUserIdFromCustomer(customerId));
          if (!resolvedUserId) {
            logEvent("stripe_missing_user", { subscriptionId, customerId });
            break;
          }

          await upsertSubscriptionRecord({
            userId: resolvedUserId,
            stripeCustomerId: customerId,
            stripeSubscriptionId: subscriptionId,
            plan,
            status: mapStripeStatus(subscription.status),
            periodStart: toIsoFromStripeTimestamp(subscription.current_period_start),
            periodEnd: toIsoFromStripeTimestamp(subscription.current_period_end),
          });
          break;
        }
        default:
          break;
      }
    } catch (err) {
      console.error("Stripe webhook handler error:", err.message);
      return res.status(500).json({ error: "Webhook handler failed." });
    }

    return res.json({ received: true });
  }
);

/**
 * POST /api/scan
 * Body: { domain: "example.com", consent: true }
 *
 * The `consent` field is critical. We only scan sites where the owner
 * has explicitly confirmed they own/have permission to test the domain.
 * This is an ethical and legal safeguard.
 */
app.post("/api/scan", scanLimiter, async (req, res) => {
  const { mode = "website", domain, supabaseUrl, anonKey, consent } = req.body;
  const scanMode = mode === "manual" ? "manual" : "website";
  if (!supabaseAdmin) {
    return res.status(500).json({
      error: "Supabase is not configured on the server.",
      errorCode: "SUPABASE_CONFIG_MISSING",
    });
  }
  if (!scanQueue) {
    return res.status(503).json({
      error: "Scan queue is not ready. Please try again shortly.",
      errorCode: "QUEUE_NOT_READY",
    });
  }
  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({
      error: "Sign in required to run scans.",
      errorCode: "AUTH_REQUIRED",
    });
  }
  const userPlan = await getUserPlan(authUser?.id);

  // Consent gate — never scan without explicit consent
  if (!consent) {
    return res.status(400).json({
      error: "You must confirm you have permission to scan this domain.",
    });
  }

  let normalizedDomain = null;
  let normalizedSupabaseUrl = null;
  let normalizedAnonKey = null;

  if (scanMode === "manual") {
    normalizedSupabaseUrl = normalizeSupabaseUrl(supabaseUrl);
    normalizedAnonKey = normalizeAnonKey(anonKey);

    if (!normalizedSupabaseUrl) {
      return res.status(400).json({
        error: "Invalid Supabase URL. Expected format: https://<project-ref>.supabase.co",
      });
    }

    if (!normalizedAnonKey) {
      return res.status(400).json({
        error: "Invalid anon key. Please paste the public anon key from Supabase settings.",
      });
    }
  } else {
    normalizedDomain = normalizeDomain(domain);
    if (!normalizedDomain) {
      return res.status(400).json({
        error: "Invalid domain. Please enter a valid domain like 'myapp.com'.",
      });
    }
  }

  const targetLabel = scanMode === "manual" ? normalizedSupabaseUrl : normalizedDomain;

  if (!isProd && scanMode === "website") {
    const verified = await isDomainVerified(authUser.id, normalizedDomain);
    if (!verified) {
      return res.status(403).json({
        error: "Domain not verified. Please verify ownership before scanning in production.",
        errorCode: "DOMAIN_NOT_VERIFIED",
      });
    }
  }

  const dailyLimit = userPlan === "pro" ? 0 : SCAN_DAILY_LIMIT_AUTH;
  const usage = await checkAndIncrementUsage({
    userId: authUser.id,
    ip: req.ip,
    limitOverride: dailyLimit,
  });
  if (!usage.allowed) {
    return res.status(429).json({
      error: "Daily scan limit reached. Try again tomorrow.",
      errorCode: "SCAN_LIMIT_REACHED",
    });
  }
  const domainLimit = getDomainRateLimit(targetLabel);
  if (domainLimit) {
    const retryAfterSeconds = Math.ceil(domainLimit.retryAfterMs / 1000);
    const retryAfterMinutes = Math.ceil(domainLimit.retryAfterMs / (60 * 1000));
    return res.status(429).json({
      error: `This target was scanned recently. Please wait ${retryAfterMinutes} minute(s) before retrying.`,
      errorCode: "DOMAIN_RATE_LIMITED",
      retryAfterSeconds,
    });
  }

  const jobId = uuidv4();
  const createdAt = new Date().toISOString();

  try {
    await scanQueue.add(
      "scan",
      {
        jobId,
        targetLabel,
        scanMode,
        userPlan,
        userId: authUser?.id || null,
        normalizedDomain,
        normalizedSupabaseUrl,
        normalizedAnonKey,
        createdAt,
      },
      { jobId }
    );
  } catch (err) {
    console.error("Failed to enqueue scan:", err.message);
    await rollbackUsageIncrement({ userId: authUser.id, ip: req.ip });
    return res.status(503).json({
      error: "Unable to queue scan right now. Please try again shortly.",
      errorCode: "QUEUE_ENQUEUE_FAILED",
    });
  }

  markDomainScan(targetLabel);
  metrics.totalScans += 1;
  logEvent("scan_queued", { jobId, target: targetLabel, mode: scanMode, ip: req.ip });

  // Immediately return the job ID so the client can start polling
  res.status(202).json({
    jobId,
    status: "pending",
    message: `Scan started for ${targetLabel}. Poll /api/scan/${jobId} for results.`,
    pollUrl: `/api/scan/${jobId}`,
    scanId: null,
  });
});

/**
 * GET /api/scan/:jobId
 * Returns the current state of a scan job.
 * The client should poll this every 2-3 seconds until status is "complete" or "failed".
 */
app.get("/api/scan/:jobId", async (req, res) => {
  if (!scanQueue) {
    return res.status(503).json({
      error: "Scan queue is not ready. Please try again shortly.",
      errorCode: "QUEUE_NOT_READY",
    });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({
      error: "Authentication required.",
      errorCode: "AUTH_REQUIRED",
    });
  }

  const queueJob = await scanQueue.getJob(req.params.jobId);
  if (!queueJob) {
    return res.status(404).json({ error: "Job not found. It may have expired." });
  }

  const jobOwnerId = queueJob?.data?.userId || null;
  if (!jobOwnerId || jobOwnerId !== authUser.id) {
    return res.status(403).json({
      error: "You do not have access to this scan job.",
      errorCode: "FORBIDDEN",
    });
  }

  const response = await buildQueueJobResponse(queueJob);
  res.json(response);
});

// ─── On-demand AI Report ──────────────────────────────────────────────────────
app.post("/api/scan/:scanId/ai-report", async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  const userPlan = await getUserPlan(authUser.id);
  if (userPlan !== "pro") {
    return res.status(403).json({ error: "AI reports require a Pro plan.", errorCode: "PRO_REQUIRED" });
  }

  const { scanId } = req.params;

  const { data: scan, error: scanError } = await supabaseAdmin
    .from("scans")
    .select("id, user_id, status, ai_report")
    .eq("id", scanId)
    .maybeSingle();

  if (scanError || !scan) {
    return res.status(404).json({ error: "Scan not found.", errorCode: "SCAN_NOT_FOUND" });
  }

  if (scan.user_id !== authUser.id) {
    return res.status(403).json({ error: "You do not own this scan.", errorCode: "FORBIDDEN" });
  }

  if (scan.status !== "completed") {
    return res.status(400).json({ error: "Scan is not complete.", errorCode: "SCAN_NOT_COMPLETE" });
  }

  if (scan.ai_report) {
    return res.json({ aiReport: scan.ai_report });
  }

  try {
    const { data: findings } = await supabaseAdmin
      .from("scan_results")
      .select("table_name, is_vulnerable, row_count, severity, sensitive_columns, columns")
      .eq("scan_id", scanId);

    const { data: checks } = await supabaseAdmin
      .from("admin_endpoint_checks")
      .select("endpoint, is_exposed, status_code")
      .eq("scan_id", scanId);

    const scanResult = {
      findings: (findings || []).map((f) => ({
        table: f.table_name,
        vulnerable: f.is_vulnerable,
        rowsReturned: f.row_count,
        severity: f.severity,
        sensitiveColumns: f.sensitive_columns || [],
        columnsExposed: f.columns || [],
      })),
      authChecks: (checks || []).map((c) => ({
        endpoint: c.endpoint,
        vulnerable: c.is_exposed,
        status: c.status_code,
      })),
      summary: {
        totalTables: findings?.length || 0,
        vulnerableTables: (findings || []).filter((f) => f.is_vulnerable).length,
        criticalFindings: (findings || []).filter((f) => f.severity === "critical").length,
      },
    };

    const aiReport = await generateAIReport(scanResult);
    if (!aiReport) {
      return res.status(500).json({ error: "AI report generation failed.", errorCode: "AI_REPORT_FAILED" });
    }

    await updateScanRecord(scanId, { ai_report: aiReport });
    return res.json({ aiReport });
  } catch (err) {
    logEvent("ai_report_failed", { scanId, error: err.message });
    return res.status(500).json({ error: "Failed to generate AI report.", errorCode: "AI_REPORT_FAILED" });
  }
});

// ─── Account Deletion ─────────────────────────────────────────────────────────
app.delete("/api/account", async (req, res) => {
  if (!supabaseAdmin) {
    return res.status(500).json({ error: "Supabase not configured.", errorCode: "SUPABASE_CONFIG_MISSING" });
  }

  const authUser = await getAuthUser(req);
  if (!authUser) {
    return res.status(401).json({ error: "Authentication required.", errorCode: "AUTH_REQUIRED" });
  }

  const { confirmation } = req.body;
  if (!confirmation || confirmation.toLowerCase() !== authUser.email?.toLowerCase()) {
    return res.status(400).json({
      error: "Please type your email address to confirm account deletion.",
      errorCode: "CONFIRMATION_REQUIRED",
    });
  }

  try {
    logEvent("account_deletion_started", { userId: authUser.id, email: authUser.email });

    // Cancel any active Stripe subscriptions
    const subscription = await getUserSubscription(authUser.id);
    if (stripe && subscription?.stripe_subscription_id) {
      try {
        await stripe.subscriptions.cancel(subscription.stripe_subscription_id);
        logEvent("stripe_subscription_canceled", { userId: authUser.id, subscriptionId: subscription.stripe_subscription_id });
      } catch (stripeErr) {
        logEvent("stripe_subscription_cancel_failed", { userId: authUser.id, error: stripeErr.message });
      }
    }

    // Delete user from auth.users (cascades to profiles, subscriptions, verified_domains)
    const { error: deleteError } = await supabaseAdmin.auth.admin.deleteUser(authUser.id);
    if (deleteError) {
      logEvent("account_deletion_failed", { userId: authUser.id, error: deleteError.message });
      return res.status(500).json({ error: "Failed to delete account.", errorCode: "DELETION_FAILED" });
    }

    logEvent("account_deleted", { userId: authUser.id, email: authUser.email });
    return res.json({ success: true, message: "Account deleted successfully." });
  } catch (err) {
    logEvent("account_deletion_error", { userId: authUser.id, error: err.message });
    return res.status(500).json({ error: "Failed to delete account.", errorCode: "DELETION_FAILED" });
  }
});

// ─── Error Handling ──────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  if (err && err.message === "Not allowed by CORS") {
    return res.status(403).json({ error: "CORS blocked this request." });
  }
  console.error("Unhandled server error:", err);
  return res.status(500).json({ error: "Internal server error." });
});

// ─── Start Server ─────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3001;
let httpServer = null;

async function startServer() {
  await setupScanQueue();
  httpServer = app.listen(PORT, () => {
    console.log(`\n🛡️  Supabase Security Scanner API running on port ${PORT}\n`);
  });
}

async function closeIfOpen(resource, closeMethodName = "close") {
  if (!resource || typeof resource[closeMethodName] !== "function") return;
  const closeFn = resource[closeMethodName].bind(resource);
  try {
    if (closeFn.length > 0) {
      await new Promise((resolve, reject) => {
        closeFn((err) => (err ? reject(err) : resolve()));
      });
    } else {
      await closeFn();
    }
  } catch (err) {
    console.error(`Failed closing resource (${closeMethodName}):`, err.message);
  }
}

async function shutdown(signal) {
  console.log(`Received ${signal}. Shutting down...`);
  await closeIfOpen(scanWorker);
  await closeIfOpen(scanQueueEvents);
  await closeIfOpen(scanQueue);
  await closeIfOpen(workerRedisConnection, "quit");
  await closeIfOpen(eventsRedisConnection, "quit");
  await closeIfOpen(queueRedisConnection, "quit");
  await closeIfOpen(httpServer);
  process.exit(0);
}

process.on("SIGINT", () => {
  void shutdown("SIGINT");
});
process.on("SIGTERM", () => {
  void shutdown("SIGTERM");
});

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
