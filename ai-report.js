/**
 * AI Remediation Report Generator (Pro feature)
 *
 * Uses Google Gemini to generate context-aware remediation reports
 * based on scan results. Returns markdown string or null on error.
 */

const { GoogleGenerativeAI } = require("@google/generative-ai");

const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const AI_TIMEOUT_MS = 30000;

function buildPrompt(scanResult) {
  const { findings, authChecks, summary, domain } = scanResult;

  const vulnerableFindings = (findings || []).filter((f) => f.vulnerable);
  const exposedAuth = (authChecks || []).filter((c) => c.vulnerable);

  const tableDetails = vulnerableFindings
    .map((f) => {
      const cols = (f.columnsExposed || []).join(", ") || "unknown";
      const sensitive = (f.sensitiveColumns || []).join(", ") || "none";
      return `- **${f.table}**: ${f.rowsReturned ?? 0} rows exposed, columns: [${cols}], sensitive: [${sensitive}], severity: ${f.severity}`;
    })
    .join("\n");

  const authDetails = exposedAuth
    .map((c) => `- ${c.endpoint}: EXPOSED (HTTP ${c.status})`)
    .join("\n");

  return `You are a Supabase security expert. Analyze this scan result and provide a remediation report.

## Scan Target
Domain: ${domain || "unknown"}
Risk Level: ${summary?.riskLevel || "UNKNOWN"}
Total Tables: ${summary?.totalTables || 0}
Vulnerable Tables: ${summary?.vulnerableTables || 0}
Critical Findings: ${summary?.criticalFindings || 0}

## Vulnerable Tables
${tableDetails || "None found."}

## Exposed Auth Endpoints
${authDetails || "None exposed."}

## Instructions
Provide a concise, actionable remediation report in markdown:

1. **Risk Summary** (2-3 sentences summarizing overall risk)
2. **Priority Fixes** — For each vulnerable table, provide:
   - A specific \`CREATE POLICY\` SQL snippet. If the table has a \`user_id\` column, use \`auth.uid() = user_id\`. If it has an \`owner_id\`, use that. Otherwise suggest a restrictive default policy.
   - Flag any PII/sensitive data with compliance implications (GDPR, SOC2, HIPAA)
3. **Auth Endpoint Fixes** (if any are exposed)
4. **Next Steps** — Brief checklist

Order fixes by criticality (critical first). Keep it concise and actionable. Do not repeat the scan data verbatim.`;
}

async function generateAIReport(scanResult) {
  if (!GEMINI_API_KEY) {
    console.log("[AI Report] Skipped: GEMINI_API_KEY not configured.");
    return null;
  }

  if (!scanResult?.summary?.vulnerableTables && !scanResult?.summary?.criticalFindings) {
    return null;
  }

  try {
    const genAI = new GoogleGenerativeAI(GEMINI_API_KEY);
    const model = genAI.getGenerativeModel({ model: "gemini-2.0-flash" });

    const prompt = buildPrompt(scanResult);

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), AI_TIMEOUT_MS);

    try {
      const result = await model.generateContent({
        contents: [{ role: "user", parts: [{ text: prompt }] }],
      }, { signal: controller.signal });

      clearTimeout(timeout);

      const response = result.response;
      const text = response.text();

      if (!text || text.trim().length === 0) {
        console.log("[AI Report] Empty response from Gemini.");
        return null;
      }

      return text.trim();
    } catch (err) {
      clearTimeout(timeout);
      throw err;
    }
  } catch (err) {
    console.error("[AI Report] Generation failed:", err.message);
    return null;
  }
}

module.exports = { generateAIReport };
