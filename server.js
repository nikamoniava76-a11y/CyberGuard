require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    scriptSrc: ["'self'"],
    imgSrc: ["'self'", "data:"],
    connectSrc: ["'self'"]
  }
}}));
app.use(express.json({ limit: "10kb" }));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 20, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, "public")));

function validateUrl(raw) {
  if (typeof raw !== "string" || raw.length > 2048) return null;
  let parsed;
  try { parsed = new URL(raw.trim()); } catch { return null; }
  if (!["http:", "https:"].includes(parsed.protocol)) return null;
  if (!parsed.hostname || parsed.username || parsed.password) return null;
  // Do not accept local/private hostnames: this app never fetches submitted URLs itself.
  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") ||
      /^(127\\.|10\\.|192\\.168\\.|169\\.254\\.)/.test(host) ||
      /^172\\.(1[6-9]|2\\d|3[01])\\./.test(host) || host === "::1") return null;
  return parsed;
}

function heuristicChecks(parsed) {
  const full = parsed.href.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const reasons = [];
  let points = 0;
  if (parsed.protocol !== "https:") { points += 15; reasons.push("The link does not use HTTPS encryption."); }
  if (host.startsWith("xn--") || host.includes(".xn--")) { points += 20; reasons.push("The domain uses internationalized/punycode characters, which can sometimes disguise lookalike names."); }
  if (/\\d{1,3}(?:\\.\\d{1,3}){3}/.test(host)) { points += 20; reasons.push("The hostname is an IP address rather than a normal domain."); }
  if (host.split(".").length > 5) { points += 10; reasons.push("The hostname contains an unusually large number of subdomains."); }
  if (full.length > 180) { points += 8; reasons.push("The URL is unusually long."); }
  if ((full.match(/-/g) || []).length >= 4) { points += 8; reasons.push("The URL contains many hyphens."); }
  if (/(login|verify|account|password|wallet|secure|update|billing)/i.test(full)) { points += 8; reasons.push("The URL contains words commonly used in account or payment lures; this alone does not prove phishing."); }
  if (/@/.test(parsed.href)) { points += 25; reasons.push("The URL contains an @ symbol, which can make the actual destination harder to notice."); }
  if (reasons.length === 0) reasons.push("No obvious suspicious URL patterns were found by the basic checks.");
  return { score: Math.min(points, 85), reasons };
}

async function virusTotalLookup(url) {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) return { available: false, reason: "VirusTotal API key is not configured." };
  const id = Buffer.from(url).toString("base64").replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const response = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, {
    headers: { "x-apikey": key }
  });
  if (response.status === 404) return { available: true, found: false };
  if (response.status === 429) throw new Error("Threat intelligence rate limit reached. Please try again later.");
  if (!response.ok) throw new Error(`Threat intelligence provider returned HTTP ${response.status}.`);
  const data = await response.json();
  const stats = data?.data?.attributes?.last_analysis_stats || {};
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const harmless = Number(stats.harmless || 0);
  const undetected = Number(stats.undetected || 0);
  return { available: true, found: true, malicious, suspicious, harmless, undetected, total: malicious + suspicious + harmless + undetected };
}

app.post("/api/scan", async (req, res) => {
  const parsed = validateUrl(req.body?.url);
  if (!parsed) return res.status(400).json({ error: "Enter a valid public http:// or https:// URL. Local/private addresses and URLs containing credentials are not accepted." });

  const checks = heuristicChecks(parsed);
  let vt = { available: false, reason: "Not checked." };
  try { vt = await virusTotalLookup(parsed.href); }
  catch (err) { return res.status(502).json({ error: err.message || "Threat intelligence lookup failed." }); }

  let score = checks.score;
  const reasons = [...checks.reasons];
  if (vt.available && vt.found) {
    if (vt.malicious > 0) {
      score = Math.max(score, Math.min(100, 65 + vt.malicious * 5));
      reasons.unshift(`VirusTotal reports ${vt.malicious} detection(s) marked malicious.`);
    }
    if (vt.suspicious > 0) {
      score = Math.max(score, 45);
      reasons.unshift(`VirusTotal reports ${vt.suspicious} detection(s) marked suspicious.`);
    }
    if (vt.malicious === 0 && vt.suspicious === 0) reasons.push("VirusTotal's latest available report has no malicious or suspicious detections.");
  } else if (vt.available && !vt.found) {
    reasons.push("VirusTotal has no existing report for this exact URL; no new scan was submitted.");
  } else {
    reasons.push("Live reputation lookup was unavailable; this result is based only on basic URL checks.");
  }

  const status = score >= 60 ? "dangerous" : score >= 25 ? "suspicious" : "safe";
  const recommendations = status === "dangerous"
    ? ["Do not visit the link or enter information.", "If it claims to be from a company, open that company's official app or type its known address yourself.", "Report the message to the platform where you received it."]
    : status === "suspicious"
    ? ["Avoid entering passwords, payment details, or personal information.", "Verify the sender through a separate trusted channel.", "Navigate to the official website manually instead of using this link."]
    : ["No known threat was identified by the checks performed, but this is not a safety guarantee.", "Check that the domain spelling matches the organisation you expect.", "Do not share passwords or one-time codes after following unexpected links."];

  res.json({
    url: parsed.href, status, score, reasons, recommendations,
    scannedAt: new Date().toISOString(),
    https: parsed.protocol === "https:",
    reputation: vt.available ? (vt.found ? { provider: "VirusTotal", ...vt } : { provider: "VirusTotal", found: false }) : { provider: "VirusTotal", available: false, reason: vt.reason },
    disclaimer: "Scan results are indicators, not a guarantee. A clean result does not prove a website is safe."
  });
});

app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, () => console.log(`CyberGuard running at http://localhost:${PORT}`));