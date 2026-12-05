const form = document.querySelector("#scan-form");
const input = document.querySelector("#url-input");
const scanBtn = document.querySelector("#scan-btn");
const loading = document.querySelector("#loading");
const errorBox = document.querySelector("#error");
const resultBox = document.querySelector("#result");
const historyBox = document.querySelector("#history");

function setBusy(busy) {
  scanBtn.disabled = busy;
  scanBtn.querySelector(".btn-label").textContent = busy ? "SCANNING..." : "SCAN URL";
  loading.classList.toggle("hidden", !busy);
}
function safeText(value) { return String(value).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function renderList(items) { return `<ul>${items.map(x => `<li>${safeText(x)}</li>`).join("")}</ul>`; }
function renderResult(data) {
  const label = data.status === "safe" ? "LIKELY SAFE" : data.status.toUpperCase();
  resultBox.innerHTML = `
    <div class="result-head"><div class="status ${data.status}">${label}</div><div class="score">${data.score}<small> / 100 RISK</small></div></div>
    <div class="result-url">${safeText(data.url)}</div>
    <div class="meter"><div class="meter-fill ${data.status}" style="width:${data.score}%"></div></div>
    <div class="result-columns"><div><h4>WHY THIS RESULT</h4>${renderList(data.reasons)}</div><div><h4>WHAT YOU SHOULD DO</h4>${renderList(data.recommendations)}</div></div>
    <div class="scan-meta">Scanned ${new Date(data.scannedAt).toLocaleString()} · HTTPS: ${data.https ? "Yes" : "No"} · ${data.reputation?.found ? "VirusTotal report found" : data.reputation?.available ? "No existing VirusTotal report" : "Reputation API not configured"}</div>
    <p class="disclaimer">${safeText(data.disclaimer)}</p>`;
  resultBox.classList.remove("hidden");
}
function readHistory() {
  try { return JSON.parse(localStorage.getItem("cyberguard-history") || "[]"); } catch { return []; }
}
function drawHistory() {
  const items = readHistory();
  if (!items.length) { historyBox.className = "history-empty"; historyBox.textContent = "Your recent checks will appear here on this device."; return; }
  historyBox.className = "";
  historyBox.innerHTML = items.map(item => `<div class="history-item"><span>${safeText(item.url)}</span><span>${safeText(item.status.toUpperCase())} · ${new Date(item.scannedAt).toLocaleDateString()}</span></div>`).join("");
}
form.addEventListener("submit", async event => {
  event.preventDefault();
  errorBox.classList.add("hidden"); resultBox.classList.add("hidden");
  const url = input.value.trim();
  if (!url) { errorBox.textContent = "Please paste a URL to scan."; errorBox.classList.remove("hidden"); return; }
  setBusy(true);
  try {
    const response = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
    renderResult(data);
    const history = [{ url: data.url, status: data.status, scannedAt: data.scannedAt }, ...readHistory()].slice(0, 8);
    localStorage.setItem("cyberguard-history", JSON.stringify(history));
    drawHistory();
  } catch (err) {
    errorBox.textContent = err.message || "A network error occurred. Please try again.";
    errorBox.classList.remove("hidden");
  } finally { setBusy(false); }
});
document.querySelector("#paste-btn").addEventListener("click", async () => {
  try { input.value = await navigator.clipboard.readText(); input.focus(); }
  catch { errorBox.textContent = "Clipboard access is unavailable. Please paste the link manually."; errorBox.classList.remove("hidden"); }
});
document.querySelector("#clear-history").addEventListener("click", () => { localStorage.removeItem("cyberguard-history"); drawHistory(); });
drawHistory();