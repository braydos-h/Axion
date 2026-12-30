#!/usr/bin/env node
/* Static and bundle checks for the embedded Axion console. Dependency-free. */
const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const web = path.join(root, "web");
const dist = path.join(root, "src/api/web");
const api = fs.readFileSync(path.join(root, "src/api/mod.rs"), "utf8");
const errors = [];

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

for (const required of [
  "index.html",
  "favicon.svg",
  "assets",
]) {
  if (!fs.existsSync(path.join(dist, required))) errors.push(`built console missing ${required}`);
}
if (!fs.existsSync(path.join(web, "package-lock.json"))) {
  errors.push("web/package-lock.json is missing (npm ci needs a lockfile)");
}
for (const old of ["dashboard.html", "dashboard.js", "dashboard.css"]) {
  if (fs.existsSync(path.join(root, "src/api", old))) {
    errors.push(`legacy dashboard asset still exists: src/api/${old}`);
  }
}

const indexPath = path.join(dist, "index.html");
const assets = fs.existsSync(path.join(dist, "assets"))
  ? fs.readdirSync(path.join(dist, "assets"))
  : [];
const jsFiles = assets.filter((name) => name.endsWith(".js"));
const cssFiles = assets.filter((name) => name.endsWith(".css"));
if (jsFiles.length === 0) errors.push("no built JavaScript bundle found");
if (cssFiles.length === 0) errors.push("no built CSS bundle found");

let html = "";
let bundle = "";
let css = "";
if (fs.existsSync(indexPath)) {
  html = fs.readFileSync(indexPath, "utf8");
  if (!html.includes("Axion Console")) errors.push("index.html title is missing Axion Console");
  if (!html.includes("./assets/")) errors.push("index.html does not reference built assets");
  if (/https?:\/\//.test(html)) errors.push("index.html must not load external resources");
  if (/<script(?![^>]*\bsrc=)/i.test(html)) errors.push("index.html must not contain inline scripts");
  if (/<style[\s>]/i.test(html)) errors.push("index.html must not contain inline style blocks");
  if (/style="/i.test(html)) errors.push("index.html must not contain inline style attributes");
}
for (const file of jsFiles) bundle += fs.readFileSync(path.join(dist, "assets", file), "utf8");
for (const file of cssFiles) css += fs.readFileSync(path.join(dist, "assets", file), "utf8");
if (bundle && !bundle.includes("DEMO DATA")) errors.push("bundle is missing the DEMO DATA marker");
if (css && !css.includes("--accent")) errors.push("bundled CSS is missing design tokens");

const sourceFiles = fs.existsSync(path.join(web, "src"))
  ? walk(path.join(web, "src")).filter((file) => /\.(svelte|ts|css)$/.test(file))
  : [];
let source = "";
for (const file of sourceFiles) source += `\n${fs.readFileSync(file, "utf8")}`;
for (const marker of [
  "DEMO DATA",
  "Demo Lab",
  "What this does not prove",
  "X-Axion-CSRF",
  "/api/v1/session",
  "/api/v1/overview",
  "/api/v1/flows",
  "/api/v1/rules/simulate",
  "/api/v1/capture/configure",
  "/api/v1/pcap/jobs",
  "/api/v1/system/doctor",
  "/api/v1/integrations",
  "/api/v1/integrations/pihole/health",
  "/api/v1/integrations/pihole/stats",
  "/api/v1/integrations/pihole/queries",
  "/api/v1/integrations/pihole/correlations",
  "/api/demo/scenarios",
  "integrations",
  "Confirmed observation",
  "Inferred association",
  "DEMO DATA · SIMULATED",
  "Pi-hole connection status",
  "Connection configuration",
  "DNS-to-flow correlation",
  "Simulated Pi-hole DNS integration",
  "DNS correlation evidence",
  "simulated",
  "/api/v1/wireguard",
  "/api/v1/wireguard/config",
  "/api/v1/wireguard/start",
  "/api/v1/wireguard/stop",
  "/api/v1/wireguard/restart",
  "/api/v1/wireguard/peers",
  "WireGuard ingress",
  "Add WireGuard peer",
  "WireGuard client config",
  "Download .conf",
  "/api/v1/setup",
  "/api/v1/setup/apply",
  "First boot setup",
  "Apply and start",
  "Protect the console with a management token",
  "WireGuard ingress",
  "Pi-hole DNS visibility",
  "/api/v1/history",
  "/api/v1/history/stats",
  "/api/v1/history/retention",
  "Traffic History",
]) {
  if (!source.includes(marker)) errors.push(`console source is missing expected marker: ${marker}`);
}

// Routes live in api submodules; verify the source tree as a whole.
const apiDir = path.join(root, "src/api");
let apiSource = "";
for (const file of walk(apiDir).filter((name) => name.endsWith(".rs"))) {
  apiSource += `\n${fs.readFileSync(file, "utf8")}`;
}
let rustSource = apiSource;
for (const file of walk(path.join(root, "src")).filter((name) => name.endsWith(".rs"))) {
  rustSource += `\n${fs.readFileSync(file, "utf8")}`;
}
for (const route of [
  '"/api/v1/session"',
  '"/api/v1/stream"',
  '"/api/v1/overview"',
  '"/api/v1/flows"',
  '"/api/v1/events"',
  '"/api/v1/rules"',
  '"/api/v1/rules/simulate"',
  '"/api/v1/pcap/jobs"',
  '"/api/v1/alerts"',
  '"/api/v1/capture/configure"',
  '"/api/v1/enforcement/mode"',
  '"/api/v1/system/doctor"',
  '"/api/v1/integrations"',
  '"/api/v1/integrations/pihole/health"',
  '"/api/v1/integrations/pihole/stats"',
  '"/api/v1/integrations/pihole/queries"',
  '"/api/v1/integrations/pihole/top"',
  '"/api/v1/integrations/pihole/correlations"',
  '"/api/v1/integrations/pihole/test"',
  '"/api/v1/integrations/pihole/config"',
  '"/api/v1/integrations/pihole/refresh"',
  '"/api/v1/wireguard"',
  '"/api/v1/wireguard/config"',
  '"/api/v1/wireguard/start"',
  '"/api/v1/wireguard/stop"',
  '"/api/v1/wireguard/restart"',
  '"/api/v1/wireguard/peers"',
  '"/api/v1/wireguard/peers/{id}"',
  '"/api/v1/wireguard/peers/{id}/config"',
  '"/api/v1/setup"',
  '"/api/v1/setup/apply"',
  '"/api/v1/history"',
  '"/api/v1/history/stats"',
  '"/api/v1/history/daily"',
  '"/api/v1/history/purge"',
  '"/api/v1/history/retention"',
]) {
  if (!apiSource.includes(route)) errors.push(`API route missing ${route}`);
}
for (const removed of [
  "/api/v1/devices",
  "Device collection is disabled",
  "Passive device inventory",
  "/api/v1/gateway",
  "gateway-helper",
  "Opt-in stateful firewall",
  "Gateway",
]) {
  if (source.includes(removed)) errors.push(`console source still contains removed feature: ${removed}`);
  if (bundle.includes(removed)) errors.push(`console bundle still contains removed feature: ${removed}`);
}
if (apiSource.includes("/api/v1/devices")) errors.push("removed devices API route is still present");
if (apiSource.includes("/api/v1/gateway")) errors.push("removed gateway API route is still present");
if (!apiSource.includes("demo_only_mutation")) errors.push("API is missing the demo-only management guard");
if (!apiSource.includes("production management operations are disabled")) {
  errors.push("API does not expose a demo-only safety message");
}
if (!apiSource.includes("X-Axion-CSRF") && !apiSource.includes("x-axion-csrf")) {
  errors.push("API is missing CSRF enforcement");
}
if (!apiSource.includes("CONTENT_SECURITY_POLICY")) errors.push("API is missing a CSP header");
if (!apiSource.includes("X_FRAME_OPTIONS")) errors.push("API is missing X-Frame-Options");
if (!apiSource.includes("DefaultBodyLimit")) errors.push("API is missing request body limits");
if (/script-src[^;]*unsafe-eval/.test(apiSource)) errors.push("CSP must not allow unsafe-eval");
if (!apiSource.includes("WebAssets")) errors.push("API does not embed the built console");
if (!rustSource.includes("X-FTL-SID")) errors.push("Pi-hole connector is missing session header handling");
if (!rustSource.includes("redirects(0)")) errors.push("Pi-hole connector must reject redirects");
if (!rustSource.includes("AXION_PIHOLE_PASSWORD")) errors.push("Pi-hole env credential override is missing");
if (!rustSource.includes("integrations.pihole")) errors.push("Pi-hole configuration redaction/validation missing");
if (!rustSource.includes("wireguard.json")) errors.push("WireGuard state file name is missing");
if (!rustSource.includes("client WireGuard configs contain private keys")) {
  errors.push("WireGuard client config auth guard is missing");
}
if (!rustSource.includes("config.wireguard.enabled = false")) {
  errors.push("demo/inspect modes must force WireGuard disabled");
}
if (!apiSource.includes("setup_apply_allowed")) {
  errors.push("API is missing the first-boot setup guard");
}
if (!apiSource.includes("setup_required(state)")) {
  errors.push("first-boot setup must be gated on setup_required");
}
if (!rustSource.includes("setup_wizard")) {
  errors.push("first-boot setup state flag is missing");
}

if (errors.length) {
  console.error("console checks failed:");
  for (const error of errors) console.error(` - ${error}`);
  process.exit(1);
}
console.log(
  `console checks passed (${jsFiles.length} JS + ${cssFiles.length} CSS assets, ${sourceFiles.length} source files, bundle ${(bundle.length / 1024).toFixed(1)} KiB)`,
);
