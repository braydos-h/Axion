#!/usr/bin/env node
/* Static and bundle checks for the embedded Axion detection-only console. Dependency-free. */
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

for (const required of ["index.html", "favicon.svg", "assets"]) {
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
for (const removedRoute of [
  "DemoLab.svelte",
  "WireGuard.svelte",
  "Integrations.svelte",
  "Alerts.svelte",
  "History.svelte",
  "Updates.svelte",
  "DetectionAccuracy.svelte",
  "Setup.svelte",
  "Reference.svelte",
]) {
  if (fs.existsSync(path.join(web, "src/routes", removedRoute))) {
    errors.push(`removed console page still exists: web/src/routes/${removedRoute}`);
  }
}
for (const removedUtility of [
  "accuracy.ts",
  "accuracy.test.ts",
  "quality.ts",
  "quality.test.ts",
  "setup.ts",
  "setup.test.ts",
  "CommandPalette.svelte",
  "RuleEditor.svelte",
  "policies.ts",
  "policies.test.ts",
  "rules.ts",
  "rules.test.ts",
]) {
  if (fs.existsSync(path.join(web, "src/lib", removedUtility))) {
    errors.push(`removed console utility still exists: web/src/lib/${removedUtility}`);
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
if (css && !css.includes("--accent")) errors.push("bundled CSS is missing design tokens");

const sourceFiles = fs.existsSync(path.join(web, "src"))
  ? walk(path.join(web, "src")).filter((file) => /\.(svelte|ts|css)$/.test(file))
  : [];
let source = "";
for (const file of sourceFiles) source += `\n${fs.readFileSync(file, "utf8")}`;
for (const marker of [
  "X-Axion-CSRF",
  "/api/v1/session",
  "/api/v1/overview",
  "/api/v1/flows",
  "/api/v1/config/validate",
  "/api/v1/capture/configure",
  "/api/v1/pcap/jobs",
  "/api/v1/system/doctor",
  "PCAP Lab",
  "Policies",
  "Visibility",
  "Policy and rules TOML",
]) {
  if (!source.includes(marker)) errors.push(`console source is missing expected marker: ${marker}`);
}

// Routes live in API submodules; verify the source tree as a whole.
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
  '"/api/v1/config"',
  '"/api/v1/config/validate"',
  '"/api/v1/pcap/jobs"',
  '"/api/v1/capture/configure"',
  '"/api/v1/system/doctor"',
]) {
  if (!apiSource.includes(route)) errors.push(`API route missing ${route}`);
}
for (const removed of [
  "Demo Lab",
  "WireGuard ingress",
  "Pi-hole",
  "Traffic History",
  "Configured WireGuard",
  "/api/v1/enforcement",
  "/api/v1/integrations",
  "/api/v1/wireguard",
  "/api/v1/history",
  "/api/v1/alerts",
  "/api/v1/updates",
  "/api/demo/",
  "/api/v1/endpoint-policies",
  "/api/v1/devices",
  "/api/v1/gateway",
  "Detection Accuracy",
  "axion-accuracy-aggregate",
  "First boot setup",
  "setup_pending",
  "setupRequired",
  "/api/v1/rules/simulate",
  "/api/v1/config/backups",
  "CommandPalette",
  "RuleEditor",
  "Command palette",
]) {
  if (source.includes(removed)) errors.push(`console source still contains removed feature: ${removed}`);
  if (bundle.includes(removed)) errors.push(`console bundle still contains removed feature: ${removed}`);
}
for (const removedRoute of [
  '"/api/v1/enforcement',
  '"/api/v1/integrations',
  '"/api/v1/wireguard',
  '"/api/v1/history',
  '"/api/v1/alerts',
  '"/api/v1/updates',
  '"/api/v1/endpoint-policies',
  '"/api/demo/',
  '"/api/mode"',
  '"/api/dry-run"',
  '"/api/v1/setup"',
  '"/api/v1/setup/apply"',
  '"/api/v1/rules/simulate"',
  '"/api/v1/config/backups"',
  '"/api/v1/rules/lint"',
  '"/api/v1/policy"',
]) {
  if (apiSource.includes(removedRoute)) errors.push(`removed API route still present: ${removedRoute}`);
}
for (const removedModule of [
  "crate::firewall",
  "crate::wireguard",
  "crate::integrations",
  "crate::alerts",
  "crate::history",
  "crate::updates",
  "crate::demo",
]) {
  if (rustSource.includes(removedModule)) errors.push(`removed module still referenced: ${removedModule}`);
}
for (const removed of ["AXION_PIHOLE_PASSWORD", "wireguard.json", "integrations.pihole", "config.wireguard"]) {
  if (rustSource.includes(removed)) errors.push(`removed feature string still present in Rust source: ${removed}`);
}
if (!apiSource.includes("X-Axion-CSRF") && !apiSource.includes("x-axion-csrf")) {
  errors.push("API is missing CSRF enforcement");
}
if (!apiSource.includes("CONTENT_SECURITY_POLICY")) errors.push("API is missing a CSP header");
if (!apiSource.includes("X_FRAME_OPTIONS")) errors.push("API is missing X-Frame-Options");
if (!apiSource.includes("DefaultBodyLimit")) errors.push("API is missing request body limits");
if (/script-src[^;]*unsafe-eval/.test(apiSource)) errors.push("CSP must not allow unsafe-eval");
if (!apiSource.includes("WebAssets")) errors.push("API does not embed the built console");
for (const removedSetup of ["pub setup_wizard", "setup_required", "setup_apply_allowed", "setup_pending", "mod setup;", "setup::router"]) {
  if (rustSource.includes(removedSetup)) errors.push(`removed setup logic still present in Rust source: ${removedSetup}`);
}
if (fs.existsSync(path.join(root, "config/axion.bootstrap.toml"))) {
  errors.push("removed bootstrap config still exists: config/axion.bootstrap.toml");
}

if (errors.length) {
  console.error("console checks failed:");
  for (const error of errors) console.error(` - ${error}`);
  process.exit(1);
}
console.log(
  `console checks passed (${jsFiles.length} JS + ${cssFiles.length} CSS assets, ${sourceFiles.length} source files, bundle ${(bundle.length / 1024).toFixed(1)} KiB)`,
);
