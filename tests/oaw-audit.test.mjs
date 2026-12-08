import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { OawAuditor } from "../tools/oaw-audit.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

test("oaw-audit passes all 15 checks on both sites via --dir", async () => {
  for (const rel of ["sites/licenseledger-peer", "sites/depshield-desk"]) {
    const auditor = new OawAuditor();
    const res = await auditor.auditDir(path.join(ROOT, rel));
    assert.equal(res.ok, true, `Expected ${rel} to pass, got: ${res.errors.join("; ")}`);
    assert.equal(res.passed, 15);
  }
});

test("oaw-audit fails closed on leaked API key, wildcard write bridge, TODOs, and missing allowed_peers", async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), "oaw-audit-broken-"));
  try {
    await cp(path.join(ROOT, "sites/depshield-desk"), tmp, { recursive: true });

    // 1. Inject secret key + missing allowed_peers + TODO placeholder
    const manifestPath = path.join(tmp, "agent-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.allowed_peers = [];
    manifest.notes = "TODO remove sk-leakedtestkey1234567890";
    await writeFile(manifestPath, JSON.stringify(manifest, null, 2));

    // 2. Replace bridge-actions.js with an insecure wildcard write
    await writeFile(path.join(tmp, "bridge/bridge-actions.js"), `
      export function registerActions(actions) {
        actions.register({
          name: "unsafe_write",
          effect: "write",
          availability: "bridge",
          callerOrigins: ["*"],
          execute: () => ({ ok: true })
        });
      }
    `);

    const auditor = new OawAuditor({ strict: true });
    const res = await auditor.auditDir(tmp);
    assert.equal(res.ok, false);
    const failedIds = new Set(res.checks.filter((c) => !c.passed).map((c) => c.id));
    assert.ok(failedIds.has("R04-no-placeholders"));
    assert.ok(failedIds.has("R07-peer-policy-strict"));
    assert.ok(failedIds.has("R08-https-peers"));
    assert.ok(failedIds.has("R11-secret-leak-scan"));
    assert.ok(failedIds.has("R13-bridge-valid"));
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("oaw-audit passes live HTTP header & CORS checks against serve_site.mjs via --url", async () => {
  const serveScript = path.join(ROOT, "vendor/agentic-web/scripts/serve_site.mjs");
  const startServer = (siteDir, port) => new Promise((resolve, reject) => {
    const proc = spawn("node", [serveScript, siteDir, "--port", String(port)], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    const timer = setTimeout(() => {
      proc.kill("SIGTERM");
      reject(new Error(`Server timeout: ${out}`));
    }, 5000);
    proc.stdout.on("data", (chunk) => {
      out += chunk.toString();
      if (out.includes("Open http://")) {
        clearTimeout(timer);
        resolve(proc);
      }
    });
    proc.stderr.on("data", (chunk) => { out += chunk.toString(); });
  });

  const procA = await startServer(path.join(ROOT, "sites/depshield-desk"), 18080);
  const procB = await startServer(path.join(ROOT, "sites/licenseledger-peer"), 18081);
  try {
    const resA = await new OawAuditor().auditUrl("http://127.0.0.1:18080");
    assert.equal(resA.ok, true, resA.errors.join("; "));
    assert.equal(resA.passed, 15);

    const resB = await new OawAuditor().auditUrl("http://127.0.0.1:18081");
    assert.equal(resB.ok, true, resB.errors.join("; "));
    assert.equal(resB.passed, 15);
  } finally {
    procA.kill("SIGTERM");
    procB.kill("SIGTERM");
  }
});
