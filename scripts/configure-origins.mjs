#!/usr/bin/env node
/**
 * Switches cross-origin peer URLs across DepShield Desk and LicenseLedger Peer
 * between local two-origin loopback testing (http://127.0.0.1:8080 <-> http://localhost:8081)
 * and production HTTPS URLs, then rebuilds and verifies both networks.
 *
 * Usage:
 *   node scripts/configure-origins.mjs --local
 *   node scripts/configure-origins.mjs --depshield https://depshield.example --license https://licenseledger.example
 */

import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const opts = { local: false, depshield: null, license: null };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--local") opts.local = true;
    else if (a === "--depshield") opts.depshield = argv[++i];
    else if (a === "--license") opts.license = argv[++i];
    else throw new Error(`Unknown option: ${a}`);
  }
  if (opts.local) {
    return {
      depshieldOrigin: "http://127.0.0.1:8080",
      licenseOrigin: "http://localhost:8081",
    };
  }
  if (!opts.depshield || !opts.license) {
    throw new Error("Usage: node scripts/configure-origins.mjs (--local | --depshield <origin> --license <origin>)");
  }
  return {
    depshieldOrigin: new URL(opts.depshield).origin,
    licenseOrigin: new URL(opts.license).origin,
  };
}

async function run() {
  const { depshieldOrigin, licenseOrigin } = parseArgs(process.argv.slice(2));
  const peerNetworkUrl = `${licenseOrigin}/license_policy_desk`;
  const siteADir = path.join(ROOT, "sites/depshield-desk");
  const siteBDir = path.join(ROOT, "sites/licenseledger-peer");

  // 1. Update depshield_desk.hocon
  const hoconPath = path.join(siteADir, "depshield_desk.hocon");
  let hocon = await readFile(hoconPath, "utf8");
  hocon = hocon.replace(/https?:\/\/[^"\s]+\/license_policy_desk/g, peerNetworkUrl);
  await writeFile(hoconPath, hocon, "utf8");

  // 2. Update DepShield agent-manifest.json
  const manifestPath = path.join(siteADir, "agent-manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.allowed_peers = [licenseOrigin];
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  // 3. Update DepShield links.json
  const linksPath = path.join(siteADir, "links.json");
  const links = JSON.parse(await readFile(linksPath, "utf8"));
  links.networks.depshield_desk.license_policy_desk = peerNetworkUrl;
  await writeFile(linksPath, `${JSON.stringify(links, null, 2)}\n`, "utf8");

  // 4. Update PARTNER_SITE in js/advisory-db.js
  const dbPath = path.join(siteADir, "js/advisory-db.js");
  let db = await readFile(dbPath, "utf8");
  db = db.replace(/networkUrl:\s*"https?:\/\/[^"]+"/g, `networkUrl: "${peerNetworkUrl}"`);
  db = db.replace(/pageUrl:\s*"https?:\/\/[^"]+"/g, `pageUrl: "${licenseOrigin}/"`);
  await writeFile(dbPath, db, "utf8");

  // 5. Update partner-site-link default href in index.html
  const htmlPath = path.join(siteADir, "index.html");
  let html = await readFile(htmlPath, "utf8");
  html = html.replace(/id="partner-site-link" href="https?:\/\/[^"]+"/g, `id="partner-site-link" href="${licenseOrigin}/"`);
  await writeFile(htmlPath, html, "utf8");

  // 6. Rebuild & verify both networks with build_network.mjs
  const buildScript = path.join(ROOT, "vendor/agentic-web/scripts/build_network.mjs");
  execFileSync("node", [buildScript, path.join(siteBDir, "license_policy_desk.hocon"), "--manifest", path.join(siteBDir, "agent-manifest.json")], { stdio: "inherit" });
  execFileSync("node", [buildScript, hoconPath, "--manifest", manifestPath], { stdio: "inherit" });
  execFileSync("node", [buildScript, hoconPath, "--manifest", manifestPath, "--check"], { stdio: "inherit" });

  console.log(`Configured origins: DepShield=${depshieldOrigin}, LicenseLedger=${licenseOrigin}`);
}

await run();
