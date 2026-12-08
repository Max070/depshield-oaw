#!/usr/bin/env node
/**
 * Serves DepShield Desk (http://127.0.0.1:8080) and LicenseLedger Peer (http://localhost:8081)
 * on two distinct loopback hostnames so browser cookies/settings never collide.
 */

import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SERVE = path.join(ROOT, "vendor/agentic-web/scripts/serve_site.mjs");

function parseArgs(argv) {
  const opts = { logA: null, logB: null, portA: "8080", portB: "8081" };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--log-a") opts.logA = argv[++i];
    else if (a === "--log-b") opts.logB = argv[++i];
    else if (a === "--port-a") opts.portA = argv[++i];
    else if (a === "--port-b") opts.portB = argv[++i];
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const argsA = [SERVE, path.join(ROOT, "sites/depshield-desk"), "--port", opts.portA, "--open-as", "127.0.0.1"];
if (opts.logA) argsA.push("--log", opts.logA);
const argsB = [SERVE, path.join(ROOT, "sites/licenseledger-peer"), "--port", opts.portB, "--open-as", "localhost"];
if (opts.logB) argsB.push("--log", opts.logB);

const procA = spawn("node", argsA, { stdio: "inherit" });
const procB = spawn("node", argsB, { stdio: "inherit" });

const shutdown = () => {
  procA.kill("SIGTERM");
  procB.kill("SIGTERM");
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
