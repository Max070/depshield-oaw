# DepShield & LicenseLedger — Open Agentic Web Supply-Chain & SPDX Compliance Suite

**DepShield** is a privacy-first, browser-native Open Agentic Web (**MVP Profile 0.3**) supply-chain vulnerability scanner, Egress Privacy Firewall, and cryptographic attestation workbench that collaborates across browser origins with **LicenseLedger**, an independent specialist SPDX policy peer — alongside two reusable open-source developer tools (`oaw-audit.mjs` and `<oaw-trust-badge>`).

### Live Deployed Sites
- **DepShield Desk (Site A)**: https://depshield-desk.angustang4.workers.dev
- **LicenseLedger Peer (Site B)**: https://licenseledger-peer.angustang4.workers.dev
- **Source Repository**: https://github.com/Max070/depshield-oaw

---

## Architecture

```mermaid
flowchart LR
  User["Visitor Browser (Zero-Key Workbench or BYOK Key)"] -->|"Local Read / Write / Irreversible Dialog"| SiteA["Site A: DepShield Desk (3-Agent Neuro SAN JSON)"]
  SiteA -->|"Egress Privacy Firewall (Strips @acme-internal/*, Emails, Keys)"| OSV["Optional Live OSV.dev API (CORS)"]
  SiteA -->|"Consent Card (<140 char Anonymous SPDX List)"| SiteB["Site B: LicenseLedger Peer (2-Agent Neuro SAN JSON)"]
  SiteB -->|"Hidden Same-Origin Frame Bridge (3 Public Read Actions)"| Policy["Deterministic 18x5 SPDX Policy Engine"]
  SiteA -->|"Web Crypto ECDSA P-256 + SHA-256 Chain"| Ledger["Browser Attestation Ledger & CycloneDX VEX"]
```

### Multi-Origin Composition & Security Boundaries
1. **DepShield Desk (`sites/depshield-desk/`)** — 3-agent Neuro SAN network (`security_triage_lead`, `remediation_planner`, `privacy_auditor`):
   - Parses `package.json`, `requirements.txt`, `Cargo.toml`, and `go.mod` locally in the browser (+ 3 realistic sample manifests).
   - **Egress Privacy Firewall**: keeps internal repository slugs, security officer emails, ticket IDs, and private-prefixed packages (`@acme-internal/*`, `@internal/*`, `acme-*`, `private-*`) sealed locally inside the browser Privacy Vault.
   - Exposes 7 `local-only` actions (`get_scan_state`, `check_package_advisories`, `load_sample_manifest`, `run_vulnerability_scan`, `set_target_license`, `plan_remediation`, `seal_security_attestation`).
   - `seal_security_attestation` is `effect: "irreversible"` and triggers `AssistantMount`'s custom confirmation dialog before sealing an **ECDSA P-256 + SHA-256 hash-chained** attestation (with live chain verification, 1-byte tamper test, and CycloneDX 1.5 VEX JSON download).
   - Shares 2 public read-only bridge actions (`get_scan_state` public capabilities, `check_package_advisories`) via `bridge/bridge-actions.js` (`callerOrigins: ["*"]`).
   - Includes a live **MVP Profile 0.3 §6 Conformance Lab** tab executing all 7 conformance checks directly inside the browser.

2. **LicenseLedger Peer (`sites/licenseledger-peer/`)** — 2-agent Neuro SAN network (`policy_advisor`, `obligation_auditor`):
   - Independent standalone web application and callable cross-origin peer evaluating 18 SPDX licenses (including `MIT`, `Apache-2.0`, `MPL-2.0`, `LGPL-2.1/3.0`, `GPL-2.0/3.0`, `AGPL-3.0-only`, `SSPL-1.0`, `BSL-1.1`, compound `OR`/`AND` expressions) across 5 distribution models (`proprietary-saas`, `commercial-onprem`, `apache-2.0`, `mit`, `gpl-3.0`).
   - Exposes 4 `local-only` actions and shares 3 public read-only bridge actions (`get_policy_catalog`, `evaluate_license_matrix`, `get_license_obligations`).

---

## Reusable Community Building Blocks (Open Source, Apache-2.0)

### 1. `tools/oaw-audit.mjs` — MVP Profile 0.3 Conformance & Security Auditor CLI
Zero-dependency Node 22+ CLI that validates any local site directory or live HTTP(S) deployment against 15 Open Agentic Web checks (manifest validity, kernel graph & reachability, zero placeholders/TODOs, prompt budgets, BYOK separation, closed `peer_policy` & `allowed_peers`, HTTPS peers, `links.json`, `partner_rules`, leaked API key scan, `runtime/sandbox-worker.js` CSP, bridge framing headers, no wildcard shared writes, and CORS headers on all 6 public files).

```shell
# Audit a local build folder
node tools/oaw-audit.mjs --dir sites/depshield-desk

# Audit a live deployed site (checks HTTP CORS, X-Frame-Options, and worker CSP)
node tools/oaw-audit.mjs --url https://your-site.pages.dev --json
```

### 2. `shared/oaw-trust-badge.js` — 1-Line Drop-In `<oaw-trust-badge>` Web Component
Zero-dependency, Shadow DOM encapsulated, Trusted-Types-safe (`createElement`/`createElementNS`/`textContent`, zero `innerHTML`) Custom Element that inspects any site's `agent-manifest.json`, `.network.json`, and `links.json` to render a compact trust pill and interactive topology/policy drawer:

```html
<script type="module" src="./oaw-trust-badge.js"></script>
<oaw-trust-badge manifest="./agent-manifest.json" accent="#14533C"></oaw-trust-badge>
```

### 3. `deploy/cloudflare-router-worker.js` — Spec §4 Optional Publisher-Funded Router Template
Drop-in Cloudflare Worker proxy allowing keyless visitor chat while enforcing an origin allowlist, per-IP rolling limit, model allowlist, `max_tokens` cap, and strict key isolation.

---

## Quickstart & Verification

Requires **Node.js >= 22** (and Python 3 + Playwright + Google Chrome for browser E2E checks).

```shell
# 1. Build & validate both Neuro SAN networks (0 errors, 0 warnings)
npm run build
npm run check

# 2. Run all 24 Node unit, privacy, cryptographic, and auditor tests
npm test

# 3. Audit both sites with oaw-audit.mjs
npm run audit

# 4. Serve both sites on two distinct local origins (127.0.0.1:8080 <-> localhost:8081)
npm run serve

# 5. Run real headless Google Chrome Playwright E2E suite across both origins
npm run e2e
```

To verify cross-origin partner discoverability with the official upstream script while `npm run serve` is running:

```shell
node vendor/agentic-web/scripts/check_partner.mjs http://localhost:8081/license_policy_desk --origin http://127.0.0.1:8080
node vendor/agentic-web/scripts/check_partner.mjs http://127.0.0.1:8080/depshield_desk
```

---

## Deploying to Static Hosting (Cloudflare Workers Static Assets / Pages / Netlify / Vercel)

Both sites are 100% static bundles with `_headers`, `.assetsignore`, and `vercel.json` preconfigured for `Access-Control-Allow-Origin: *` on public agent files and strict CSP on `/runtime/sandbox-worker.js` (with no `X-Frame-Options` blocking `/bridge/*`).

### Cloudflare Workers Builds (Two Separate Origins)

Deploy **LicenseLedger Peer** and **DepShield Desk** as two separate Cloudflare Workers connected to this repository (keeping **Root directory** as `/`):

| Worker | Build command | Deploy command |
| :--- | :--- | :--- |
| `licenseledger-peer` | `npm run build` | `npx wrangler deploy --config wrangler.licenseledger.jsonc` |
| `depshield-desk` | `npm run build` | `npx wrangler deploy --config wrangler.depshield.jsonc` |

### Updating Cross-Origin Peer URLs for Production

Once both sites have live HTTPS origins, switch the peer URLs from loopback HTTP to your production HTTPS origins and rebuild both networks in one command:

```shell
node scripts/configure-origins.mjs \
  --depshield https://depshield.example \
  --license https://licenseledger.example

# Verify everything before pushing
npm run check && npm test && npm run audit
```

To switch back to local two-origin testing at any time:

```shell
node scripts/configure-origins.mjs --local
```

---

## Open Agentic Web MVP Profile 0.3 Conformance Matrix

| Tenet / §6 Check | Implementation in DepShield & LicenseLedger |
| :--- | :--- |
| **Portable Multi-Agent JSON** | `depshield_desk.network.json` (3 agents) & `license_policy_desk.network.json` (2 agents) compiled from HOCON via `build_network.mjs` |
| **Browser Execution** | Unmodified official runtime in `runtime/` executes both networks client-side; no agent runtime server required |
| **Pluggable Inference & BYOK** | Hosted Otari (`alibaba/qwen3.8-flash`) + OpenRouter + custom OpenAI-compatible BYOK; optional Worker proxy template |
| **Closed Peer Policy & Consent** | `peer_policy.mode: "closed"` with exact `allowed_peers`; Consent Card precedes every cross-origin fetch |
| **Credential & Vault Isolation** | BYOK key stays in caller browser (`authorization: false` on Site B logs); private packages & emails stay in local Privacy Vault |
| **Irreversible Action Review** | `seal_security_attestation` validates inputs and opens custom confirmation dialog before Web Crypto ECDSA P-256 signing |
| **Fail-Closed Validation** | Stale `expectedVersion`, leaked secret patterns, missing refs, and untrusted origins fail closed without mutating state |
