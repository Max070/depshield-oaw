# Devpost Submission Package — Open Agentic Web Challenge

- **Hackathon**: Open Agentic Web Challenge (`https://cognizant-agenticweb.devpost.com/`)
- **Submission Deadline**: **January 11, 2027 @ 8:00 AM PST (16:00 UTC)**
- **License**: Apache-2.0 (Open Source)
- **Live DepShield Desk (Site A)**: `https://depshield-desk.angustang4.workers.dev`
- **Live LicenseLedger Peer (Site B)**: `https://licenseledger-peer.angustang4.workers.dev`
- **Source Repository**: `https://github.com/Max070/depshield-oaw`

---

## Ready-to-Paste Devpost Fields

### Project Name
**DepShield & LicenseLedger (Open Agentic Supply-Chain & SPDX Compliance Suite)**

### Elevator Pitch / Tagline (max 200 chars)
Privacy-first browser CVE scanner & ECDSA P-256 attestation ledger that consults an independent SPDX policy peer across origins after consent — plus `<oaw-trust-badge>` and `oaw-audit.mjs` for builders.

### Inspiration
Modern software teams rely on AI assistants to triage dependency CVEs and license risks, yet pasting `package.json` or `requirements.txt` into hosted SaaS chatbots leaks internal private package names (`@acme-internal/*`), repository identifiers, emails, and compliance posture to third parties. We wanted to show how **Open Agentic Web (MVP Profile 0.3)** solves this structurally: keep scanning, private context, and cryptographic signing strictly in the visitor's browser, while delegating specialized SPDX license auditing to an independent peer website over explicit user-consented boundaries.

### What it does
We built **two independent, interoperable Open Agentic Websites** plus **two reusable open-source community tools**:
1. **DepShield Desk (`depshield_desk`)** — A 3-agent (`security_triage_lead`, `remediation_planner`, `privacy_auditor`) browser-native supply-chain workbench supporting `package.json`, `requirements.txt`, `Cargo.toml`, and `go.mod`:
   - Runs deterministic CVE lookups (plus optional CORS-enabled live `api.osv.dev/v1/querybatch` queries) behind an active **Egress Privacy Firewall** that strips private-prefixed packages and seals internal metadata inside a browser-local **Privacy Vault**.
   - Calls **LicenseLedger Peer** across origins ONLY after the visitor approves the runtime's **Consent Card**, sending under 140 characters of anonymous SPDX identifiers (zero package names, zero PII, zero BYOK keys).
   - Seals irreversible **Web Crypto ECDSA P-256 + SHA-256 hash-chained** security attestations behind a custom confirmation dialog, complete with chain verification, 1-byte tamper detection, and **CycloneDX 1.5 VEX JSON** export.
   - Ships an interactive **Live Spec §6 Conformance Lab** tab verifying all 7 MVP 0.3 checks directly in the browser.
2. **LicenseLedger Peer (`license_policy_desk`)** — A 2-agent (`policy_advisor`, `obligation_auditor`) standalone SPDX policy workbench and callable peer covering 18 SPDX licenses across 5 distribution models (`proprietary-saas`, `commercial-onprem`, `apache-2.0`, `mit`, `gpl-3.0`), exposing 3 public read-only actions via `bridge/bridge-actions.js` (`callerOrigins: ["*"]`).
3. **Community Tooling (Potential Impact)**:
   - **`tools/oaw-audit.mjs`**: Zero-dependency Node 22 CLI auditing any local folder (`--dir`) or live HTTP(S) URL (`--url`) against 15 MVP Profile 0.3 conformance, CORS, CSP, framing, and secret-leak rules.
   - **`shared/oaw-trust-badge.js`**: Drop-in 1-line `<oaw-trust-badge>` Trusted-Types-safe Shadow DOM Web Component rendering a live trust pill, SVG agent topology diagram, peer policy, and BYOK boundary drawer.

### How we built it
- **Official Runtime & Tooling**: Unmodified official `agentic-web` browser runtime (`runtime/`) compiled from Neuro SAN HOCON (`depshield_desk.hocon` and `license_policy_desk.hocon`) using `build_network.mjs` with `0` errors and `0` warnings.
- **Zero-Dependency Browser Architecture**: Vanilla ES modules (`advisory-db.js`, `manifest-parser.js`, `privacy-firewall.js`, `scanner-engine.js`, `crypto-ledger.js`, `conformance-lab.js`, `spdx-policy.js`), Web Crypto API (`ECDSA P-256`, `SHA-256`), inline SVG charts, and Shadow DOM `<oaw-trust-badge>` without `innerHTML`.
- **Single Source of Truth**: Page buttons/forms and `site-actions.js` call the exact same methods on `DepShieldApp.page` and `LicenseApp.page`; `bridge/bridge-actions.js` shares only pure read-only actions with zero DOM dependencies.
- **Verification**: 25 Node tests (`node --test`), `build_network.mjs --check`, `check_partner.mjs`, 15-rule `oaw-audit.mjs` checks, and an automated headless Google Chrome Playwright E2E test suite verifying two-origin consent gating, zero BYOK key leakage in partner HTTP logs, and custom confirmation dialogs.

### Challenges we ran into
- Ensuring `site-actions.js`, `bridge/bridge-actions.js`, and UI form handlers share domain logic cleanly without importing DOM state into the hidden cross-origin action bridge frame.
- Distinguishing JSON Schema parameter rejections (`ActionRegistry.prepare`) from site-level business rule checks (`checkAttestation`) so refused irreversible calls fail closed cleanly before opening any dialog.
- Preventing internal Privacy Vault metadata (`repoSlug`, `securityOfficerEmail`, `internalTicketId`, private package names, and sealed auditor notes) from ever surfacing in `website_get_scan_state` read results or cross-origin requests.

### Accomplishments that we're proud of
- Full MVP Profile 0.3 Section 6 conformance proven both via automated Node/Chrome Playwright tests across two origins and live inside the app's own **Spec §6 Conformance Lab** tab.
- Built genuinely reusable open-source developer tools (`tools/oaw-audit.mjs` and `<oaw-trust-badge>`) that any Open Agentic Web builder can drop into their site or CI pipeline today.

### What we learned
Declarative Neuro SAN JSON networks paired with browser-enforced origin boundaries (`allowed_peers`, Consent Cards, `bridge/action-bridge.html`, and strict local confirmation dialogs) allow sensitive workflows like security triage to stay private while collaborating seamlessly across independent sites.

### What's next
- Publish `oaw-audit` and `oaw-trust-badge` to npm and submit DepShield & LicenseLedger PRs to `docs/agentic_websites.md` and the NANDA Index.
- Add optional WebLLM / local Ollama inference profile presets for completely air-gapped dependency audits.

### Built With
`neuro-san` · `open-agentic-web` · `hocon` · `javascript` · `web-crypto` · `web-components` · `html5` · `css3` · `nodejs` · `playwright` · `osv-api` · `cyclonedx`

---

## 90-Second Demo Video Script (Human-Narrated for YouTube)

> **Official Rules Reminder**: Must be **under 2 minutes**, show the project **running in a real web browser**, include **you (the entrant, non-AI voice)** explaining the project, be **publicly visible on YouTube**, and contain **no third-party copyrighted music or trademarks**.

- **0:00 – 0:15 (Hook & Architecture — DepShield Desk Workbench)**
  *Action*: Show DepShield Desk open in Chrome (`Scan & Triage Workbench`). Click the `<oaw-trust-badge>` pill to reveal the 3-agent SVG topology and closed peer policy.
  *Voiceover*: "Hi, I built DepShield and LicenseLedger for the Open Agentic Web Challenge. Teams want AI help triaging CVEs and license risks, without leaking private package names or API keys to SaaS servers. Everything here runs directly in the browser using Neuro SAN JSON networks and the official agentic-web runtime."

- **0:15 – 0:35 (Privacy Firewall & Tamper-Evident Crypto Ledger)**
  *Action*: Show the KPI cards (`10` packages, `2` private kept local) and severity chart. Click **Privacy Vault & Firewall** tab (show `@acme-internal/*` redacted), then **Cryptographic Attestations** tab -> click **Tamper Test (Flip 1 Byte)** to show red `TAMPER DETECTED` -> click **Restore Sealed Payload**.
  *Voiceover*: "Notice our sample FinTech manifest has 8 public packages and 2 private `@acme-internal` packages. The Egress Privacy Firewall strips private packages and vault secrets before any outbound check, and our attestation ledger uses browser Web Crypto ECDSA P-256 and SHA-256 hash chaining—so flipping even one byte immediately breaks verification."

- **0:35 – 1:05 (Cross-Origin Peer Consent & Action Bridge)**
  *Action*: Scroll to **Ask DepShield**, enter/select your Otari or OpenRouter key, ask *"Ask LicenseLedger Peer whether our scanned SPDX licenses conflict with proprietary-saas."* Pause on the yellow **Consent Card** showing `"Check proprietary-saas: AGPL-3.0-only, GPL-3.0-only, MIT"` and `licenseledger-peer.angustang4.workers.dev`. Click **Allow**, then show LicenseLedger's response identifying the `AGPL-3.0-only` conflict.
  *Voiceover*: "When I ask about license compliance, DepShield asks my permission with a Consent Card before contacting LicenseLedger Peer—sending only anonymous SPDX IDs under 140 characters. Once I click Allow, LicenseLedger's 2-agent network runs locally in my browser on my own key, reads its deterministic SPDX matrix through its action bridge, and flags the AGPL conflict without ever seeing my private packages or API key."

- **1:05 – 1:25 (Irreversible Confirmation Dialog & Community Tools)**
  *Action*: Ask *"Seal a production security attestation"*, show the custom confirmation dialog with exact details, click **Seal and sign attestation**. Switch briefly to the **Spec §6 Conformance Lab** tab showing `7/7 PASS`, and show a terminal running `node tools/oaw-audit.mjs --dir sites/depshield-desk`.
  *Voiceover*: "Irreversible actions like signing a release attestation always open a site confirmation dialog first. Finally, to help the broader community, we built a live Spec Section 6 Conformance Lab, the drop-in `<oaw-trust-badge>` component, and `oaw-audit.mjs`—a zero-dependency CLI checking 15 MVP 0.3 rules. Thanks for watching!"

---

## Deploy & Submit Checklist (Before Jan 11, 2027 @ 8:00 AM PST)

1. **Review Official Rules & Join on Devpost**:
   - Confirm eligibility and register at `https://cognizant-agenticweb.devpost.com/`.
2. **GitHub Repository (`Done`)**:
   - Public repository published at `https://github.com/Max070/depshield-oaw` (`main`).
3. **Cloudflare Workers Static Assets Deployment (`Done`)**:
   - **DepShield Desk (Site A)**: `https://depshield-desk.angustang4.workers.dev`
   - **LicenseLedger Peer (Site B)**: `https://licenseledger-peer.angustang4.workers.dev`
   - Cross-origin peer links configured via `configure-origins.mjs` and verified locally (`npm run check && npm test`).
4. **Live Production Header & Interop Checks (`Done`)**:
   ```shell
   node tools/oaw-audit.mjs --url https://licenseledger-peer.angustang4.workers.dev --strict
   node tools/oaw-audit.mjs --url https://depshield-desk.angustang4.workers.dev --strict
   node vendor/agentic-web/scripts/check_partner.mjs https://licenseledger-peer.angustang4.workers.dev/license_policy_desk --origin https://depshield-desk.angustang4.workers.dev
   ```
5. **Record Video & Submit on Devpost (Remaining)**:
   - Record the 90-second browser demo on `https://depshield-desk.angustang4.workers.dev` (using your own Otari or OpenRouter key in ⚙ AI model settings — you can use the challenge's Otari credits link on Devpost if desired!), upload to YouTube as **Public**, attach screenshots from `docs/screenshots/`, paste the Devpost fields above, and hit Submit!
   - *(Optional)* Open a PR adding DepShield Desk and LicenseLedger Peer to `docs/agentic_websites.md` on `cognizant-ai-labs/agentic-web`!
