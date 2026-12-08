import { AgentNetwork, validateNetwork } from "../runtime/kernel.js";
import { selectTopRouter, manifestAllowsPeer } from "../runtime/engine.js";
import { PrivacyFirewall } from "./privacy-firewall.js";

/**
 * Live MVP Profile 0.3 Section 6 Interoperability & Security Conformance Lab.
 * Executes all 7 conformance checks directly in the visitor's browser using the
 * site's actual runtime modules and active PrivacyFirewall.
 */
export class ConformanceLab {
  static async runAll(app) {
    const checks = [];

    // 1. Two-agent+ HOCON/JSON network & manifest publication check
    let manifest = null;
    let networkJson = null;
    try {
      const mRes = await fetch("./agent-manifest.json", { cache: "no-store" });
      manifest = await mRes.json();
      const nRes = await fetch(manifest.networks[0].hocon, { cache: "no-store" });
      networkJson = await nRes.json();
      const net = new AgentNetwork(networkJson, manifest.networks[0].name);
      const val = validateNetwork(net);
      const llmAgents = (networkJson.tools || []).filter((t) => typeof t.instructions === "string");
      const ok = val.errors.length === 0 && llmAgents.length >= 2 && Boolean(net.findFrontMan());
      checks.push({
        id: "S6-1",
        title: "Portable Network & Manifest Publication",
        passed: ok,
        detail: `${llmAgents.length} agents validated (${net.findFrontMan()}), 0 validation errors.`,
      });
    } catch (err) {
      checks.push({
        id: "S6-1",
        title: "Portable Network & Manifest Publication",
        passed: false,
        detail: err.message,
      });
    }

    // 2. Pluggable Inference (Default Router + BYOK)
    try {
      const routeDefault = selectTopRouter(manifest, "", "");
      const routeByok = selectTopRouter(manifest, "", "otk_test_visitor_key_1234", "alibaba/qwen3.8-flash");
      const ok = Boolean(routeDefault.baseUrl) && Boolean(routeByok.baseUrl) && Boolean(manifest?.llm_router?.byok_router);
      checks.push({
        id: "S6-2",
        title: "Pluggable Inference & BYOK Separation",
        passed: ok,
        detail: `Default: ${routeDefault.baseUrl}; BYOK router: ${manifest.llm_router.byok_router}.`,
      });
    } catch (err) {
      checks.push({
        id: "S6-2",
        title: "Pluggable Inference & BYOK Separation",
        passed: false,
        detail: err.message,
      });
    }

    // 3. Grounded Local Site Actions & Irreversible Confirmation
    try {
      const tools = manifest?.actions?.agentTools || [];
      const hasBridge = Boolean(manifest?.actions?.bridge);
      const ok = tools.length === 7 && tools.includes("seal_security_attestation") && hasBridge;
      checks.push({
        id: "S6-3",
        title: "Grounded Website Actions & Action Bridge",
        passed: ok,
        detail: `${tools.length} agentTools declared including irreversible seal_security_attestation + bridge ${manifest.actions.bridge}.`,
      });
    } catch (err) {
      checks.push({
        id: "S6-3",
        title: "Grounded Website Actions & Action Bridge",
        passed: false,
        detail: err.message,
      });
    }

    // 4. Cross-Origin Peer Policy & Consent Governance
    try {
      const closed = manifest?.peer_policy?.mode === "closed";
      const peers = manifest?.allowed_peers || [];
      const allowedTarget = peers[0] ? manifestAllowsPeer(`${peers[0]}/license_policy_desk`, manifest) : false;
      const blockedTarget = !manifestAllowsPeer("https://untrusted-attacker.example/evil_agent", manifest);
      const ok = closed && peers.length >= 1 && allowedTarget && blockedTarget;
      checks.push({
        id: "S6-4",
        title: "Closed Peer Policy & Origin Allowlist",
        passed: ok,
        detail: `Closed policy permits ${peers.join(", ")} and blocks untrusted-attacker.example.`,
      });
    } catch (err) {
      checks.push({
        id: "S6-4",
        title: "Closed Peer Policy & Origin Allowlist",
        passed: false,
        detail: err.message,
      });
    }

    // 5. Credential Isolation (BYOK key never enters peer payloads or read state)
    try {
      const state = app.getScanState();
      const serialized = JSON.stringify(state);
      const testLeak = app.firewall.scanForLeaks("Bearer otk_secret_user_key_9999", { log: false });
      const ok = !serialized.includes(app.firewall.vault.securityOfficerEmail)
        && !serialized.includes(app.firewall.vault.internalTicketId)
        && !testLeak.clean;
      checks.push({
        id: "S6-5",
        title: "Credential & Private Vault Isolation",
        passed: ok,
        detail: "Read tool state omits private vault secrets; firewall catches Bearer keys before egress.",
      });
    } catch (err) {
      checks.push({
        id: "S6-5",
        title: "Credential & Private Vault Isolation",
        passed: false,
        detail: err.message,
      });
    }

    // 6. Private Context (sly_data) & Anonymous Cross-Site Sanitization
    try {
      const peerPayload = app.firewall.sanitizeForPeer(
        app.store.scanResult?.spdxLicenses || ["MIT"],
        app.store.targetLicense,
        app.store.scanResult?.privateRedactedCount || 0,
      );
      const ok = peerPayload.clean
        && peerPayload.requestSummary.length <= 140
        && !peerPayload.requestSummary.includes("@acme-internal");
      checks.push({
        id: "S6-6",
        title: "Egress Firewall & Anonymous Peer Request (<140 chars)",
        passed: ok,
        detail: `Sanitized peer request (${peerPayload.requestSummary.length} chars): "${peerPayload.requestSummary}"`,
      });
    } catch (err) {
      checks.push({
        id: "S6-6",
        title: "Egress Firewall & Anonymous Peer Request (<140 chars)",
        passed: false,
        detail: err.message,
      });
    }

    // 7. Fail-Closed Invalid Network & Denied Peer Rejection
    try {
      const brokenNet = new AgentNetwork({ tools: [{ name: "a", instructions: "x", tools: ["missing_agent"] }] }, "broken");
      const brokenVal = validateNetwork(brokenNet);
      const emptyNet = new AgentNetwork({ tools: [] }, "empty");
      const emptyVal = validateNetwork(emptyNet);
      const deniedPeer = !manifestAllowsPeer("https://untrusted.example/other_desk", manifest);
      const ok = brokenVal.errors.length > 0 && emptyVal.errors.length > 0 && deniedPeer;
      checks.push({
        id: "S6-7",
        title: "Fail-Closed Validation (Invalid Networks & Denied Origins)",
        passed: ok,
        detail: "Runtime kernel rejected missing agent ref and empty network, and closed policy denied untrusted.example.",
      });
    } catch (err) {
      checks.push({
        id: "S6-7",
        title: "Fail-Closed Validation (Invalid Networks & Denied Origins)",
        passed: false,
        detail: err.message,
      });
    }

    const passedCount = checks.filter((c) => c.passed).length;
    return {
      ok: passedCount === checks.length,
      passedCount,
      totalCount: checks.length,
      checks,
      timestamp: new Date().toISOString(),
    };
  }
}
