/**
 * <oaw-trust-badge> — Drop-in 1-line Open Agentic Web (MVP Profile 0.3) Inspector & Trust Pill.
 *
 * Zero dependencies, Shadow DOM encapsulated, Trusted-Types safe (uses strict DOM APIs,
 * never innerHTML). Reads a site's public agent-manifest.json, resolved .network.json,
 * and links.json to let visitors inspect the agent topology, peer policy, registered
 * actions, and BYOK credential boundary before interacting.
 *
 * Usage:
 *   <script type="module" src="./oaw-trust-badge.js"></script>
 *   <oaw-trust-badge manifest="./agent-manifest.json" accent="#14533C"></oaw-trust-badge>
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "") node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs = {}, text = "") {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== "") node.textContent = String(text);
  return node;
}

function isRemoteTool(ref) {
  return typeof ref === "string" && /^https?:\/\//i.test(ref);
}

const STYLES = `
:host {
  display: block;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: #17201B;
  --badge-accent: #14533C;
}
.oaw-wrap {
  position: relative;
  display: inline-block;
  max-width: 100%;
}
.oaw-pill {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid #C9C3B8;
  background: #FAF8F4;
  color: #17201B;
  font-size: 12px;
  line-height: 1.3;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}
.oaw-pill:hover {
  border-color: var(--badge-accent);
  background: #FFFFFF;
}
.oaw-pill:focus-visible {
  outline: 2px solid var(--badge-accent);
  outline-offset: 2px;
}
.oaw-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--badge-accent);
  flex: 0 0 auto;
}
.oaw-dot.err {
  background: #B91C1C;
}
.oaw-strong {
  font-weight: 700;
  color: var(--badge-accent);
}
.oaw-sep {
  color: #9A9386;
}
.oaw-caret {
  margin-left: 2px;
  font-size: 11px;
  color: #5C574E;
}
.oaw-drawer {
  margin-top: 8px;
  border: 1px solid #C9C3B8;
  border-radius: 10px;
  background: #FFFFFF;
  box-shadow: 0 12px 32px rgba(23, 32, 27, 0.12);
  padding: 16px;
  max-width: 760px;
  font-size: 13px;
  line-height: 1.45;
  color: #17201B;
}
.oaw-drawer[hidden] {
  display: none;
}
.oaw-drawer-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  border-bottom: 1px solid #E6E1D7;
  padding-bottom: 10px;
  margin-bottom: 12px;
}
.oaw-drawer-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: #17201B;
}
.oaw-drawer-sub {
  margin: 2px 0 0;
  font-size: 12px;
  color: #5C574E;
}
.oaw-close {
  border: 1px solid #D5CFC4;
  background: #FAF8F4;
  color: #17201B;
  border-radius: 6px;
  padding: 4px 10px;
  font-size: 12px;
  cursor: pointer;
}
.oaw-close:hover {
  background: #EFECE5;
}
.oaw-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
.oaw-box {
  border: 1px solid #E6E1D7;
  border-radius: 8px;
  padding: 10px 12px;
  background: #FAF8F4;
}
.oaw-box.full {
  grid-column: 1 / -1;
}
.oaw-box h4 {
  margin: 0 0 6px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #5C574E;
}
.oaw-kv {
  margin: 0;
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 4px 10px;
  font-size: 12px;
}
.oaw-kv dt {
  font-weight: 600;
  color: #46423B;
}
.oaw-kv dd {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  overflow-wrap: anywhere;
}
.oaw-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.oaw-tag {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  background: #FFFFFF;
  border: 1px solid #D5CFC4;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
}
.oaw-svg {
  width: 100%;
  height: auto;
  display: block;
}
.oaw-note {
  margin: 8px 0 0;
  font-size: 12px;
  color: #46423B;
}
@media (max-width: 640px) {
  .oaw-grid {
    grid-template-columns: 1fr;
  }
}
`;

export class OawTrustBadge extends (typeof HTMLElement !== "undefined" ? HTMLElement : class {}) {
  static get observedAttributes() {
    return ["manifest", "accent"];
  }

  constructor() {
    super();
    this._root = this.attachShadow({ mode: "open" });
    this._expanded = false;
    this._data = null;
    this._error = "";
    this._pillBtn = null;
    this._drawer = null;
  }

  connectedCallback() {
    this._applyAccent();
    this._renderLoading();
    void this._loadAndRender();
  }

  attributeChangedCallback(name) {
    if (name === "accent") {
      this._applyAccent();
    } else if (name === "manifest" && this.isConnected) {
      void this._loadAndRender();
    }
  }

  _applyAccent() {
    const accent = (this.getAttribute("accent") || "").trim();
    if (/^#[0-9a-fA-F]{3,8}$/.test(accent)) {
      this.style.setProperty("--badge-accent", accent);
    }
  }

  _manifestUrl() {
    const raw = (this.getAttribute("manifest") || "./agent-manifest.json").trim();
    return new URL(raw, document.baseURI || window.location.href).href;
  }

  async _loadAndRender() {
    try {
      const manifestUrl = this._manifestUrl();
      const manifestRes = await fetch(manifestUrl, { cache: "no-store" });
      if (!manifestRes.ok) {
        throw new Error(`Manifest HTTP ${manifestRes.status}`);
      }
      const manifest = await manifestRes.json();
      const entry = Array.isArray(manifest.networks) ? manifest.networks[0] : null;
      if (!entry || !entry.hocon) {
        throw new Error("Manifest missing networks[0].hocon");
      }
      const networkUrl = new URL(entry.hocon, manifestUrl).href;
      const networkRes = await fetch(networkUrl, { cache: "no-store" });
      if (!networkRes.ok) {
        throw new Error(`Network HTTP ${networkRes.status}`);
      }
      const network = await networkRes.json();
      let links = null;
      try {
        const linksUrl = new URL("./links.json", manifestUrl).href;
        const linksRes = await fetch(linksUrl, { cache: "no-store" });
        if (linksRes.ok) links = await linksRes.json();
      } catch {
        links = null;
      }
      this._data = { manifestUrl, manifest, entry, networkUrl, network, links };
      this._error = "";
    } catch (err) {
      this._data = null;
      this._error = err instanceof Error ? err.message : String(err);
    }
    this._render();
  }

  _renderLoading() {
    const style = el("style", "", STYLES);
    const wrap = el("div", "oaw-wrap");
    const btn = el("button", "oaw-pill");
    btn.type = "button";
    btn.append(el("span", "oaw-dot"), el("span", "", "Loading Open Agentic Web manifest…"));
    wrap.append(btn);
    this._root.replaceChildren(style, wrap);
  }

  _render() {
    const style = el("style", "", STYLES);
    const wrap = el("div", "oaw-wrap");
    const btn = el("button", "oaw-pill");
    btn.type = "button";
    btn.setAttribute("aria-expanded", String(this._expanded));
    this._pillBtn = btn;

    if (this._error || !this._data) {
      btn.append(
        el("span", "oaw-dot err"),
        el("span", "oaw-strong", "OAW Manifest Unavailable"),
        el("span", "oaw-sep", "·"),
        el("span", "", this._error || "Unknown error"),
      );
      wrap.append(btn);
      this._root.replaceChildren(style, wrap);
      return;
    }

    const { manifest, entry, network, links } = this._data;
    const tools = Array.isArray(network.tools) ? network.tools : [];
    const agents = tools.filter((t) => typeof t?.instructions === "string");
    const policyMode = manifest.peer_policy?.mode === "open" ? "Open Peer Policy" : "Closed Peer Policy";
    const routerMode = manifest.llm_router?.publisher_funded ? "Site-Funded + BYOK" : "BYOK Ready";
    const actionCount = Array.isArray(manifest.actions?.agentTools) ? manifest.actions.agentTools.length : 0;

    btn.append(
      el("span", "oaw-dot"),
      el("span", "oaw-strong", "Open Agentic Site"),
      el("span", "oaw-sep", "·"),
      el("span", "", "MVP 0.3"),
      el("span", "oaw-sep", "·"),
      el("span", "", `${agents.length} Agent${agents.length === 1 ? "" : "s"}`),
      el("span", "oaw-sep", "·"),
      el("span", "", policyMode),
      el("span", "oaw-sep", "·"),
      el("span", "", `${actionCount} Actions`),
      el("span", "oaw-sep", "·"),
      el("span", "", routerMode),
      el("span", "oaw-caret", this._expanded ? "▲" : "▾"),
    );

    const drawer = el("div", "oaw-drawer");
    drawer.id = "oaw-trust-drawer";
    drawer.hidden = !this._expanded;
    this._drawer = drawer;

    const head = el("div", "oaw-drawer-head");
    const headText = el("div");
    headText.append(
      el("h3", "oaw-drawer-title", `${manifest.brand || entry.name} — Open Agentic Web Card`),
      el("p", "oaw-drawer-sub", `Network "${entry.name}" · Front Agent: ${entry.front_man} · Protocol: ${manifest.linking?.protocol || "nsdeploy-link/v1"}`),
    );
    const closeBtn = el("button", "oaw-close", "Close");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", () => {
      this._expanded = false;
      this._syncExpanded();
      btn.focus();
    });
    head.append(headText, closeBtn);

    const grid = el("div", "oaw-grid");

    // 1. Topology SVG box
    const topoBox = el("div", "oaw-box full");
    topoBox.append(el("h4", "", "Agent Network Topology (Browser-Executed JSON Graph)"));
    topoBox.append(this._buildTopologySvg(entry.front_man, agents, network.link_labels || {}));
    grid.append(topoBox);

    // 2. Peer Policy & Links
    const peerBox = el("div", "oaw-box");
    peerBox.append(el("h4", "", "Peer Policy & Allowed Origins"));
    const peerKv = el("dl", "oaw-kv");
    const peers = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
    const boundLinks = links?.networks?.[entry.name] || {};
    const boundEntries = Object.entries(boundLinks);
    peerKv.append(
      el("dt", "", "Policy Mode"),
      el("dd", "", manifest.peer_policy?.mode || "closed"),
      el("dt", "", "Allowed Peers"),
      el("dd", "", peers.length ? peers.join(", ") : "none (local only)"),
      el("dt", "", "links.json"),
      el("dd", "", boundEntries.length ? boundEntries.map(([k, v]) => `${k} -> ${v}`).join("; ") : "none"),
    );
    peerBox.append(peerKv);
    grid.append(peerBox);

    // 3. Pluggable Inference & Credential Boundary
    const llmBox = el("div", "oaw-box");
    llmBox.append(el("h4", "", "Pluggable Inference & BYOK Boundary"));
    const llmKv = el("dl", "oaw-kv");
    llmKv.append(
      el("dt", "", "Default Router"),
      el("dd", "", manifest.llm_router?.base_url || "unset"),
      el("dt", "", "BYOK Router"),
      el("dd", "", manifest.llm_router?.byok_router || "unset"),
      el("dt", "", "Default Model"),
      el("dd", "", network.llm_config?.model_name || "unset"),
      el("dt", "", "Execution Mode"),
      el("dd", "", `${manifest.deployment?.mode || "static"} (browser-local)`),
    );
    llmBox.append(llmKv);
    llmBox.append(el("p", "oaw-note", "Your API key stays in this browser origin and is never sent to peer sites or action bridges."));
    grid.append(llmBox);

    // 4. Actions & Bridge
    const actBox = el("div", "oaw-box full");
    actBox.append(el("h4", "", `Registered Site Actions (${actionCount}) & Cross-Origin Bridge`));
    const tags = el("div", "oaw-tags");
    for (const toolName of manifest.actions?.agentTools || []) {
      tags.append(el("span", "oaw-tag", toolName));
    }
    if (manifest.actions?.bridge) {
      tags.append(el("span", "oaw-tag", `bridge: ${manifest.actions.bridge}`));
    }
    actBox.append(tags);
    grid.append(actBox);

    drawer.append(head, grid);

    btn.addEventListener("click", () => {
      this._expanded = !this._expanded;
      this._syncExpanded();
    });

    wrap.append(btn, drawer);
    this._root.replaceChildren(style, wrap);
  }

  _syncExpanded() {
    if (this._drawer) this._drawer.hidden = !this._expanded;
    if (this._pillBtn) {
      this._pillBtn.setAttribute("aria-expanded", String(this._expanded));
      const caret = this._pillBtn.querySelector(".oaw-caret");
      if (caret) caret.textContent = this._expanded ? "▲" : "▾";
    }
  }

  _buildTopologySvg(frontName, agents, linkLabels) {
    const specialists = agents.filter((a) => a.name !== frontName);
    const frontAgent = agents.find((a) => a.name === frontName) || agents[0];
    const peers = (frontAgent?.tools || []).filter(isRemoteTool);
    const rows = Math.max(specialists.length + peers.length, 1);
    const height = Math.max(110, rows * 44 + 28);
    const svg = svgEl("svg", {
      class: "oaw-svg",
      viewBox: `0 0 680 ${height}`,
      role: "img",
      "aria-label": `Agent topology starting at ${frontName}`,
    });

    const frontY = height / 2 - 18;
    const drawNode = (x, y, w, h, fill, stroke, title, subtitle) => {
      svg.append(svgEl("rect", { x, y, width: w, height: h, rx: 7, fill, stroke, "stroke-width": 1.5 }));
      svg.append(svgEl("text", { x: x + 10, y: y + 16, fill: "#17201B", "font-size": 12, "font-weight": 700 }, title));
      if (subtitle) {
        svg.append(svgEl("text", { x: x + 10, y: y + 30, fill: "#5C574E", "font-size": 10.5 }, subtitle));
      }
    };

    drawNode(12, frontY, 200, 38, "#EEF5F1", "#14533C", frontName, "Front Agent (Entry)");

    const targets = [
      ...specialists.map((s) => ({ title: s.name, sub: "Internal Specialist", peer: false })),
      ...peers.map((p) => {
        let host = p;
        try { host = new URL(p).host; } catch {}
        return { title: linkLabels[p] || host, sub: "Cross-Origin Peer (Consent)", peer: true };
      }),
    ];

    if (!targets.length) {
      drawNode(280, frontY, 220, 38, "#FAF8F4", "#C9C3B8", "Single-Agent Network", "Uses registered site actions");
      svg.append(svgEl("line", { x1: 212, y1: frontY + 19, x2: 280, y2: frontY + 19, stroke: "#8C8579", "stroke-width": 1.5 }));
      return svg;
    }

    targets.forEach((t, idx) => {
      const ty = 14 + idx * 44;
      const midY = ty + 19;
      svg.append(svgEl("path", {
        d: `M 212 ${frontY + 19} C 250 ${frontY + 19}, 250 ${midY}, 290 ${midY}`,
        fill: "none",
        stroke: t.peer ? "#B45309" : "#4A6B5C",
        "stroke-width": 1.5,
        ...(t.peer ? { "stroke-dasharray": "4 3" } : {}),
      }));
      drawNode(
        290,
        ty,
        365,
        38,
        t.peer ? "#FFFBEB" : "#F8FAFC",
        t.peer ? "#B45309" : "#64748B",
        t.title,
        t.sub,
      );
    });

    return svg;
  }
}

if (typeof customElements !== "undefined" && !customElements.get("oaw-trust-badge")) {
  customElements.define("oaw-trust-badge", OawTrustBadge);
}
