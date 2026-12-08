import { DISTRIBUTION_MODELS, LicenseLedgerStore, LicensePolicyEngine, SPDX_LICENSES } from "./spdx-policy.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export class LicenseApp {
  constructor() {
    this.store = new LicenseLedgerStore();
    this.elements = null;
    if (typeof document !== "undefined") {
      this.bindPage();
    }
  }

  getPageUrl() {
    if (typeof document !== "undefined" && document.URL) {
      return document.URL.split("#")[0];
    }
    return "http://localhost:8081/";
  }

  /**
   * Read-only action: returns distribution models, SPDX catalog, current state, and page link.
   * Never mutates store or page DOM.
   */
  getPolicyCatalog() {
    const catalog = LicensePolicyEngine.getCatalog();
    return {
      ok: true,
      pageUrl: this.getPageUrl(),
      distributionModel: this.store.distributionModel,
      selectedLicenses: [...this.store.selectedLicenses],
      version: this.store.version,
      disclaimer: catalog.disclaimer,
      distributionModels: catalog.distributionModels,
      supportedSpdxIds: catalog.licenses.map((l) => l.id),
      licenses: catalog.licenses,
    };
  }

  /**
   * Read-only action: evaluate a list of SPDX license IDs against a distribution model.
   * Leaves store and page DOM completely unchanged.
   */
  evaluateMatrix(args = {}) {
    const model = args.distributionModel || this.store.distributionModel;
    const licenses = Array.isArray(args.licenses) ? args.licenses : [];
    const result = LicensePolicyEngine.evaluateMatrix(licenses, model);
    return {
      ...result,
      pageUrl: this.getPageUrl(),
    };
  }

  /**
   * Read-only action: look up detailed obligations for a single SPDX license ID.
   * Leaves store and page DOM completely unchanged.
   */
  getLicenseObligations(args = {}) {
    const res = LicensePolicyEngine.getObligations(args.spdxId);
    return {
      ...res,
      pageUrl: this.getPageUrl(),
    };
  }

  /**
   * Write action: switch active distribution model (and optionally update license list),
   * recalculate the workbench matrix, and refresh the page. Never moves focus.
   */
  selectDistributionModel(args = {}) {
    const model = String(args.distributionModel || "").trim();
    if (!LicensePolicyEngine.distributionIds().includes(model)) {
      return {
        ok: false,
        reason: `Unknown distribution model "${model}". Allowed: ${LicensePolicyEngine.distributionIds().join(", ")}.`,
      };
    }
    const nextLicenses = Array.isArray(args.licenses) && args.licenses.length
      ? [...new Set(args.licenses.map((l) => String(l || "").trim()).filter(Boolean))]
      : [...this.store.selectedLicenses];
    const evalResult = LicensePolicyEngine.evaluateMatrix(nextLicenses, model);
    if (!evalResult.ok) {
      return evalResult;
    }
    this.store.distributionModel = model;
    this.store.selectedLicenses = nextLicenses;
    this.store.lastEvaluation = evalResult;
    this.store.version += 1;
    this.clearError();
    this.render();
    return {
      ok: true,
      distributionModel: this.store.distributionModel,
      selectedLicenses: [...this.store.selectedLicenses],
      overallStatus: evalResult.overallStatus,
      counts: evalResult.counts,
      version: this.store.version,
      pageUrl: this.getPageUrl(),
    };
  }

  applyFormEvaluation(model, rawLicensesText, inspectId) {
    this.clearError();
    const parsed = String(rawLicensesText || "")
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!parsed.length) {
      this.showError("Enter at least one SPDX license identifier (e.g., MIT, Apache-2.0, AGPL-3.0-only).");
      return { ok: false, reason: "No SPDX license identifiers entered." };
    }
    const res = this.selectDistributionModel({
      distributionModel: model,
      licenses: parsed,
    });
    if (!res.ok) {
      this.showError(res.reason);
      return res;
    }
    if (inspectId) {
      this.store.inspectedLicense = inspectId;
      this.renderObligationCard();
    }
    return res;
  }

  clearError() {
    const errEl = document.getElementById("policy-error");
    if (errEl) {
      errEl.textContent = "";
      errEl.hidden = true;
    }
    const stale = document.querySelectorAll(".inline-form-error");
    for (const node of stale) {
      node.remove();
    }
  }

  showError(message) {
    const errEl = document.getElementById("policy-error");
    if (errEl) {
      errEl.textContent = message;
      errEl.hidden = false;
    }
  }

  bindPage() {
    this.elements = {
      distSelect: document.getElementById("dist-select"),
      spdxInput: document.getElementById("spdx-input"),
      inspectSelect: document.getElementById("inspect-select"),
      form: document.getElementById("policy-form"),
      presetSampleBtn: document.getElementById("preset-saas-btn"),
      presetCleanBtn: document.getElementById("preset-clean-btn"),
      distSummary: document.getElementById("dist-summary"),
      matrixStatus: document.getElementById("matrix-status"),
      countCompatible: document.getElementById("count-compatible"),
      countConditional: document.getElementById("count-conditional"),
      countConflict: document.getElementById("count-conflict"),
      countReview: document.getElementById("count-review"),
      chartWrap: document.getElementById("matrix-chart"),
      tbody: document.getElementById("matrix-tbody"),
      noticeList: document.getElementById("notice-list"),
      obligationTitle: document.getElementById("obligation-title"),
      obligationMeta: document.getElementById("obligation-meta"),
      obligationNotes: document.getElementById("obligation-notes"),
      obligationItems: document.getElementById("obligation-items"),
      policyVersion: document.getElementById("policy-version"),
    };

    // Populate distribution model options when running in a live DOM
    if (this.elements.distSelect && this.elements.distSelect.children.length === 0) {
      for (const m of DISTRIBUTION_MODELS) {
        const opt = new Option(m.label, m.id);
        this.elements.distSelect.appendChild(opt);
      }
    }
    if (this.elements.inspectSelect && this.elements.inspectSelect.children.length === 0) {
      for (const id of Object.keys(SPDX_LICENSES)) {
        const opt = new Option(`${id} — ${SPDX_LICENSES[id].name}`, id);
        this.elements.inspectSelect.appendChild(opt);
      }
    }

    if (this.elements.form) {
      this.elements.form.addEventListener("submit", (event) => {
        event.preventDefault();
        const model = this.elements.distSelect?.value || this.store.distributionModel;
        const text = this.elements.spdxInput?.value || "";
        const inspect = this.elements.inspectSelect?.value || this.store.inspectedLicense;
        this.applyFormEvaluation(model, text, inspect);
      });
    }

    if (this.elements.distSelect) {
      this.elements.distSelect.addEventListener("change", () => {
        const model = this.elements.distSelect.value;
        const text = this.elements.spdxInput?.value || this.store.selectedLicenses.join(", ");
        this.applyFormEvaluation(model, text, this.store.inspectedLicense);
      });
    }

    if (this.elements.inspectSelect) {
      this.elements.inspectSelect.addEventListener("change", () => {
        this.store.inspectedLicense = this.elements.inspectSelect.value;
        this.renderObligationCard();
      });
    }

    if (this.elements.presetSampleBtn) {
      this.elements.presetSampleBtn.addEventListener("click", () => {
        this.applyFormEvaluation(
          "proprietary-saas",
          "MIT, Apache-2.0, MPL-2.0, GPL-3.0-only, AGPL-3.0-only",
          "AGPL-3.0-only",
        );
      });
    }

    if (this.elements.presetCleanBtn) {
      this.elements.presetCleanBtn.addEventListener("click", () => {
        this.applyFormEvaluation(
          "apache-2.0",
          "MIT, ISC, BSD-3-Clause, Apache-2.0, 0BSD",
          "Apache-2.0",
        );
      });
    }

    // Provide empty selector result safely when running in tests
    if (typeof document.provide === "function") {
      document.provide(".inline-form-error", []);
    }

    this.render();
  }

  render() {
    if (!this.elements) return;
    const ev = this.store.lastEvaluation;
    const modelInfo = DISTRIBUTION_MODELS.find((m) => m.id === this.store.distributionModel);

    if (this.elements.distSelect) {
      this.elements.distSelect.value = this.store.distributionModel;
    }
    if (this.elements.spdxInput) {
      this.elements.spdxInput.value = this.store.selectedLicenses.join(", ");
    }
    if (this.elements.distSummary && modelInfo) {
      this.elements.distSummary.textContent = modelInfo.summary;
    }
    if (this.elements.policyVersion) {
      this.elements.policyVersion.textContent = `Policy Matrix v${this.store.version}`;
    }

    if (ev && ev.ok) {
      const labelMap = {
        "clean-pass": "Clean Pass (0 Conflicts)",
        "conditional-pass": "Conditional Pass (Review Obligations)",
        "manual-review-needed": "Manual Review Required",
        "conflict-detected": "Copyleft / Redistribution Conflict Detected",
      };
      if (this.elements.matrixStatus) {
        this.elements.matrixStatus.textContent = labelMap[ev.overallStatus] || ev.overallStatus;
        this.elements.matrixStatus.setAttribute("data-status", ev.overallStatus);
      }
      if (this.elements.countCompatible) this.elements.countCompatible.textContent = String(ev.counts.compatible);
      if (this.elements.countConditional) this.elements.countConditional.textContent = String(ev.counts.conditional);
      if (this.elements.countConflict) this.elements.countConflict.textContent = String(ev.counts.conflict);
      if (this.elements.countReview) this.elements.countReview.textContent = String(ev.counts.review);

      this.renderChart(ev.counts);
      this.renderTable(ev.evaluations);
      this.renderNotices(ev.noticeChecklist);
    }

    this.renderObligationCard();
  }

  renderChart(counts) {
    const wrap = this.elements.chartWrap;
    if (!wrap) return;
    const categories = [
      { key: "compatible", label: "Compatible", value: counts.compatible || 0, color: "#15803D" },
      { key: "conditional", label: "Conditional", value: counts.conditional || 0, color: "#B45309" },
      { key: "conflict", label: "Conflict", value: counts.conflict || 0, color: "#B91C1C" },
      { key: "review", label: "Manual Review", value: counts.review || 0, color: "#475569" },
    ];
    const max = Math.max(1, ...categories.map((c) => c.value));

    if (typeof document.createElementNS !== "function") {
      const summary = document.createElement("div");
      summary.textContent = categories.map((c) => `${c.label}: ${c.value}`).join(" | ");
      wrap.replaceChildren(summary);
      return;
    }

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 540 124");
    svg.setAttribute("class", "chart-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "SPDX compatibility breakdown bar chart");

    categories.forEach((cat, idx) => {
      const y = 12 + idx * 28;
      const barWidth = Math.round((cat.value / max) * 320);

      const label = document.createElementNS(SVG_NS, "text");
      label.setAttribute("x", "4");
      label.setAttribute("y", String(y + 15));
      label.setAttribute("font-size", "12");
      label.setAttribute("fill", "#1E293B");
      label.textContent = cat.label;

      const track = document.createElementNS(SVG_NS, "rect");
      track.setAttribute("x", "120");
      track.setAttribute("y", String(y + 3));
      track.setAttribute("width", "320");
      track.setAttribute("height", "16");
      track.setAttribute("rx", "4");
      track.setAttribute("fill", "#EDE9E0");

      const bar = document.createElementNS(SVG_NS, "rect");
      bar.setAttribute("x", "120");
      bar.setAttribute("y", String(y + 3));
      bar.setAttribute("width", String(barWidth));
      bar.setAttribute("height", "16");
      bar.setAttribute("rx", "4");
      bar.setAttribute("fill", cat.color);

      const count = document.createElementNS(SVG_NS, "text");
      count.setAttribute("x", "452");
      count.setAttribute("y", String(y + 15));
      count.setAttribute("font-size", "12");
      count.setAttribute("font-weight", "700");
      count.setAttribute("fill", "#1E293B");
      count.textContent = String(cat.value);

      svg.append(label, track, bar, count);
    });
    wrap.replaceChildren(svg);
  }

  renderTable(evaluations) {
    const tbody = this.elements.tbody;
    if (!tbody) return;
    const rows = [];
    for (const item of evaluations) {
      const tr = document.createElement("tr");

      const tdId = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "spdx-link-btn";
      btn.textContent = item.spdxId;
      btn.addEventListener("click", () => {
        this.store.inspectedLicense = LicensePolicyEngine.normalizeSpdxId(item.spdxId);
        if (this.elements.inspectSelect && Object.hasOwn(SPDX_LICENSES, this.store.inspectedLicense)) {
          this.elements.inspectSelect.value = this.store.inspectedLicense;
        }
        this.renderObligationCard();
      });
      tdId.appendChild(btn);

      const tdCat = document.createElement("td");
      tdCat.textContent = item.category || "unknown";

      const tdVerdict = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `verdict-pill verdict-${item.verdict}`;
      badge.textContent = item.verdict.toUpperCase();
      tdVerdict.appendChild(badge);

      const tdNet = document.createElement("td");
      tdNet.textContent = item.networkCopyleft ? "Yes (Network Copyleft)" : "No";

      const tdReason = document.createElement("td");
      tdReason.textContent = item.rationale;

      tr.append(tdId, tdCat, tdVerdict, tdNet, tdReason);
      rows.push(tr);
    }
    tbody.replaceChildren(...rows);
  }

  renderNotices(checklist) {
    const list = this.elements.noticeList;
    if (!list) return;
    const items = [];
    for (const text of checklist) {
      const li = document.createElement("li");
      li.textContent = text;
      items.push(li);
    }
    list.replaceChildren(...items);
  }

  renderObligationCard() {
    const info = LicensePolicyEngine.getObligations(this.store.inspectedLicense);
    if (!info.ok) return;
    if (this.elements.inspectSelect && info.found) {
      this.elements.inspectSelect.value = info.id;
    }
    if (this.elements.obligationTitle) {
      this.elements.obligationTitle.textContent = info.found ? `${info.id} — ${info.name}` : `${info.spdxId} — Unlisted SPDX`;
    }
    if (this.elements.obligationMeta) {
      this.elements.obligationMeta.textContent = info.found
        ? `Category: ${info.category} · Copyleft Scope: ${info.copyleftScope} · Patent Grant: ${info.patentGrant ? "Yes" : "No"} · OSI Approved: ${info.osiApproved ? "Yes" : "No"}`
        : "Not in the 18 built-in rules; manual review required.";
    }
    if (this.elements.obligationNotes) {
      this.elements.obligationNotes.textContent = info.found ? info.notes : info.obligations[0];
    }
    if (this.elements.obligationItems) {
      const lis = (info.obligations || []).map((o) => {
        const li = document.createElement("li");
        li.textContent = o;
        return li;
      });
      this.elements.obligationItems.replaceChildren(...lis);
    }
  }
}

LicenseApp.page = new LicenseApp();
