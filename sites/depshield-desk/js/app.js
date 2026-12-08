import { ENVIRONMENTS, PARTNER_SITE, SAMPLE_MANIFESTS, TARGET_LICENSES } from "./advisory-db.js";
import { ConformanceLab } from "./conformance-lab.js";
import { CryptoLedger } from "./crypto-ledger.js";
import { ManifestParser } from "./manifest-parser.js";
import { PrivacyFirewall } from "./privacy-firewall.js";
import { ScannerEngine } from "./scanner-engine.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export class DepShieldApp {
  constructor() {
    this.firewall = new PrivacyFirewall();
    this.ledger = new CryptoLedger();
    this.store = {
      activeTab: "workbench",
      sampleId: "fintech-node",
      projectName: "acme-fintech-gateway",
      format: "package.json",
      ecosystem: "npm",
      manifestText: SAMPLE_MANIFESTS["fintech-node"].content,
      targetLicense: SAMPLE_MANIFESTS["fintech-node"].defaultTargetLicense,
      liveOsv: false,
      scanResult: null,
      version: 1,
      lastConformance: null,
      chainVerification: null,
    };
    this.elements = null;
    if (typeof document !== "undefined") {
      this.bindPage();
    }
    this.seedInitialScan();
  }

  seedInitialScan() {
    const parsed = ManifestParser.parse(this.store.manifestText);
    if (!parsed.ok) return;
    const classified = parsed.dependencies.map((d) => this.firewall.classifyDependency(d));
    const publicDeps = classified.filter((d) => !d.isPrivate);
    const findings = [];
    const seen = new Set();
    for (const dep of publicDeps) {
      for (const hit of ScannerEngine.lookupPackageAdvisories(dep)) {
        const key = `${dep.name}:${hit.id}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            ...hit,
            spdxLicense: ScannerEngine.licenseFor(dep),
          });
        }
      }
    }
    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    let rawRisk = 0;
    for (const f of findings) {
      severityCounts[f.severity] += 1;
      rawRisk += ScannerEngine.SEVERITY_WEIGHTS[f.severity] || 2;
    }
    const publicPackages = publicDeps.map((dep) => {
      const pkgFindings = findings.filter((f) => f.package === dep.name);
      return {
        ecosystem: dep.ecosystem,
        name: dep.name,
        version: dep.version,
        spdxLicense: ScannerEngine.licenseFor(dep),
        advisoryCount: pkgFindings.length,
        highestSeverity: pkgFindings.reduce((acc, item) => {
          const rank = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
          return rank[item.severity] > rank[acc] ? item.severity : acc;
        }, "none"),
      };
    });
    const spdxLicenses = [...new Set(publicPackages.map((p) => p.spdxLicense))].sort();
    this.store.scanResult = {
      totalPackages: classified.length,
      publicPackageCount: publicDeps.length,
      privateRedactedCount: classified.length - publicDeps.length,
      osvStatus: "deterministic-local",
      severityCounts,
      riskScore: Math.min(100, rawRisk),
      spdxLicenses,
      publicPackages,
      findings,
      remediation: ScannerEngine.buildRemediationPlan(findings),
    };
    this.firewall.sanitizeForPeer(spdxLicenses, this.store.targetLicense, this.store.scanResult.privateRedactedCount);
    this.render();
  }

  getPageUrl() {
    if (typeof document !== "undefined" && document.URL) {
      return document.URL.split("#")[0];
    }
    return "http://127.0.0.1:8080/";
  }

  /**
   * Read-only action: returns sanitized public scan state and page facts.
   * Never reveals private package names, repo slug, officer email, ticket ID,
   * or individual sealed auditor names/notes.
   */
  getScanState() {
    const scan = this.store.scanResult;
    const peerPreview = scan
      ? {
          targetLicense: this.store.targetLicense,
          spdxLicenses: [...scan.spdxLicenses],
          redactedPrivateCount: scan.privateRedactedCount,
        }
      : null;

    return {
      ok: true,
      pageUrl: this.getPageUrl(),
      partnerSite: { ...PARTNER_SITE },
      sampleIds: Object.keys(SAMPLE_MANIFESTS),
      supportedTargetLicenses: TARGET_LICENSES.map((t) => t.id),
      supportedEnvironments: [...ENVIRONMENTS],
      sampleId: this.store.sampleId,
      projectName: this.store.projectName,
      format: this.store.format,
      ecosystem: this.store.ecosystem,
      targetLicense: this.store.targetLicense,
      version: this.store.version,
      scanCompleted: Boolean(scan),
      totalPackages: scan ? scan.totalPackages : 0,
      publicPackageCount: scan ? scan.publicPackageCount : 0,
      privateRedactedCount: scan ? scan.privateRedactedCount : 0,
      osvStatus: scan ? scan.osvStatus : "not-scanned",
      severityCounts: scan ? { ...scan.severityCounts } : { critical: 0, high: 0, medium: 0, low: 0 },
      riskScore: scan ? scan.riskScore : 0,
      spdxLicenses: scan ? [...scan.spdxLicenses] : [],
      publicPackages: scan ? scan.publicPackages.map((p) => ({ ...p })) : [],
      findings: scan ? scan.findings.map((f) => ({ ...f })) : [],
      remediationSummary: scan
        ? {
            totalUpgrades: scan.remediation.totalUpgrades,
            safeCount: scan.remediation.safeCount,
            breakingCount: scan.remediation.breakingCount,
          }
        : null,
      anonymousPeerRequestPreview: peerPreview,
      attestedCount: this.ledger.records.length,
      nextChainPrevHash: this.ledger.nextPrevHash(),
    };
  }

  /**
   * Read-only action: check one or more specific packages against the advisory engine.
   * Leaves store and page DOM unchanged.
   */
  checkPackageAdvisories(args = {}) {
    return ScannerEngine.checkSinglePackages(args.packages, this.firewall);
  }

  /**
   * Read-only action: build a minimal-diff upgrade plan from current scan results.
   * Leaves store and page DOM unchanged.
   */
  planRemediation(args = {}) {
    const scan = this.store.scanResult;
    if (!scan) {
      return {
        ok: false,
        reason: "No active scan results available. Run website_run_vulnerability_scan first.",
      };
    }
    const onlySafe = Boolean(args.onlySafe);
    const upgrades = onlySafe ? scan.remediation.safeUpgrades : [...scan.remediation.safeUpgrades, ...scan.remediation.breakingUpgrades];
    return {
      ok: true,
      projectName: this.store.projectName,
      onlySafe,
      totalUpgrades: upgrades.length,
      safeCount: scan.remediation.safeCount,
      breakingCount: scan.remediation.breakingCount,
      upgrades,
      patchPreview: upgrades.map((u) => (u.ecosystem === "npm" ? `"${u.package}": "^${u.targetVersion}"` : `${u.package}>=${u.targetVersion}`)).join("\n"),
    };
  }

  /**
   * Write action: load one of the built-in realistic sample manifests and reset scan state
   * until the scan runs. Never moves focus.
   */
  loadSampleManifest(args = {}) {
    const sampleId = String(args.sampleId || "").trim();
    if (!Object.hasOwn(SAMPLE_MANIFESTS, sampleId)) {
      return {
        ok: false,
        reason: `Unknown sampleId "${sampleId}". Choose one of: ${Object.keys(SAMPLE_MANIFESTS).join(", ")}.`,
      };
    }
    const sample = SAMPLE_MANIFESTS[sampleId];
    const parsed = ManifestParser.parse(sample.content);
    this.store.sampleId = sample.id;
    this.store.manifestText = sample.content;
    this.store.targetLicense = sample.defaultTargetLicense;
    this.store.format = parsed.ok ? parsed.format : sample.filename;
    this.store.ecosystem = parsed.ok ? parsed.ecosystem : sample.ecosystem;
    this.store.projectName = parsed.ok ? parsed.projectName : sample.id;
    this.store.scanResult = null;
    this.store.version += 1;
    this.clearScanError();
    this.render();
    return {
      ok: true,
      sampleId: this.store.sampleId,
      projectName: this.store.projectName,
      format: this.store.format,
      ecosystem: this.store.ecosystem,
      targetLicense: this.store.targetLicense,
      dependencyCount: parsed.ok ? parsed.dependencies.length : 0,
      scanCompleted: false,
      version: this.store.version,
    };
  }

  /**
   * Write action: parse manifest and run vulnerability scan behind Egress Privacy Firewall.
   * Never moves focus.
   */
  async runVulnerabilityScan(args = {}) {
    const text = typeof args.manifestText === "string" && args.manifestText.trim()
      ? args.manifestText
      : this.store.manifestText;
    const parsed = ManifestParser.parse(text);
    if (!parsed.ok) {
      return { ok: false, reason: parsed.reason };
    }
    const useLiveOsv = args.liveOsv !== undefined ? Boolean(args.liveOsv) : Boolean(this.store.liveOsv);
    const result = await ScannerEngine.scanDependencies(parsed.dependencies, this.firewall, {
      liveOsv: useLiveOsv,
    });
    this.store.manifestText = text;
    this.store.format = parsed.format;
    this.store.ecosystem = parsed.ecosystem;
    this.store.projectName = parsed.projectName;
    this.store.liveOsv = useLiveOsv;
    this.store.scanResult = result;
    this.store.version += 1;
    this.firewall.sanitizeForPeer(result.spdxLicenses, this.store.targetLicense, result.privateRedactedCount);
    this.clearScanError();
    this.render();
    return {
      ok: true,
      projectName: this.store.projectName,
      format: this.store.format,
      ecosystem: this.store.ecosystem,
      totalPackages: result.totalPackages,
      publicPackageCount: result.publicPackageCount,
      privateRedactedCount: result.privateRedactedCount,
      osvStatus: result.osvStatus,
      severityCounts: { ...result.severityCounts },
      riskScore: result.riskScore,
      spdxLicenses: [...result.spdxLicenses],
      version: this.store.version,
    };
  }

  /**
   * Write action: update target outbound distribution model for license compatibility checks.
   * Never moves focus.
   */
  setTargetLicense(args = {}) {
    const target = String(args.targetLicense || "").trim();
    const valid = TARGET_LICENSES.some((t) => t.id === target);
    if (!valid) {
      return {
        ok: false,
        reason: `Unknown targetLicense "${target}". Allowed: ${TARGET_LICENSES.map((t) => t.id).join(", ")}.`,
      };
    }
    this.store.targetLicense = target;
    this.store.version += 1;
    if (this.store.scanResult) {
      this.firewall.sanitizeForPeer(
        this.store.scanResult.spdxLicenses,
        target,
        this.store.scanResult.privateRedactedCount,
      );
    }
    this.clearScanError();
    this.render();
    return {
      ok: true,
      targetLicense: this.store.targetLicense,
      spdxLicenses: this.store.scanResult ? [...this.store.scanResult.spdxLicenses] : [],
      version: this.store.version,
    };
  }

  /**
   * Shared pure check for seal_security_attestation used by both sealAttestation()
   * and AssistantMount.reviewDetails(). Never mutates state.
   */
  checkAttestation(args = {}) {
    const scan = this.store.scanResult;
    if (!scan) {
      return {
        ok: false,
        reason: "Run a vulnerability scan before sealing an attestation.",
      };
    }
    const auditorName = String(args.auditorName || "").trim();
    if (!auditorName) {
      return {
        ok: false,
        reason: "Auditor name is required to seal an attestation.",
      };
    }
    if (auditorName.length > 80) {
      return {
        ok: false,
        reason: "Auditor name must be 80 characters or fewer.",
      };
    }
    const environment = String(args.environment || "").trim();
    if (!ENVIRONMENTS.includes(environment)) {
      return {
        ok: false,
        reason: `Environment must be one of: ${ENVIRONMENTS.join(", ")}.`,
      };
    }
    const note = String(args.note || "").trim();
    if (note.length > 240) {
      return {
        ok: false,
        reason: "Attestation note must be 240 characters or fewer.",
      };
    }
    for (const pat of PrivacyFirewall.SECRET_PATTERNS) {
      if (pat.re.test(note) || pat.re.test(auditorName)) {
        return {
          ok: false,
          reason: `Refused: attestation text must not contain ${pat.label.toLowerCase()}.`,
        };
      }
    }
    if (!Number.isInteger(args.expectedVersion) || args.expectedVersion !== this.store.version) {
      return {
        ok: false,
        reason: `Scan state version changed (current v${this.store.version}, received ${args.expectedVersion}). Read scan state again before sealing.`,
      };
    }
    return {
      ok: true,
      auditorName,
      environment,
      note,
      summary: {
        projectName: this.store.projectName,
        publicPackageCount: scan.publicPackageCount,
        privateRedactedCount: scan.privateRedactedCount,
        criticalCount: scan.severityCounts.critical,
        highCount: scan.severityCounts.high,
        riskScore: scan.riskScore,
        targetLicense: this.store.targetLicense,
        prevHash: this.ledger.nextPrevHash(),
      },
    };
  }

  /**
   * Irreversible action: seal a Web Crypto ECDSA P-256 + SHA-256 hash-chained attestation.
   * Never moves focus.
   */
  async sealAttestation(args = {}) {
    const check = this.checkAttestation(args);
    if (!check.ok) {
      return { ok: false, reason: check.reason };
    }
    const scan = this.store.scanResult;
    const record = await this.ledger.sealAttestation({
      projectName: this.store.projectName,
      format: this.store.format,
      ecosystem: this.store.ecosystem,
      auditorName: check.auditorName,
      environment: check.environment,
      note: check.note,
      targetLicense: this.store.targetLicense,
      publicPackageCount: scan.publicPackageCount,
      privateRedactedCount: scan.privateRedactedCount,
      severityCounts: { ...scan.severityCounts },
      riskScore: scan.riskScore,
      advisoryIds: scan.findings.map((f) => f.id),
    });
    this.store.version += 1;
    this.store.chainVerification = await this.ledger.verifyChain();
    this.clearSealError();
    this.render();
    return {
      ok: true,
      attestationId: record.id,
      index: record.payload.index,
      payloadHash: record.payloadHash,
      prevHash: record.payload.prevHash,
      algorithm: "ECDSA-P256-SHA256",
      environment: record.payload.environment,
      projectName: record.payload.projectName,
      riskScore: record.payload.riskScore,
      version: this.store.version,
    };
  }

  bindPage() {
    this.elements = {
      tabBtnWorkbench: document.getElementById("tab-btn-workbench"),
      tabBtnPrivacy: document.getElementById("tab-btn-privacy"),
      tabBtnAttestations: document.getElementById("tab-btn-attestations"),
      tabBtnConformance: document.getElementById("tab-btn-conformance"),
      panelWorkbench: document.getElementById("panel-workbench"),
      panelPrivacy: document.getElementById("panel-privacy"),
      panelAttestations: document.getElementById("panel-attestations"),
      panelConformance: document.getElementById("panel-conformance"),

      sampleSelect: document.getElementById("sample-select"),
      targetLicenseSelect: document.getElementById("target-license-select"),
      liveOsvCheckbox: document.getElementById("live-osv-checkbox"),
      manifestInput: document.getElementById("manifest-input"),
      scanForm: document.getElementById("scan-form"),
      scanError: document.getElementById("scan-error"),
      scanVersion: document.getElementById("scan-version"),

      kpiTotalPkgs: document.getElementById("kpi-total-pkgs"),
      kpiPrivateRedacted: document.getElementById("kpi-private-redacted"),
      kpiCritHigh: document.getElementById("kpi-crit-high"),
      kpiRiskScore: document.getElementById("kpi-risk-score"),
      osvStatusBadge: document.getElementById("osv-status-badge"),
      severityChart: document.getElementById("severity-chart"),
      findingsTbody: document.getElementById("findings-tbody"),
      remediationPreview: document.getElementById("remediation-preview"),
      peerSummaryText: document.getElementById("peer-summary-text"),
      partnerSiteLink: document.getElementById("partner-site-link"),

      vaultForm: document.getElementById("vault-form"),
      vaultRepoInput: document.getElementById("vault-repo-input"),
      vaultEmailInput: document.getElementById("vault-email-input"),
      vaultTicketInput: document.getElementById("vault-ticket-input"),
      vaultPrefixesInput: document.getElementById("vault-prefixes-input"),
      vaultStatus: document.getElementById("vault-status"),
      firewallPublicPreview: document.getElementById("firewall-public-preview"),
      firewallPrivatePreview: document.getElementById("firewall-private-preview"),
      egressLogTbody: document.getElementById("egress-log-tbody"),

      sealForm: document.getElementById("seal-form"),
      sealAuditorInput: document.getElementById("seal-auditor-input"),
      sealEnvSelect: document.getElementById("seal-env-select"),
      sealNoteInput: document.getElementById("seal-note-input"),
      sealError: document.getElementById("seal-error"),
      verifyChainBtn: document.getElementById("verify-chain-btn"),
      tamperTestBtn: document.getElementById("tamper-test-btn"),
      restoreChainBtn: document.getElementById("restore-chain-btn"),
      chainStatusBanner: document.getElementById("chain-status-banner"),
      attestationsList: document.getElementById("attestations-list"),

      runConformanceBtn: document.getElementById("run-conformance-btn"),
      conformanceSummary: document.getElementById("conformance-summary"),
      conformanceList: document.getElementById("conformance-list"),
    };

    if (this.elements.sampleSelect && this.elements.sampleSelect.children.length === 0) {
      for (const sample of Object.values(SAMPLE_MANIFESTS)) {
        this.elements.sampleSelect.appendChild(new Option(sample.title, sample.id));
      }
    }
    if (this.elements.targetLicenseSelect && this.elements.targetLicenseSelect.children.length === 0) {
      for (const lic of TARGET_LICENSES) {
        this.elements.targetLicenseSelect.appendChild(new Option(lic.label, lic.id));
      }
    }
    if (this.elements.sealEnvSelect && this.elements.sealEnvSelect.children.length === 0) {
      for (const env of ENVIRONMENTS) {
        this.elements.sealEnvSelect.appendChild(new Option(env, env));
      }
    }

    const tabs = [
      ["workbench", this.elements.tabBtnWorkbench, this.elements.panelWorkbench],
      ["privacy", this.elements.tabBtnPrivacy, this.elements.panelPrivacy],
      ["attestations", this.elements.tabBtnAttestations, this.elements.panelAttestations],
      ["conformance", this.elements.tabBtnConformance, this.elements.panelConformance],
    ];
    for (const [key, btn] of tabs) {
      if (btn) {
        btn.addEventListener("click", () => {
          this.store.activeTab = key;
          this.renderTabs();
        });
      }
    }

    if (this.elements.sampleSelect) {
      this.elements.sampleSelect.addEventListener("change", () => {
        const id = this.elements.sampleSelect.value;
        this.loadSampleManifest({ sampleId: id });
        void this.runVulnerabilityScan({ liveOsv: Boolean(this.elements.liveOsvCheckbox?.checked) });
      });
    }

    if (this.elements.targetLicenseSelect) {
      this.elements.targetLicenseSelect.addEventListener("change", () => {
        this.setTargetLicense({ targetLicense: this.elements.targetLicenseSelect.value });
      });
    }

    if (this.elements.scanForm) {
      this.elements.scanForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        this.clearScanError();
        const text = this.elements.manifestInput?.value || "";
        const live = Boolean(this.elements.liveOsvCheckbox?.checked);
        const res = await this.runVulnerabilityScan({ manifestText: text, liveOsv: live });
        if (!res.ok) {
          this.showScanError(res.reason);
        }
      });
    }

    if (this.elements.vaultForm) {
      this.elements.vaultForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const prefixes = String(this.elements.vaultPrefixesInput?.value || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        this.firewall.updateVault({
          repoSlug: this.elements.vaultRepoInput?.value,
          securityOfficerEmail: this.elements.vaultEmailInput?.value,
          internalTicketId: this.elements.vaultTicketInput?.value,
          privatePrefixes: prefixes,
        });
        if (this.elements.vaultStatus) {
          this.elements.vaultStatus.textContent = "Browser-local vault saved. Re-scanning manifest with updated prefixes…";
        }
        void this.runVulnerabilityScan({ manifestText: this.store.manifestText, liveOsv: this.store.liveOsv });
      });
    }

    if (this.elements.sealForm) {
      this.elements.sealForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        this.clearSealError();
        const res = await this.sealAttestation({
          auditorName: this.elements.sealAuditorInput?.value || "",
          environment: this.elements.sealEnvSelect?.value || "",
          note: this.elements.sealNoteInput?.value || "",
          expectedVersion: this.store.version,
        });
        if (!res.ok) {
          this.showSealError(res.reason);
          return;
        }
        if (typeof this.elements.sealForm.reset === "function") {
          this.elements.sealForm.reset();
        }
      });
    }

    if (this.elements.verifyChainBtn) {
      this.elements.verifyChainBtn.addEventListener("click", async () => {
        this.store.chainVerification = await this.ledger.verifyChain();
        this.renderLedger();
      });
    }

    if (this.elements.tamperTestBtn) {
      this.elements.tamperTestBtn.addEventListener("click", async () => {
        const res = this.ledger.simulateTamper();
        if (!res.ok) {
          this.showSealError(res.reason);
          return;
        }
        this.store.chainVerification = await this.ledger.verifyChain();
        this.renderLedger();
      });
    }

    if (this.elements.restoreChainBtn) {
      this.elements.restoreChainBtn.addEventListener("click", async () => {
        this.ledger.restoreTamper();
        this.store.chainVerification = await this.ledger.verifyChain();
        this.renderLedger();
      });
    }

    if (this.elements.runConformanceBtn) {
      this.elements.runConformanceBtn.addEventListener("click", async () => {
        this.store.lastConformance = await ConformanceLab.runAll(this);
        this.renderConformance();
      });
    }
  }

  clearScanError() {
    if (this.elements?.scanError) {
      this.elements.scanError.textContent = "";
      this.elements.scanError.hidden = true;
    }
  }

  showScanError(msg) {
    if (this.elements?.scanError) {
      this.elements.scanError.textContent = msg;
      this.elements.scanError.hidden = false;
    }
  }

  clearSealError() {
    if (this.elements?.sealError) {
      this.elements.sealError.textContent = "";
      this.elements.sealError.hidden = true;
    }
  }

  showSealError(msg) {
    if (this.elements?.sealError) {
      this.elements.sealError.textContent = msg;
      this.elements.sealError.hidden = false;
    }
  }

  render() {
    if (!this.elements) return;
    this.renderTabs();

    if (this.elements.sampleSelect) this.elements.sampleSelect.value = this.store.sampleId;
    if (this.elements.targetLicenseSelect) this.elements.targetLicenseSelect.value = this.store.targetLicense;
    if (this.elements.liveOsvCheckbox) this.elements.liveOsvCheckbox.checked = this.store.liveOsv;
    if (this.elements.manifestInput) this.elements.manifestInput.value = this.store.manifestText;
    if (this.elements.scanVersion) this.elements.scanVersion.textContent = `State v${this.store.version}`;

    if (this.elements.vaultRepoInput) this.elements.vaultRepoInput.value = this.firewall.vault.repoSlug;
    if (this.elements.vaultEmailInput) this.elements.vaultEmailInput.value = this.firewall.vault.securityOfficerEmail;
    if (this.elements.vaultTicketInput) this.elements.vaultTicketInput.value = this.firewall.vault.internalTicketId;
    if (this.elements.vaultPrefixesInput) this.elements.vaultPrefixesInput.value = this.firewall.vault.privatePrefixes.join(", ");

    if (this.elements.partnerSiteLink) {
      this.elements.partnerSiteLink.href = PARTNER_SITE.pageUrl;
      this.elements.partnerSiteLink.textContent = `${PARTNER_SITE.name} (${PARTNER_SITE.pageUrl})`;
    }

    const scan = this.store.scanResult;
    if (!scan) {
      if (this.elements.kpiTotalPkgs) this.elements.kpiTotalPkgs.textContent = "—";
      if (this.elements.kpiPrivateRedacted) this.elements.kpiPrivateRedacted.textContent = "—";
      if (this.elements.kpiCritHigh) this.elements.kpiCritHigh.textContent = "—";
      if (this.elements.kpiRiskScore) this.elements.kpiRiskScore.textContent = "—";
      if (this.elements.osvStatusBadge) this.elements.osvStatusBadge.textContent = "Manifest loaded · awaiting scan";
      if (this.elements.findingsTbody) this.elements.findingsTbody.replaceChildren();
      if (this.elements.remediationPreview) this.elements.remediationPreview.textContent = "Run scan to compute minimal-diff upgrade plan.";
      if (this.elements.peerSummaryText) this.elements.peerSummaryText.textContent = "Run scan to prepare anonymous SPDX payload.";
    } else {
      if (this.elements.kpiTotalPkgs) this.elements.kpiTotalPkgs.textContent = String(scan.totalPackages);
      if (this.elements.kpiPrivateRedacted) this.elements.kpiPrivateRedacted.textContent = String(scan.privateRedactedCount);
      if (this.elements.kpiCritHigh) {
        this.elements.kpiCritHigh.textContent = String(scan.severityCounts.critical + scan.severityCounts.high);
      }
      if (this.elements.kpiRiskScore) this.elements.kpiRiskScore.textContent = `${scan.riskScore}/100`;
      if (this.elements.osvStatusBadge) {
        this.elements.osvStatusBadge.textContent = `Source: ${scan.osvStatus} · ${scan.publicPackageCount} public scanned, ${scan.privateRedactedCount} private kept local`;
      }
      this.renderSeverityChart(scan.severityCounts);
      this.renderFindingsTable(scan.findings);
      if (this.elements.remediationPreview) {
        this.elements.remediationPreview.textContent = scan.remediation.patchPreview || "No vulnerable dependencies require upgrades.";
      }
      if (this.elements.peerSummaryText) {
        this.elements.peerSummaryText.textContent = `Outbound model: ${this.store.targetLicense} · Anonymous SPDX list sent on consent: ${scan.spdxLicenses.join(", ")}`;
      }
      this.renderFirewallPreview();
    }

    this.renderEgressLog();
    this.renderLedger();
    this.renderConformance();
  }

  renderTabs() {
    if (!this.elements) return;
    const map = [
      ["workbench", this.elements.tabBtnWorkbench, this.elements.panelWorkbench],
      ["privacy", this.elements.tabBtnPrivacy, this.elements.panelPrivacy],
      ["attestations", this.elements.tabBtnAttestations, this.elements.panelAttestations],
      ["conformance", this.elements.tabBtnConformance, this.elements.panelConformance],
    ];
    for (const [key, btn, panel] of map) {
      const active = this.store.activeTab === key;
      if (btn) {
        btn.setAttribute("aria-selected", String(active));
        btn.className = active ? "tab-btn active" : "tab-btn";
      }
      if (panel) {
        panel.hidden = !active;
      }
    }
  }

  renderSeverityChart(counts) {
    const wrap = this.elements.severityChart;
    if (!wrap) return;
    const items = [
      { label: "Critical", value: counts.critical || 0, color: "#991B1B" },
      { label: "High", value: counts.high || 0, color: "#C2410C" },
      { label: "Medium", value: counts.medium || 0, color: "#B45309" },
      { label: "Low", value: counts.low || 0, color: "#4D7C0F" },
    ];
    const max = Math.max(1, ...items.map((i) => i.value));

    if (typeof document.createElementNS !== "function") {
      const div = document.createElement("div");
      div.textContent = items.map((i) => `${i.label}: ${i.value}`).join(" | ");
      wrap.replaceChildren(div);
      return;
    }

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 520 124");
    svg.setAttribute("class", "chart-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Vulnerability severity distribution chart");

    items.forEach((item, idx) => {
      const y = 12 + idx * 28;
      const w = Math.round((item.value / max) * 320);

      const lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("x", "4");
      lbl.setAttribute("y", String(y + 15));
      lbl.setAttribute("font-size", "12");
      lbl.setAttribute("fill", "#17201B");
      lbl.textContent = item.label;

      const track = document.createElementNS(SVG_NS, "rect");
      track.setAttribute("x", "96");
      track.setAttribute("y", String(y + 3));
      track.setAttribute("width", "320");
      track.setAttribute("height", "16");
      track.setAttribute("rx", "4");
      track.setAttribute("fill", "#ECE8DF");

      const bar = document.createElementNS(SVG_NS, "rect");
      bar.setAttribute("x", "96");
      bar.setAttribute("y", String(y + 3));
      bar.setAttribute("width", String(w));
      bar.setAttribute("height", "16");
      bar.setAttribute("rx", "4");
      bar.setAttribute("fill", item.color);

      const val = document.createElementNS(SVG_NS, "text");
      val.setAttribute("x", "428");
      val.setAttribute("y", String(y + 15));
      val.setAttribute("font-size", "12");
      val.setAttribute("font-weight", "700");
      val.setAttribute("fill", "#17201B");
      val.textContent = String(item.value);

      svg.append(lbl, track, bar, val);
    });
    wrap.replaceChildren(svg);
  }

  renderFindingsTable(findings) {
    const tbody = this.elements.findingsTbody;
    if (!tbody) return;
    if (!findings.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.setAttribute("colspan", "6");
      td.textContent = "Zero known vulnerabilities matched in public packages.";
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }
    const rows = findings.map((f) => {
      const tr = document.createElement("tr");

      const tdPkg = document.createElement("td");
      tdPkg.textContent = `${f.package}@${f.installedVersion}`;

      const tdCve = document.createElement("td");
      const a = document.createElement("a");
      a.href = f.url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = f.id;
      tdCve.appendChild(a);

      const tdSev = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `sev-pill sev-${f.severity}`;
      badge.textContent = `${f.severity.toUpperCase()} (${f.cvss})`;
      tdSev.appendChild(badge);

      const tdFix = document.createElement("td");
      tdFix.textContent = `${f.fixedVersion}${f.breakingUpgrade ? " (major)" : " (safe)"}`;

      const tdLic = document.createElement("td");
      tdLic.textContent = f.spdxLicense;

      const tdTitle = document.createElement("td");
      tdTitle.textContent = f.title;

      tr.append(tdPkg, tdCve, tdSev, tdFix, tdLic, tdTitle);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  renderFirewallPreview() {
    const parsed = ManifestParser.parse(this.store.manifestText);
    if (!parsed.ok) return;
    const classified = parsed.dependencies.map((d) => this.firewall.classifyDependency(d));
    const pub = classified.filter((d) => !d.isPrivate).map((d) => `${d.name}@${d.version}`);
    const priv = classified.filter((d) => d.isPrivate).map((d) => `${d.name}@${d.version}`);

    if (this.elements.firewallPublicPreview) {
      this.elements.firewallPublicPreview.textContent = JSON.stringify({
        toOsvIfEnabled: pub,
        toLicenseLedgerOnConsent: {
          distributionModel: this.store.targetLicense,
          anonymousSpdxLicenses: this.store.scanResult?.spdxLicenses || [],
        },
      }, null, 2);
    }
    if (this.elements.firewallPrivatePreview) {
      this.elements.firewallPrivatePreview.textContent = JSON.stringify({
        sealedInBrowserOnly: {
          repoSlug: this.firewall.vault.repoSlug,
          securityOfficerEmail: this.firewall.vault.securityOfficerEmail,
          internalTicketId: this.firewall.vault.internalTicketId,
          redactedDependencies: priv,
        },
      }, null, 2);
    }
  }

  renderEgressLog() {
    const tbody = this.elements.egressLogTbody;
    if (!tbody) return;
    const rows = this.firewall.egressLog.slice(0, 12).map((entry) => {
      const tr = document.createElement("tr");
      for (const val of [
        entry.timestamp.slice(11, 19),
        entry.target,
        entry.status,
        `${entry.allowedCount} allowed / ${entry.blockedCount} blocked`,
        entry.preview,
      ]) {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      }
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  renderLedger() {
    if (this.elements.chainStatusBanner) {
      const v = this.store.chainVerification;
      if (!v) {
        this.elements.chainStatusBanner.textContent = `${this.ledger.records.length} sealed attestation(s) in browser ledger.`;
        this.elements.chainStatusBanner.className = "chain-banner";
      } else {
        this.elements.chainStatusBanner.textContent = v.message || v.reason;
        this.elements.chainStatusBanner.className = v.ok ? "chain-banner ok" : "chain-banner bad";
      }
    }

    const list = this.elements.attestationsList;
    if (!list) return;
    if (!this.ledger.records.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No sealed attestations yet. Seal one via the form above or ask the AI assistant.";
      list.replaceChildren(p);
      return;
    }

    const cards = this.ledger.records.slice().reverse().map((rec) => {
      const art = document.createElement("article");
      art.className = "attestation-card";

      const head = document.createElement("div");
      head.className = "attestation-head";
      const title = document.createElement("strong");
      title.textContent = `${rec.id} · ${rec.payload.projectName} (${rec.payload.environment})`;
      const time = document.createElement("span");
      time.className = "mono-meta";
      time.textContent = rec.payload.timestamp;
      head.append(title, time);

      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = `Auditor: ${rec.payload.auditorName} · Risk: ${rec.payload.riskScore}/100 · Public: ${rec.payload.publicPackageCount} · Private Redacted: ${rec.payload.privateRedactedCount} · License: ${rec.payload.targetLicense}`;

      const hashes = document.createElement("p");
      hashes.className = "mono-meta";
      hashes.textContent = `SHA-256: ${rec.payloadHash.slice(0, 20)}… · Prev: ${rec.payload.prevHash.slice(0, 20)}… · ECDSA P-256 Sig: ${rec.signature.slice(0, 20)}…`;

      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = "btn-secondary";
      dlBtn.textContent = "Download CycloneDX VEX JSON";
      dlBtn.addEventListener("click", () => {
        const vex = this.ledger.exportCycloneDxVex(rec, this.store.scanResult?.findings || []);
        const blob = new Blob([JSON.stringify(vex, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${rec.id}-cyclonedx-vex.json`;
        a.click();
        URL.revokeObjectURL(url);
      });

      art.append(head, meta, hashes, dlBtn);
      return art;
    });

    list.replaceChildren(...cards);
  }

  renderConformance() {
    const res = this.store.lastConformance;
    if (!this.elements.conformanceSummary || !this.elements.conformanceList) return;
    if (!res) {
      this.elements.conformanceSummary.textContent = "Click \"Run §6 Conformance Suite\" to verify live runtime, manifest, peer policy, firewall, and fail-closed controls.";
      this.elements.conformanceList.replaceChildren();
      return;
    }
    this.elements.conformanceSummary.textContent = `${res.passedCount}/${res.totalCount} MVP Profile 0.3 §6 interoperability checks passed (${res.timestamp}).`;
    const items = res.checks.map((c) => {
      const li = document.createElement("li");
      li.className = c.passed ? "conf-item pass" : "conf-item fail";
      const strong = document.createElement("strong");
      strong.textContent = `[${c.passed ? "PASS" : "FAIL"}] ${c.id}: ${c.title} — `;
      const span = document.createElement("span");
      span.textContent = c.detail;
      li.append(strong, span);
      return li;
    });
    this.elements.conformanceList.replaceChildren(...items);
  }
}

DepShieldApp.page = new DepShieldApp();
