/**
 * Egress Privacy Firewall & Browser-Local Vault for DepShield Desk.
 * Pure ES module (zero DOM access on import).
 * Keeps internal repo identifiers, security officer emails, ticket IDs, and
 * private-prefixed dependencies sealed locally (never sent to OSV, peer origins,
 * or model read-tool outputs).
 */

export class PrivacyFirewall {
  static DEFAULT_PREFIXES = ["@acme-internal/", "@internal/", "acme-", "private-"];

  static SECRET_PATTERNS = [
    { label: "Email address", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
    { label: "OpenAI/OpenRouter/Secret key", re: /\b(?:sk-[A-Za-z0-9_-]{8,}|otk_[A-Za-z0-9_-]{6,}|gsk_[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9_-]{6,}|AIza[0-9A-Za-z_-]{8,}|AQ\.[0-9A-Za-z_-]{8,})\b/ },
  ];

  constructor(initialVault = {}) {
    this.vault = {
      repoSlug: initialVault.repoSlug || "acme-corp/internal-payments-core",
      securityOfficerEmail: initialVault.securityOfficerEmail || "secops-lead@acme-internal.example",
      internalTicketId: initialVault.internalTicketId || "SEC-2026-4812",
      privatePrefixes: Array.isArray(initialVault.privatePrefixes)
        ? [...initialVault.privatePrefixes]
        : [...PrivacyFirewall.DEFAULT_PREFIXES],
    };
    this.egressLog = [];
  }

  updateVault(patch = {}) {
    if (typeof patch.repoSlug === "string" && patch.repoSlug.trim()) {
      this.vault.repoSlug = patch.repoSlug.trim();
    }
    if (typeof patch.securityOfficerEmail === "string" && patch.securityOfficerEmail.trim()) {
      this.vault.securityOfficerEmail = patch.securityOfficerEmail.trim();
    }
    if (typeof patch.internalTicketId === "string" && patch.internalTicketId.trim()) {
      this.vault.internalTicketId = patch.internalTicketId.trim();
    }
    if (Array.isArray(patch.privatePrefixes)) {
      const cleaned = patch.privatePrefixes.map((p) => String(p || "").trim()).filter(Boolean);
      if (cleaned.length) this.vault.privatePrefixes = cleaned;
    }
  }

  isPrivateName(name) {
    const lower = String(name || "").trim().toLowerCase();
    if (!lower) return false;
    return this.vault.privatePrefixes.some((prefix) => lower.startsWith(prefix.toLowerCase()));
  }

  classifyDependency(dep) {
    const isPrivate = this.isPrivateName(dep.name);
    return {
      ...dep,
      isPrivate,
    };
  }

  recordEgress(target, status, allowedCount, blockedCount, preview) {
    this.egressLog.unshift({
      timestamp: new Date().toISOString(),
      target,
      status,
      allowedCount,
      blockedCount,
      preview: String(preview || "").slice(0, 140),
    });
    if (this.egressLog.length > 30) {
      this.egressLog.length = 30;
    }
  }

  sanitizeForOsv(deps) {
    const allowedPublic = [];
    const blockedPrivate = [];
    for (const dep of deps) {
      if (this.isPrivateName(dep.name)) {
        blockedPrivate.push(dep.name);
      } else {
        allowedPublic.push({
          ecosystem: dep.ecosystem,
          name: dep.name,
          version: dep.version,
        });
      }
    }
    const queries = allowedPublic.map((d) => ({
      package: { name: d.name, ecosystem: d.ecosystem },
      version: d.version,
    }));
    const payloadText = JSON.stringify({ queries });
    const leak = this.scanForLeaks(payloadText, { log: false });
    const preview = `${allowedPublic.length} public pkgs (${blockedPrivate.length} private stripped)`;
    this.recordEgress(
      "https://api.osv.dev/v1/querybatch",
      leak.clean ? "allowed-sanitized" : "blocked-leak",
      allowedPublic.length,
      blockedPrivate.length,
      preview,
    );
    return {
      allowedPublic,
      blockedPrivate,
      queries,
      clean: leak.clean,
      leakReasons: leak.reasons,
      payloadDigest: `${allowedPublic.length} public / ${blockedPrivate.length} private redacted`,
    };
  }

  sanitizeForPeer(findingsOrLicenses, targetLicense, blockedItemsCount = 0) {
    const rawLicenses = Array.isArray(findingsOrLicenses)
      ? findingsOrLicenses.map((item) => (typeof item === "string" ? item : item.spdxLicense)).filter(Boolean)
      : [];
    const spdxLicenses = [...new Set(rawLicenses)].sort();
    const requestSummary = `Check ${targetLicense}: ${spdxLicenses.join(", ")}`.slice(0, 138);
    const leak = this.scanForLeaks(requestSummary, { log: false });
    this.recordEgress(
      "LicenseLedger Peer (cross-origin)",
      leak.clean ? "allowed-anonymous-spdx" : "blocked-leak",
      spdxLicenses.length,
      blockedItemsCount,
      requestSummary,
    );
    return {
      targetLicense,
      spdxLicenses,
      blockedItemsCount,
      requestSummary,
      clean: leak.clean,
      leakReasons: leak.reasons,
    };
  }

  scanForLeaks(text, options = { log: true }) {
    const value = String(text || "");
    const reasons = [];
    for (const pat of PrivacyFirewall.SECRET_PATTERNS) {
      if (pat.re.test(value)) {
        reasons.push(`Contains ${pat.label}`);
      }
    }
    for (const prefix of this.vault.privatePrefixes) {
      if (prefix && value.toLowerCase().includes(prefix.toLowerCase())) {
        reasons.push(`Contains private package prefix "${prefix}"`);
      }
    }
    for (const [label, secretVal] of [
      ["internal repo slug", this.vault.repoSlug],
      ["security officer email", this.vault.securityOfficerEmail],
      ["internal ticket ID", this.vault.internalTicketId],
    ]) {
      if (secretVal && value.includes(secretVal)) {
        reasons.push(`Contains ${label}`);
      }
    }
    const clean = reasons.length === 0;
    if (options.log !== false) {
      this.recordEgress("egress-guard", clean ? "clean" : "blocked-leak", clean ? 1 : 0, reasons.length, clean ? "Clean text" : reasons.join("; "));
    }
    return { clean, reasons };
  }
}
