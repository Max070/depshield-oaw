/**
 * Deterministic SPDX License Policy Engine & Store for LicenseLedger Peer.
 * Pure ES module with zero DOM access on import, shared identically by the
 * standalone page, site-actions.js, and bridge/bridge-actions.js.
 */

export const DISTRIBUTION_MODELS = [
  {
    id: "proprietary-saas",
    label: "Proprietary SaaS (Hosted Service)",
    summary: "Closed-source network-accessible SaaS product. Network copyleft licenses trigger disclosure obligations.",
  },
  {
    id: "commercial-onprem",
    label: "Commercial On-Premise Binary",
    summary: "Distributed proprietary software artifact. Strong copyleft requires full source availability upon distribution.",
  },
  {
    id: "apache-2.0",
    label: "Open Source — Apache-2.0",
    summary: "Permissive outbound license with explicit patent grant and NOTICE preservation.",
  },
  {
    id: "mit",
    label: "Open Source — MIT",
    summary: "Minimal permissive outbound license; incompatible with outbound strong copyleft inbound code.",
  },
  {
    id: "gpl-3.0",
    label: "Open Source — GPL-3.0-only",
    summary: "Strong copyleft outbound license; compatible with permissive & GPL-3.0-compatible code, conflicts with Apache-2.0? No (GPLv3 is Apache-2.0 compatible), conflicts with GPL-2.0-only.",
  },
];

export const SPDX_LICENSES = {
  "MIT": {
    id: "MIT",
    name: "MIT License",
    category: "permissive",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Include copyright notice", "Include MIT permission notice"],
    notes: "Broadly compatible with proprietary and open-source distribution models.",
  },
  "ISC": {
    id: "ISC",
    name: "ISC License",
    category: "permissive",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Include copyright notice", "Include ISC permission notice"],
    notes: "Functionally equivalent to simplified BSD/MIT.",
  },
  "BSD-2-Clause": {
    id: "BSD-2-Clause",
    name: "BSD 2-Clause Simplified License",
    category: "permissive",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Retain copyright notice and disclaimer in source/binary distributions"],
    notes: "Permissive; compatible across proprietary and copyleft projects.",
  },
  "BSD-3-Clause": {
    id: "BSD-3-Clause",
    name: "BSD 3-Clause New/Revised License",
    category: "permissive",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Retain copyright notice and disclaimer", "Do not use author names for endorsement without permission"],
    notes: "Permissive; non-endorsement clause must be honored in marketing.",
  },
  "Apache-2.0": {
    id: "Apache-2.0",
    name: "Apache License 2.0",
    category: "permissive",
    copyleftScope: "none",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Include Apache-2.0 license text", "Preserve NOTICE file if present", "State modifications made to files"],
    notes: "Includes explicit patent grant and patent retaliation clause; incompatible with GPL-2.0-only.",
  },
  "Unlicense": {
    id: "Unlicense",
    name: "The Unlicense",
    category: "public-domain",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["No attribution required; warranty disclaimer preserved"],
    notes: "Public-domain equivalent dedication.",
  },
  "0BSD": {
    id: "0BSD",
    name: "BSD Zero Clause License",
    category: "public-domain",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: true,
    obligations: ["No attribution required"],
    notes: "Ultra-permissive public-domain-like grant.",
  },
  "CC0-1.0": {
    id: "CC0-1.0",
    name: "Creative Commons Zero v1.0 Universal",
    category: "public-domain",
    copyleftScope: "none",
    patentGrant: false,
    osiApproved: false,
    obligations: ["Verify patent risk policy if required by legal counsel; no attribution needed"],
    notes: "Public domain dedication; note CC0 explicitly does not grant patent rights.",
  },
  "MPL-2.0": {
    id: "MPL-2.0",
    name: "Mozilla Public License 2.0",
    category: "weak-copyleft",
    copyleftScope: "file",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Disclose source for modified MPL-2.0 files", "Preserve copyright & MPL notices", "Inform recipients where modified source is available"],
    notes: "File-level weak copyleft; unmodified files can be combined with proprietary modules.",
  },
  "LGPL-2.1-only": {
    id: "LGPL-2.1-only",
    name: "GNU Lesser General Public License v2.1 only",
    category: "weak-copyleft",
    copyleftScope: "library",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Allow relinking/replacement of the LGPL library when distributed", "Provide LGPL-2.1 library source on distribution"],
    notes: "Library-level copyleft; dynamic linking or object relinking required for distributed binaries.",
  },
  "LGPL-3.0-only": {
    id: "LGPL-3.0-only",
    name: "GNU Lesser General Public License v3.0 only",
    category: "weak-copyleft",
    copyleftScope: "library",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Provide library source and installation information on binary distribution", "Preserve relinking capability"],
    notes: "Library-level copyleft with patent grant and anti-tivoization provisions for distributed devices.",
  },
  "EPL-2.0": {
    id: "EPL-2.0",
    name: "Eclipse Public License 2.0",
    category: "weak-copyleft",
    copyleftScope: "module",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Make modified EPL-2.0 module source available when distributed", "Include EPL-2.0 license and patent notice"],
    notes: "Module-level weak copyleft; compatible with separate proprietary modules.",
  },
  "GPL-2.0-only": {
    id: "GPL-2.0-only",
    name: "GNU General Public License v2.0 only",
    category: "strong-copyleft",
    copyleftScope: "derivative",
    patentGrant: false,
    osiApproved: true,
    obligations: ["Distribute full combined derivative source code under GPL-2.0-only", "Include license and modification notices"],
    notes: "Strong copyleft upon distribution; incompatible with Apache-2.0 and GPL-3.0-only.",
  },
  "GPL-3.0-only": {
    id: "GPL-3.0-only",
    name: "GNU General Public License v3.0 only",
    category: "strong-copyleft",
    copyleftScope: "derivative",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Disclose full derivative work source under GPL-3.0-only upon distribution", "Provide installation information for user products"],
    notes: "Strong copyleft on distribution; triggers source disclosure for combined commercial binaries.",
  },
  "AGPL-3.0-only": {
    id: "AGPL-3.0-only",
    name: "GNU Affero General Public License v3.0 only",
    category: "network-copyleft",
    copyleftScope: "network",
    patentGrant: true,
    osiApproved: true,
    obligations: ["Provide Corresponding Source to all remote network users", "Release combined service code under AGPL-3.0-only"],
    notes: "Network copyleft: SaaS interaction triggers full source disclosure even without binary distribution.",
  },
  "SSPL-1.0": {
    id: "SSPL-1.0",
    name: "Server Side Public License v1.0",
    category: "source-available",
    copyleftScope: "service",
    patentGrant: false,
    osiApproved: false,
    obligations: ["Release entire service management & hosting stack source under SSPL-1.0 if offered as a service"],
    notes: "Non-OSI source-available license; severe SaaS disclosure conflict for commercial or hosted services.",
  },
  "BSL-1.1": {
    id: "BSL-1.1",
    name: "Business Source License 1.1",
    category: "source-available",
    copyleftScope: "commercial-use-restriction",
    patentGrant: false,
    osiApproved: false,
    obligations: ["Verify Additional Use Grant limitations before production/SaaS use", "Retain change date and eventual open-source license notice"],
    notes: "Non-OSI delayed open-source license; restricts competitive/production use prior to Change Date.",
  },
  "Proprietary": {
    id: "Proprietary",
    name: "Commercial / Proprietary License",
    category: "proprietary",
    copyleftScope: "vendor-contract",
    patentGrant: false,
    osiApproved: false,
    obligations: ["Execute commercial agreement / seat license before distribution or production deployment"],
    notes: "Requires signed vendor contract; incompatible with outbound OSI copyleft or open-source redistribution.",
  },
};

const ALIAS_MAP = {
  "apache 2.0": "Apache-2.0",
  "apache2": "Apache-2.0",
  "gpl-3.0": "GPL-3.0-only",
  "gplv3": "GPL-3.0-only",
  "gpl-2.0": "GPL-2.0-only",
  "gplv2": "GPL-2.0-only",
  "agpl-3.0": "AGPL-3.0-only",
  "agplv3": "AGPL-3.0-only",
  "lgpl-3.0": "LGPL-3.0-only",
  "lgpl-2.1": "LGPL-2.1-only",
  "bsd-2": "BSD-2-Clause",
  "bsd-3": "BSD-3-Clause",
  "cc0": "CC0-1.0",
  "sspl": "SSPL-1.0",
  "bsl": "BSL-1.1",
};

export class LicensePolicyEngine {
  static DISCLAIMER = "Deterministic SPDX policy matrix; informational compliance signal, not legal advice.";

  static normalizeSpdxId(raw) {
    const cleaned = String(raw || "").trim();
    if (!cleaned) return "";
    if (Object.hasOwn(SPDX_LICENSES, cleaned)) return cleaned;
    const lower = cleaned.toLowerCase();
    for (const key of Object.keys(SPDX_LICENSES)) {
      if (key.toLowerCase() === lower) return key;
    }
    if (Object.hasOwn(ALIAS_MAP, lower)) return ALIAS_MAP[lower];
    return cleaned;
  }

  static distributionIds() {
    return DISTRIBUTION_MODELS.map((m) => m.id);
  }

  static licenseIds() {
    return Object.keys(SPDX_LICENSES);
  }

  static getCatalog() {
    return {
      disclaimer: LicensePolicyEngine.DISCLAIMER,
      distributionModels: DISTRIBUTION_MODELS.map((m) => ({ ...m })),
      licenses: Object.values(SPDX_LICENSES).map((lic) => ({
        id: lic.id,
        name: lic.name,
        category: lic.category,
        copyleftScope: lic.copyleftScope,
        osiApproved: lic.osiApproved,
        patentGrant: lic.patentGrant,
        obligations: [...lic.obligations],
      })),
    };
  }

  static getObligations(rawSpdxId) {
    const spdxId = LicensePolicyEngine.normalizeSpdxId(rawSpdxId);
    if (!spdxId) {
      return { ok: false, reason: "Provide a non-empty SPDX license identifier." };
    }
    const entry = SPDX_LICENSES[spdxId];
    if (!entry) {
      return {
        ok: true,
        found: false,
        spdxId,
        status: "review",
        obligations: ["Manual legal review required: SPDX identifier is outside the 18 built-in deterministic rules."],
        disclaimer: LicensePolicyEngine.DISCLAIMER,
      };
    }
    return {
      ok: true,
      found: true,
      ...entry,
      obligations: [...entry.obligations],
      disclaimer: LicensePolicyEngine.DISCLAIMER,
    };
  }

  static evaluateSingle(rawSpdxId, distributionModel) {
    const spdxId = LicensePolicyEngine.normalizeSpdxId(rawSpdxId);
    if (!spdxId) {
      return {
        spdxId: "",
        verdict: "review",
        rationale: "Empty license identifier.",
        networkCopyleft: false,
        obligations: [],
      };
    }

    // Compound SPDX expressions: evaluate OR (best option) or AND (strictest option)
    if (/\s+OR\s+/i.test(spdxId)) {
      const parts = spdxId.split(/\s+OR\s+/i).map((p) => p.replace(/^\(|\)$/g, "").trim()).filter(Boolean);
      const sub = parts.map((p) => LicensePolicyEngine.evaluateSingle(p, distributionModel));
      const rank = { compatible: 0, conditional: 1, review: 2, conflict: 3 };
      sub.sort((a, b) => rank[a.verdict] - rank[b.verdict]);
      const chosen = sub[0];
      return {
        spdxId,
        verdict: chosen.verdict,
        category: chosen.category || "compound-or",
        rationale: `Dual-licensed (${parts.join(" OR ")}): selecting ${chosen.spdxId} yields ${chosen.verdict}. ${chosen.rationale}`,
        networkCopyleft: sub.every((s) => s.networkCopyleft),
        obligations: chosen.obligations,
      };
    }

    if (/\s+AND\s+/i.test(spdxId)) {
      const parts = spdxId.split(/\s+AND\s+/i).map((p) => p.replace(/^\(|\)$/g, "").trim()).filter(Boolean);
      const sub = parts.map((p) => LicensePolicyEngine.evaluateSingle(p, distributionModel));
      const rank = { conflict: 0, review: 1, conditional: 2, compatible: 3 };
      sub.sort((a, b) => rank[a.verdict] - rank[b.verdict]);
      const strictest = sub[0];
      return {
        spdxId,
        verdict: strictest.verdict,
        category: strictest.category || "compound-and",
        rationale: `Conjunctive (${parts.join(" AND ")}): governed by strictest term (${strictest.spdxId}). ${strictest.rationale}`,
        networkCopyleft: sub.some((s) => s.networkCopyleft),
        obligations: [...new Set(sub.flatMap((s) => s.obligations))],
      };
    }

    const lic = SPDX_LICENSES[spdxId];
    if (!lic) {
      return {
        spdxId,
        verdict: "review",
        category: "unknown",
        rationale: `Unrecognized SPDX expression "${spdxId}"; route to manual license review.`,
        networkCopyleft: false,
        obligations: ["Perform manual license audit before release."],
      };
    }

    const networkCopyleft = lic.copyleftScope === "network" || lic.copyleftScope === "service";

    if (distributionModel === "proprietary-saas") {
      if (lic.id === "AGPL-3.0-only" || lic.id === "SSPL-1.0") {
        return {
          spdxId: lic.id,
          verdict: "conflict",
          category: lic.category,
          rationale: `${lic.id} enforces network/service-wide source disclosure (${lic.copyleftScope}), conflicting with closed Proprietary SaaS.`,
          networkCopyleft: true,
          obligations: [...lic.obligations],
        };
      }
      if (lic.id === "BSL-1.1" || lic.id === "Proprietary") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: `${lic.id} requires commercial/additional-use verification for production SaaS.`,
          networkCopyleft: false,
          obligations: [...lic.obligations],
        };
      }
      if (lic.category === "strong-copyleft" || lic.category === "weak-copyleft") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: `${lic.id} does not trigger distribution copyleft over SaaS alone, provided no client binaries are distributed and modified files/notices are tracked.`,
          networkCopyleft: false,
          obligations: [...lic.obligations],
        };
      }
      return {
        spdxId: lic.id,
        verdict: "compatible",
        category: lic.category,
        rationale: `${lic.id} is permissive for Proprietary SaaS with standard notice attribution.`,
        networkCopyleft: false,
        obligations: [...lic.obligations],
      };
    }

    if (distributionModel === "commercial-onprem") {
      if (lic.category === "strong-copyleft" || lic.category === "network-copyleft" || lic.id === "SSPL-1.0") {
        return {
          spdxId: lic.id,
          verdict: "conflict",
          category: lic.category,
          rationale: `${lic.id} requires disclosing combined derivative source code when distributed on-premise.`,
          networkCopyleft,
          obligations: [...lic.obligations],
        };
      }
      if (lic.category === "weak-copyleft" || lic.id === "BSL-1.1" || lic.id === "Proprietary") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: `${lic.id} requires boundary isolation (dynamic linking / unmodified files / commercial terms) in distributed on-prem builds.`,
          networkCopyleft: false,
          obligations: [...lic.obligations],
        };
      }
      return {
        spdxId: lic.id,
        verdict: "compatible",
        category: lic.category,
        rationale: `${lic.id} permits commercial on-premise binary distribution with notices.`,
        networkCopyleft: false,
        obligations: [...lic.obligations],
      };
    }

    if (distributionModel === "apache-2.0") {
      if (lic.category === "strong-copyleft" || lic.category === "network-copyleft" || lic.id === "SSPL-1.0" || lic.id === "Proprietary" || lic.id === "BSL-1.1") {
        return {
          spdxId: lic.id,
          verdict: "conflict",
          category: lic.category,
          rationale: `${lic.id} cannot be redistributed under an outbound Apache-2.0 license.`,
          networkCopyleft,
          obligations: [...lic.obligations],
        };
      }
      if (lic.category === "weak-copyleft") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: `${lic.id} files retain their own weak-copyleft terms alongside Apache-2.0 modules.`,
          networkCopyleft: false,
          obligations: [...lic.obligations],
        };
      }
      return {
        spdxId: lic.id,
        verdict: "compatible",
        category: lic.category,
        rationale: `${lic.id} is cleanly compatible with outbound Apache-2.0 distribution.`,
        networkCopyleft: false,
        obligations: [...lic.obligations],
      };
    }

    if (distributionModel === "mit") {
      if (lic.category === "strong-copyleft" || lic.category === "network-copyleft" || lic.category === "weak-copyleft" || lic.id === "SSPL-1.0" || lic.id === "Proprietary" || lic.id === "BSL-1.1") {
        return {
          spdxId: lic.id,
          verdict: "conflict",
          category: lic.category,
          rationale: `${lic.id} imposes copyleft/patent/commercial conditions incompatible with minimal outbound MIT terms.`,
          networkCopyleft,
          obligations: [...lic.obligations],
        };
      }
      if (lic.id === "Apache-2.0") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: "Apache-2.0 patent & NOTICE clauses must still be carried alongside MIT code.",
          networkCopyleft: false,
          obligations: [...lic.obligations],
        };
      }
      return {
        spdxId: lic.id,
        verdict: "compatible",
        category: lic.category,
        rationale: `${lic.id} aligns directly with permissive outbound MIT.`,
        networkCopyleft: false,
        obligations: [...lic.obligations],
      };
    }

    if (distributionModel === "gpl-3.0") {
      if (lic.id === "GPL-2.0-only" || lic.id === "SSPL-1.0" || lic.id === "BSL-1.1" || lic.id === "Proprietary") {
        return {
          spdxId: lic.id,
          verdict: "conflict",
          category: lic.category,
          rationale: `${lic.id} is incompatible with GPL-3.0-only derivative redistribution.`,
          networkCopyleft,
          obligations: [...lic.obligations],
        };
      }
      if (lic.id === "AGPL-3.0-only") {
        return {
          spdxId: lic.id,
          verdict: "conditional",
          category: lic.category,
          rationale: "Combining GPL-3.0-only with AGPL-3.0-only upgrades network-service obligations to AGPL-3.0.",
          networkCopyleft: true,
          obligations: [...lic.obligations],
        };
      }
      return {
        spdxId: lic.id,
        verdict: "compatible",
        category: lic.category,
        rationale: `${lic.id} is compatible with outbound GPL-3.0-only distribution.`,
        networkCopyleft: false,
        obligations: [...lic.obligations],
      };
    }

    return {
      spdxId: lic.id,
      verdict: "review",
      category: lic.category,
      rationale: `Unsupported distribution model "${distributionModel}".`,
      networkCopyleft,
      obligations: [...lic.obligations],
    };
  }

  static evaluateMatrix(licenses, distributionModel) {
    if (!LicensePolicyEngine.distributionIds().includes(distributionModel)) {
      return {
        ok: false,
        reason: `Unknown distribution model "${distributionModel}". Allowed: ${LicensePolicyEngine.distributionIds().join(", ")}.`,
      };
    }
    if (!Array.isArray(licenses) || licenses.length === 0) {
      return {
        ok: false,
        reason: "Provide at least one SPDX license identifier to evaluate.",
      };
    }
    const deduped = [...new Set(licenses.map((l) => String(l || "").trim()).filter(Boolean))];
    if (deduped.length === 0) {
      return {
        ok: false,
        reason: "Provide at least one non-empty SPDX license identifier.",
      };
    }

    const evaluations = deduped.map((lic) => LicensePolicyEngine.evaluateSingle(lic, distributionModel));
    const counts = { compatible: 0, conditional: 0, conflict: 0, review: 0 };
    const allObligations = new Set();
    for (const item of evaluations) {
      counts[item.verdict] = (counts[item.verdict] || 0) + 1;
      for (const ob of item.obligations) {
        allObligations.add(ob);
      }
    }

    const overallStatus = counts.conflict > 0
      ? "conflict-detected"
      : counts.review > 0
        ? "manual-review-needed"
        : counts.conditional > 0
          ? "conditional-pass"
          : "clean-pass";

    return {
      ok: true,
      distributionModel,
      overallStatus,
      counts,
      evaluations,
      noticeChecklist: [...allObligations],
      disclaimer: LicensePolicyEngine.DISCLAIMER,
    };
  }
}

export class LicenseLedgerStore {
  constructor() {
    this.distributionModel = "proprietary-saas";
    this.selectedLicenses = ["MIT", "Apache-2.0", "MPL-2.0", "GPL-3.0-only", "AGPL-3.0-only"];
    this.inspectedLicense = "AGPL-3.0-only";
    this.version = 1;
    this.lastEvaluation = LicensePolicyEngine.evaluateMatrix(this.selectedLicenses, this.distributionModel);
  }
}
