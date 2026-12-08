import { ADVISORY_CATALOG, PACKAGE_LICENSES } from "./advisory-db.js";
import { ManifestParser } from "./manifest-parser.js";

/**
 * Deterministic vulnerability & upgrade remediation engine with optional
 * CORS-enabled live OSV.dev enrichment strictly behind PrivacyFirewall.
 * Pure ES module (zero DOM access on import).
 */
export class ScannerEngine {
  static SEVERITY_WEIGHTS = {
    critical: 26,
    high: 16,
    medium: 7,
    low: 2,
  };

  static lookupPackageAdvisories(dep) {
    const hits = [];
    for (const adv of ADVISORY_CATALOG) {
      if (adv.ecosystem !== dep.ecosystem || adv.package.toLowerCase() !== dep.name.toLowerCase()) {
        continue;
      }
      if (ManifestParser.compareVersions(dep.version, adv.fixedVersion) < 0) {
        hits.push({
          ...adv,
          installedVersion: dep.version,
          packageKey: `${dep.ecosystem}:${dep.name}`,
          source: "curated-osv-snapshot",
        });
      }
    }
    return hits;
  }

  static licenseFor(dep) {
    const key = `${dep.ecosystem}:${dep.name}`;
    return PACKAGE_LICENSES[key] || (dep.isPrivate ? "Proprietary" : "MIT");
  }

  static async queryOsvLive(sanitized, fetchImpl = globalThis.fetch) {
    if (typeof fetchImpl !== "function" || !sanitized.queries.length || !sanitized.clean) {
      return { status: "skipped", byIndex: [] };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetchImpl("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries: sanitized.queries }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return { status: `osv-http-${res.status}`, byIndex: [] };
      }
      const data = await res.json();
      return {
        status: "live-enriched",
        byIndex: Array.isArray(data?.results) ? data.results : [],
      };
    } catch {
      return { status: "offline-fallback", byIndex: [] };
    } finally {
      clearTimeout(timer);
    }
  }

  static async scanDependencies(deps, firewall, options = {}) {
    const classified = deps.map((d) => firewall.classifyDependency(d));
    const publicDeps = classified.filter((d) => !d.isPrivate);
    const privateCount = classified.length - publicDeps.length;

    const findings = [];
    const seenKeys = new Set();

    for (const dep of publicDeps) {
      const hits = ScannerEngine.lookupPackageAdvisories(dep);
      for (const hit of hits) {
        const key = `${dep.name}:${hit.id}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          findings.push({
            ...hit,
            spdxLicense: ScannerEngine.licenseFor(dep),
          });
        }
      }
    }

    let osvStatus = "deterministic-local";
    if (options.liveOsv) {
      const sanitized = firewall.sanitizeForOsv(classified);
      const live = await ScannerEngine.queryOsvLive(sanitized, options.fetchImpl);
      osvStatus = live.status;
      if (live.status === "live-enriched") {
        live.byIndex.forEach((entry, idx) => {
          const pkg = sanitized.allowedPublic[idx];
          if (!pkg || !Array.isArray(entry?.vulns)) return;
          for (const vuln of entry.vulns) {
            const vid = vuln.id || "";
            if (!vid) continue;
            const already = findings.some((f) => f.package === pkg.name && (f.id === vid || f.osvId === vid));
            if (already) continue;
            findings.push({
              id: vid,
              osvId: vid,
              ecosystem: pkg.ecosystem,
              package: pkg.name,
              installedVersion: pkg.version,
              severity: "medium",
              cvss: 6.0,
              fixedVersion: "latest",
              breakingUpgrade: false,
              title: vuln.summary || `OSV advisory ${vid}`,
              url: `https://osv.dev/vulnerability/${vid}`,
              source: "live-osv-api",
              spdxLicense: ScannerEngine.licenseFor(pkg),
            });
          }
        });
      }
    }

    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    let rawRisk = 0;
    for (const f of findings) {
      const sev = severityCounts[f.severity] !== undefined ? f.severity : "low";
      severityCounts[sev] += 1;
      rawRisk += ScannerEngine.SEVERITY_WEIGHTS[sev] || 2;
    }
    const riskScore = Math.min(100, rawRisk);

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

    return {
      totalPackages: classified.length,
      publicPackageCount: publicDeps.length,
      privateRedactedCount: privateCount,
      osvStatus,
      severityCounts,
      riskScore,
      spdxLicenses,
      publicPackages,
      findings,
      remediation: ScannerEngine.buildRemediationPlan(findings),
    };
  }

  static buildRemediationPlan(findings) {
    const byPkg = new Map();
    for (const f of findings) {
      const key = `${f.ecosystem}:${f.package}`;
      const existing = byPkg.get(key);
      if (!existing) {
        byPkg.set(key, {
          ecosystem: f.ecosystem,
          package: f.package,
          installedVersion: f.installedVersion,
          targetVersion: f.fixedVersion,
          breakingUpgrade: Boolean(f.breakingUpgrade),
          advisories: [f.id],
          maxCvss: f.cvss,
        });
      } else {
        existing.advisories.push(f.id);
        existing.maxCvss = Math.max(existing.maxCvss, f.cvss);
        if (f.breakingUpgrade) existing.breakingUpgrade = true;
        if (f.fixedVersion !== "latest" && (existing.targetVersion === "latest" || ManifestParser.compareVersions(f.fixedVersion, existing.targetVersion) > 0)) {
          existing.targetVersion = f.fixedVersion;
        }
      }
    }

    const upgrades = [...byPkg.values()].sort((a, b) => b.maxCvss - a.maxCvss);
    const safeUpgrades = upgrades.filter((u) => !u.breakingUpgrade);
    const breakingUpgrades = upgrades.filter((u) => u.breakingUpgrade);
    const patchLines = upgrades.map((u) => {
      if (u.ecosystem === "npm") return `  "${u.package}": "^${u.targetVersion}",`;
      if (u.ecosystem === "PyPI") return `${u.package}>=${u.targetVersion}`;
      return `${u.package} -> ${u.targetVersion}`;
    });

    return {
      totalUpgrades: upgrades.length,
      safeCount: safeUpgrades.length,
      breakingCount: breakingUpgrades.length,
      safeUpgrades,
      breakingUpgrades,
      patchPreview: patchLines.join("\n"),
    };
  }

  static checkSinglePackages(packages, firewall) {
    if (!Array.isArray(packages) || !packages.length) {
      return { ok: false, reason: "Provide at least one package object { ecosystem, name, version }." };
    }
    const results = [];
    for (const pkg of packages) {
      const name = String(pkg?.name || "").trim();
      const ecosystem = String(pkg?.ecosystem || "npm").trim();
      const version = ManifestParser.normalizeVersion(pkg?.version || "0.0.0");
      if (!name) {
        return { ok: false, reason: "Every package entry must include a non-empty name." };
      }
      if (firewall.isPrivateName(name)) {
        results.push({
          ecosystem,
          name: "[REDACTED-PRIVATE-PACKAGE]",
          redacted: true,
          advisories: [],
          note: "Blocked by Egress Privacy Firewall: private package names are kept local.",
        });
        continue;
      }
      const hits = ScannerEngine.lookupPackageAdvisories({ ecosystem, name, version });
      results.push({
        ecosystem,
        name,
        version,
        redacted: false,
        spdxLicense: ScannerEngine.licenseFor({ ecosystem, name, isPrivate: false }),
        advisories: hits.map((h) => ({
          id: h.id,
          severity: h.severity,
          cvss: h.cvss,
          fixedVersion: h.fixedVersion,
          breakingUpgrade: h.breakingUpgrade,
          title: h.title,
          url: h.url,
        })),
      });
    }
    return { ok: true, results };
  }
}
