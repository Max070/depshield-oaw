/**
 * Browser-native dependency manifest parser supporting package.json,
 * requirements.txt, Cargo.toml, and go.mod. Pure ES module (no DOM access).
 */

export class ManifestParser {
  static MAX_BYTES = 150_000;

  static normalizeVersion(raw) {
    const cleaned = String(raw || "").trim();
    if (!cleaned) return "0.0.0";
    // Strip leading range symbols (^, ~, >=, ==, v, etc.)
    const m = cleaned.match(/(\d+(?:\.\d+){0,2})/);
    return m ? m[1] : cleaned;
  }

  static compareVersions(a, b) {
    const pa = ManifestParser.normalizeVersion(a).split(".").map((n) => parseInt(n, 10) || 0);
    const pb = ManifestParser.normalizeVersion(b).split(".").map((n) => parseInt(n, 10) || 0);
    const len = Math.max(pa.length, pb.length, 3);
    for (let i = 0; i < len; i += 1) {
      const av = pa[i] || 0;
      const bv = pb[i] || 0;
      if (av < bv) return -1;
      if (av > bv) return 1;
    }
    return 0;
  }

  static detectFormat(text) {
    const trimmed = String(text || "").trim();
    if (!trimmed) return "unknown";
    if (trimmed.startsWith("{")) return "package.json";
    if (/^\s*\[package\]/m.test(trimmed) || /^\s*\[dependencies\]/m.test(trimmed)) return "Cargo.toml";
    if (/^\s*module\s+\S+/m.test(trimmed) && /\brequire\b/m.test(trimmed)) return "go.mod";
    return "requirements.txt";
  }

  static parse(text, formatHint = "auto") {
    const raw = String(text || "");
    if (!raw.trim()) {
      return { ok: false, reason: "Manifest content is empty." };
    }
    if (raw.length > ManifestParser.MAX_BYTES) {
      return { ok: false, reason: `Manifest exceeds ${ManifestParser.MAX_BYTES} character limit.` };
    }

    const format = formatHint === "auto" ? ManifestParser.detectFormat(raw) : formatHint;
    if (format === "package.json") {
      return ManifestParser.parsePackageJson(raw);
    }
    if (format === "requirements.txt") {
      return ManifestParser.parseRequirementsTxt(raw);
    }
    if (format === "Cargo.toml") {
      return ManifestParser.parseCargoToml(raw);
    }
    if (format === "go.mod") {
      return ManifestParser.parseGoMod(raw);
    }
    return { ok: false, reason: `Unsupported manifest format "${format}".` };
  }

  static parsePackageJson(raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      return { ok: false, reason: `Invalid package.json JSON: ${error.message}` };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, reason: "package.json must be a JSON object." };
    }
    const deps = [];
    const sections = [
      { key: "dependencies", dev: false },
      { key: "devDependencies", dev: true },
      { key: "optionalDependencies", dev: false },
    ];
    for (const sec of sections) {
      const map = parsed[sec.key];
      if (!map || typeof map !== "object") continue;
      for (const [name, ver] of Object.entries(map)) {
        if (typeof ver !== "string") continue;
        deps.push({
          ecosystem: "npm",
          name: String(name).trim(),
          rawSpec: ver.trim(),
          version: ManifestParser.normalizeVersion(ver),
          dev: sec.dev,
        });
      }
    }
    if (!deps.length) {
      return { ok: false, reason: "No dependencies or devDependencies found in package.json." };
    }
    return {
      ok: true,
      format: "package.json",
      ecosystem: "npm",
      projectName: String(parsed.name || "unnamed-npm-project"),
      dependencies: deps,
    };
  }

  static parseRequirementsTxt(raw) {
    const deps = [];
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const noComment = line.split("#")[0].trim();
      if (!noComment || noComment.startsWith("-")) continue;
      const m = noComment.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(?:===|==|>=|<=|~=|!=|>|<)?\s*([^\s;,]+)?/);
      if (!m) continue;
      const name = m[1].replace(/\[.*\]$/, "").trim();
      const rawSpec = (m[2] || "0.0.0").trim();
      deps.push({
        ecosystem: "PyPI",
        name,
        rawSpec,
        version: ManifestParser.normalizeVersion(rawSpec),
        dev: false,
      });
    }
    if (!deps.length) {
      return { ok: false, reason: "No dependencies found in requirements.txt." };
    }
    return {
      ok: true,
      format: "requirements.txt",
      ecosystem: "PyPI",
      projectName: "python-requirements",
      dependencies: deps,
    };
  }

  static parseCargoToml(raw) {
    const deps = [];
    let inDeps = false;
    let projectName = "rust-crate";
    for (const line of raw.split(/\r?\n/)) {
      const clean = line.split("#")[0].trim();
      if (!clean) continue;
      const section = clean.match(/^\[([^\]]+)\]$/);
      if (section) {
        const secName = section[1].trim();
        inDeps = secName === "dependencies" || secName === "dev-dependencies";
        continue;
      }
      const nameMatch = clean.match(/^name\s*=\s*"([^"]+)"/);
      if (nameMatch && projectName === "rust-crate") {
        projectName = nameMatch[1];
      }
      if (!inDeps) continue;
      const simple = clean.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
      if (simple) {
        deps.push({
          ecosystem: "crates.io",
          name: simple[1],
          rawSpec: simple[2],
          version: ManifestParser.normalizeVersion(simple[2]),
          dev: false,
        });
        continue;
      }
      const inlineTable = clean.match(/^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/);
      if (inlineTable) {
        deps.push({
          ecosystem: "crates.io",
          name: inlineTable[1],
          rawSpec: inlineTable[2],
          version: ManifestParser.normalizeVersion(inlineTable[2]),
          dev: false,
        });
      }
    }
    if (!deps.length) {
      return { ok: false, reason: "No dependencies found in Cargo.toml." };
    }
    return {
      ok: true,
      format: "Cargo.toml",
      ecosystem: "crates.io",
      projectName,
      dependencies: deps,
    };
  }

  static parseGoMod(raw) {
    const deps = [];
    let projectName = "go-module";
    let inBlock = false;
    for (const line of raw.split(/\r?\n/)) {
      const clean = line.split("//")[0].trim();
      if (!clean) continue;
      const modMatch = clean.match(/^module\s+(\S+)/);
      if (modMatch) {
        projectName = modMatch[1];
        continue;
      }
      if (/^require\s*\($/.test(clean)) {
        inBlock = true;
        continue;
      }
      if (inBlock && clean === ")") {
        inBlock = false;
        continue;
      }
      const reqLine = clean.replace(/^require\s+/, "");
      if (inBlock || clean.startsWith("require ")) {
        const parts = reqLine.split(/\s+/);
        if (parts.length >= 2 && /^v?\d/.test(parts[1])) {
          deps.push({
            ecosystem: "Go",
            name: parts[0],
            rawSpec: parts[1],
            version: ManifestParser.normalizeVersion(parts[1]),
            dev: false,
          });
        }
      }
    }
    if (!deps.length) {
      return { ok: false, reason: "No require dependencies found in go.mod." };
    }
    return {
      ok: true,
      format: "go.mod",
      ecosystem: "Go",
      projectName,
      dependencies: deps,
    };
  }
}
