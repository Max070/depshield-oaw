/**
 * Cryptographic Attestation Ledger using Web Crypto ECDSA P-256 + SHA-256 hash chains.
 * Supports CycloneDX 1.5 VEX JSON export and 1-byte tamper detection.
 * Pure ES module (zero DOM access on import).
 */

const GENESIS_HASH = "0".repeat(64);
const STORAGE_KEY = "depshield.attestations.v1";

function toHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function fromBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export class CryptoLedger {
  constructor() {
    this.keyPair = null;
    this.publicJwk = null;
    this.records = [];
    this.backupPayloads = new Map();
    this.tamperedIndex = null;
    this.loadStored();
  }

  get subtle() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error("Web Crypto subtle API is unavailable in this environment.");
    }
    return globalThis.crypto.subtle;
  }

  loadStored() {
    try {
      if (typeof globalThis.localStorage !== "undefined") {
        const raw = globalThis.localStorage.getItem(STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed.records)) {
            this.records = parsed.records;
          }
        }
      }
    } catch {
      this.records = [];
    }
  }

  saveStored() {
    try {
      if (typeof globalThis.localStorage !== "undefined") {
        globalThis.localStorage.setItem(STORAGE_KEY, JSON.stringify({ records: this.records }));
      }
    } catch {
      // Ignore storage quota or Node non-browser storage absence
    }
  }

  async ensureKeys() {
    if (this.keyPair && this.publicJwk) return;
    this.keyPair = await this.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    this.publicJwk = await this.subtle.exportKey("jwk", this.keyPair.publicKey);
  }

  static canonicalJson(value) {
    if (Array.isArray(value)) {
      return `[${value.map((v) => CryptoLedger.canonicalJson(v)).join(",")}]`;
    }
    if (value && typeof value === "object") {
      const keys = Object.keys(value).sort();
      return `{${keys.map((k) => `${JSON.stringify(k)}:${CryptoLedger.canonicalJson(value[k])}`).join(",")}}`;
    }
    return JSON.stringify(value);
  }

  async sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    const digest = await this.subtle.digest("SHA-256", data);
    return toHex(digest);
  }

  nextPrevHash() {
    if (!this.records.length) return GENESIS_HASH;
    return this.records[this.records.length - 1].payloadHash;
  }

  async sealAttestation(payload) {
    this.restoreTamper();
    await this.ensureKeys();

    const prevHash = this.nextPrevHash();
    const index = this.records.length + 1;
    const timestamp = new Date().toISOString();
    const body = {
      index,
      timestamp,
      prevHash,
      ...payload,
    };
    const canonical = CryptoLedger.canonicalJson(body);
    const payloadHash = await this.sha256Hex(canonical);
    const sigBuf = await this.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      this.keyPair.privateKey,
      new TextEncoder().encode(payloadHash),
    );
    const record = {
      id: `ATT-${String(index).padStart(4, "0")}-${payloadHash.slice(0, 8)}`,
      payload: body,
      payloadHash,
      signature: toBase64(sigBuf),
      publicJwk: this.publicJwk,
    };
    this.records.push(record);
    this.saveStored();
    return record;
  }

  async verifyChain() {
    if (!this.records.length) {
      return { ok: true, count: 0, message: "No attestations sealed yet." };
    }
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.records.length; i += 1) {
      const rec = this.records[i];
      if (rec.payload.prevHash !== expectedPrev) {
        return {
          ok: false,
          brokenAt: i,
          recordId: rec.id,
          reason: `Chain break at ${rec.id}: expected prevHash ${expectedPrev.slice(0, 12)}..., got ${String(rec.payload.prevHash).slice(0, 12)}...`,
        };
      }
      const recomputedHash = await this.sha256Hex(CryptoLedger.canonicalJson(rec.payload));
      if (recomputedHash !== rec.payloadHash) {
        return {
          ok: false,
          brokenAt: i,
          recordId: rec.id,
          reason: `TAMPER DETECTED at ${rec.id}: SHA-256 payload digest mismatch (expected ${rec.payloadHash.slice(0, 12)}..., got ${recomputedHash.slice(0, 12)}...).`,
        };
      }
      try {
        const pubKey = await this.subtle.importKey(
          "jwk",
          rec.publicJwk,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
        const validSig = await this.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" },
          pubKey,
          fromBase64(rec.signature),
          new TextEncoder().encode(rec.payloadHash),
        );
        if (!validSig) {
          return {
            ok: false,
            brokenAt: i,
            recordId: rec.id,
            reason: `TAMPER DETECTED at ${rec.id}: ECDSA P-256 signature verification failed.`,
          };
        }
      } catch (err) {
        return {
          ok: false,
          brokenAt: i,
          recordId: rec.id,
          reason: `Signature error at ${rec.id}: ${err.message}`,
        };
      }
      expectedPrev = rec.payloadHash;
    }
    return {
      ok: true,
      count: this.records.length,
      message: `All ${this.records.length} ECDSA P-256 + SHA-256 attestation link(s) verified intact.`,
    };
  }

  simulateTamper(index = this.records.length - 1) {
    if (!this.records.length || index < 0 || index >= this.records.length) {
      return { ok: false, reason: "Seal at least one attestation before running tamper test." };
    }
    if (!this.backupPayloads.has(index)) {
      this.backupPayloads.set(index, structuredClone(this.records[index].payload));
    }
    this.tamperedIndex = index;
    // Flip 1 byte in riskScore
    this.records[index].payload.riskScore = (Number(this.records[index].payload.riskScore || 0) + 1) % 101;
    return {
      ok: true,
      index,
      recordId: this.records[index].id,
      message: `Flipped 1 byte in ${this.records[index].id} riskScore to simulate tampering.`,
    };
  }

  restoreTamper() {
    if (this.backupPayloads.size === 0) return false;
    for (const [idx, orig] of this.backupPayloads.entries()) {
      if (this.records[idx]) {
        this.records[idx].payload = orig;
      }
    }
    this.backupPayloads.clear();
    this.tamperedIndex = null;
    return true;
  }

  exportCycloneDxVex(record, findings = []) {
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      serialNumber: `urn:uuid:${record.id}`,
      version: 1,
      metadata: {
        timestamp: record.payload.timestamp,
        tools: [{ vendor: "DepShield", name: "DepShield Open Agentic Web Desk", version: "1.0.0" }],
        component: {
          type: "application",
          name: record.payload.projectName,
        },
        properties: [
          { name: "depshield:environment", value: record.payload.environment },
          { name: "depshield:auditor", value: record.payload.auditorName },
          { name: "depshield:targetLicense", value: record.payload.targetLicense },
          { name: "depshield:privatePackagesRedacted", value: String(record.payload.privateRedactedCount) },
          { name: "depshield:payloadSha256", value: record.payloadHash },
          { name: "depshield:prevHash", value: record.payload.prevHash },
        ],
      },
      vulnerabilities: findings.map((f) => ({
        id: f.id,
        source: { name: f.source, url: f.url },
        ratings: [{ score: f.cvss, severity: f.severity, method: "CVSSv31" }],
        analysis: {
          state: "in_triage",
          detail: `Fixed in ${f.fixedVersion} (${f.breakingUpgrade ? "major/breaking" : "safe patch/minor"})`,
        },
        affects: [{ ref: `${f.ecosystem}:${f.package}@${f.installedVersion}` }],
      })),
      signature: {
        algorithm: "ES256",
        value: record.signature,
        publicKey: record.publicJwk,
      },
    };
  }
}
