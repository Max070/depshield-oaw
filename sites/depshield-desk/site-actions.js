import { ENVIRONMENTS, SAMPLE_MANIFESTS, TARGET_LICENSES } from "./js/advisory-db.js";
import { DepShieldApp } from "./js/app.js";

class DepShieldSiteActions {
  static registerActions(actions) {
    actions.register(DepShieldSiteActions.getScanStateAction());
    actions.register(DepShieldSiteActions.checkPackageAdvisoriesAction());
    actions.register(DepShieldSiteActions.loadSampleManifestAction());
    actions.register(DepShieldSiteActions.runVulnerabilityScanAction());
    actions.register(DepShieldSiteActions.setTargetLicenseAction());
    actions.register(DepShieldSiteActions.planRemediationAction());
    actions.register(DepShieldSiteActions.sealSecurityAttestationAction());
  }

  static getScanStateAction() {
    return {
      name: "get_scan_state",
      description: "Read the sanitized public scan state, CVE counts, remediation summary, target license, partner LicenseLedger URL, current state version, and next hash-chain prevHash. Private packages and vault secrets stay hidden. Changes nothing.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => DepShieldApp.page.getScanState(),
    };
  }

  static checkPackageAdvisoriesAction() {
    return {
      name: "check_package_advisories",
      description: "Look up CVE advisories and SPDX licenses for specific public packages without altering page state. Private-prefixed package names are redacted.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["packages"],
        properties: {
          packages: {
            type: "array",
            minItems: 1,
            maxItems: 25,
            items: {
              type: "object",
              additionalProperties: false,
              required: ["ecosystem", "name", "version"],
              properties: {
                ecosystem: {
                  type: "string",
                  enum: ["npm", "PyPI", "crates.io", "Go"],
                  description: "Package registry ecosystem.",
                },
                name: {
                  type: "string",
                  minLength: 1,
                  maxLength: 120,
                  description: "Package name.",
                },
                version: {
                  type: "string",
                  minLength: 1,
                  maxLength: 40,
                  description: "Installed semantic version.",
                },
              },
            },
            description: "List of public packages to check.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.checkPackageAdvisories(args),
    };
  }

  static loadSampleManifestAction() {
    return {
      name: "load_sample_manifest",
      description: "Load one of the built-in sample manifests into the scanner workbench. Call only when the visitor asks.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sampleId"],
        properties: {
          sampleId: {
            type: "string",
            enum: Object.keys(SAMPLE_MANIFESTS),
            description: "Sample manifest ID from website_get_scan_state.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.loadSampleManifest(args),
    };
  }

  static runVulnerabilityScanAction() {
    return {
      name: "run_vulnerability_scan",
      description: "Parse and scan the current or provided manifest behind the Egress Privacy Firewall and update the page findings. Call only when the visitor asks.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          manifestText: {
            type: "string",
            minLength: 5,
            maxLength: 150000,
            description: "Optional manifest text to scan instead of the current editor text.",
          },
          liveOsv: {
            type: "boolean",
            description: "When true, also query public OSV.dev after stripping private prefixes.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.runVulnerabilityScan(args),
    };
  }

  static setTargetLicenseAction() {
    return {
      name: "set_target_license",
      description: "Set the target outbound distribution license for compatibility evaluation. Call only when the visitor asks.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["targetLicense"],
        properties: {
          targetLicense: {
            type: "string",
            enum: TARGET_LICENSES.map((t) => t.id),
            description: "Target distribution model ID.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.setTargetLicense(args),
    };
  }

  static planRemediationAction() {
    return {
      name: "plan_remediation",
      description: "Compute a deterministic minimal-diff upgrade plan and patch snippet from the current scan results without changing the page.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          onlySafe: {
            type: "boolean",
            description: "When true, include only non-breaking patch/minor upgrades.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.planRemediation(args),
    };
  }

  static sealSecurityAttestationAction() {
    return {
      name: "seal_security_attestation",
      description: "Seal an irreversible ECDSA P-256 + SHA-256 hash-chained attestation for the active scan. First ask for auditorName and environment. In the turn you call it, first call website_get_scan_state and wait for its result to get the current expectedVersion; results from earlier turns are not kept. The browser asks the visitor to confirm.",
      effect: "irreversible",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["auditorName", "environment", "expectedVersion"],
        properties: {
          auditorName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Name of the reviewing auditor.",
          },
          environment: {
            type: "string",
            enum: [...ENVIRONMENTS],
            description: "Target release environment.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest state version from website_get_scan_state in this turn.",
          },
          note: {
            type: "string",
            maxLength: 240,
            description: "Optional brief triage note without credentials.",
          },
        },
      },
      execute: (args) => DepShieldApp.page.sealAttestation(args),
    };
  }
}

export const registerActions = DepShieldSiteActions.registerActions;
