import { ENVIRONMENTS, PARTNER_SITE, SAMPLE_MANIFESTS, TARGET_LICENSES } from "../js/advisory-db.js";
import { PrivacyFirewall } from "../js/privacy-firewall.js";
import { ScannerEngine } from "../js/scanner-engine.js";

class DepShieldBridgeActions {
  static EVERY_SITE = ["*"];
  static PAGE = new URL("../index.html", import.meta.url).href;

  static registerActions(actions) {
    actions.register(DepShieldBridgeActions.getScanStateAction());
    actions.register(DepShieldBridgeActions.checkPackageAdvisoriesAction());
  }

  static getScanStateAction() {
    return {
      name: "get_scan_state",
      description: "Read DepShield's public capabilities, sample project IDs, supported ecosystems, target licenses, and official page link. Shares no visitor manifest or private data. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: DepShieldBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => ({
        ok: true,
        pageUrl: DepShieldBridgeActions.PAGE,
        partnerSite: { ...PARTNER_SITE },
        sampleIds: Object.keys(SAMPLE_MANIFESTS),
        supportedEcosystems: ["npm", "PyPI", "crates.io", "Go"],
        supportedTargetLicenses: TARGET_LICENSES.map((t) => t.id),
        supportedEnvironments: [...ENVIRONMENTS],
      }),
    };
  }

  static checkPackageAdvisoriesAction() {
    return {
      name: "check_package_advisories",
      description: "Look up deterministic CVE advisories and SPDX license tags for public packages across npm, PyPI, crates.io, and Go. Private-prefixed packages are redacted.",
      effect: "read",
      availability: "bridge",
      callerOrigins: DepShieldBridgeActions.EVERY_SITE,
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
                  description: "Semantic version.",
                },
              },
            },
            description: "List of public packages to check.",
          },
        },
      },
      execute: (args) => {
        const firewall = new PrivacyFirewall();
        return {
          ...ScannerEngine.checkSinglePackages(args.packages, firewall),
          pageUrl: DepShieldBridgeActions.PAGE,
        };
      },
    };
  }
}

export const registerActions = DepShieldBridgeActions.registerActions;
