import { LicenseApp } from "./js/app.js";
import { LicensePolicyEngine } from "./js/spdx-policy.js";

class LicenseSiteActions {
  static registerActions(actions) {
    actions.register(LicenseSiteActions.getPolicyCatalogAction());
    actions.register(LicenseSiteActions.evaluateLicenseMatrixAction());
    actions.register(LicenseSiteActions.getLicenseObligationsAction());
    actions.register(LicenseSiteActions.selectDistributionModelAction());
  }

  static getPolicyCatalogAction() {
    return {
      name: "get_policy_catalog",
      description: "Read the supported distribution models, 18 SPDX licenses, current active policy selection, and official LicenseLedger page link. Changes nothing. Call before answering about available models or licenses.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => LicenseApp.page.getPolicyCatalog(),
    };
  }

  static evaluateLicenseMatrixAction() {
    return {
      name: "evaluate_license_matrix",
      description: "Evaluate a list of SPDX license identifiers against an outbound distribution model and return compatibility verdicts, copyleft flags, and required notice checklist. Changes nothing on the page.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["distributionModel", "licenses"],
        properties: {
          distributionModel: {
            type: "string",
            enum: LicensePolicyEngine.distributionIds(),
            description: "Target outbound distribution model from website_get_policy_catalog.",
          },
          licenses: {
            type: "array",
            minItems: 1,
            maxItems: 50,
            items: {
              type: "string",
              minLength: 1,
              maxLength: 80,
            },
            description: "Unique SPDX license identifiers or expressions (e.g., MIT, Apache-2.0, AGPL-3.0-only).",
          },
        },
      },
      execute: (args) => LicenseApp.page.evaluateMatrix(args),
    };
  }

  static getLicenseObligationsAction() {
    return {
      name: "get_license_obligations",
      description: "Look up detailed compliance obligations, copyleft scope, and patent grant metadata for a single SPDX license identifier. Changes nothing.",
      effect: "read",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["spdxId"],
        properties: {
          spdxId: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "SPDX license identifier to look up, such as AGPL-3.0-only or MPL-2.0.",
          },
        },
      },
      execute: (args) => LicenseApp.page.getLicenseObligations(args),
    };
  }

  static selectDistributionModelAction() {
    return {
      name: "select_distribution_model",
      description: "Switch the active outbound distribution model and optional license set on the LicenseLedger page. Call only when the visitor asks.",
      effect: "write",
      availability: "local-only",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["distributionModel"],
        properties: {
          distributionModel: {
            type: "string",
            enum: LicensePolicyEngine.distributionIds(),
            description: "Target outbound distribution model from website_get_policy_catalog.",
          },
          licenses: {
            type: "array",
            minItems: 1,
            maxItems: 50,
            items: {
              type: "string",
              minLength: 1,
              maxLength: 80,
            },
            description: "Optional list of SPDX license identifiers to load into the evaluator.",
          },
        },
      },
      execute: (args) => LicenseApp.page.selectDistributionModel(args),
    };
  }
}

export const registerActions = LicenseSiteActions.registerActions;
