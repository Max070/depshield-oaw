import { LicensePolicyEngine } from "../js/spdx-policy.js";

class LicenseBridgeActions {
  static EVERY_SITE = ["*"];
  static PAGE = new URL("../index.html", import.meta.url).href;

  static registerActions(actions) {
    actions.register(LicenseBridgeActions.getPolicyCatalogAction());
    actions.register(LicenseBridgeActions.evaluateLicenseMatrixAction());
    actions.register(LicenseBridgeActions.getLicenseObligationsAction());
  }

  static getPolicyCatalogAction() {
    return {
      name: "get_policy_catalog",
      description: "Read the public SPDX license catalog, distribution models, and LicenseLedger page link. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: LicenseBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: () => {
        const catalog = LicensePolicyEngine.getCatalog();
        return {
          ok: true,
          pageUrl: LicenseBridgeActions.PAGE,
          disclaimer: catalog.disclaimer,
          distributionModels: catalog.distributionModels,
          supportedSpdxIds: catalog.licenses.map((l) => l.id),
          licenses: catalog.licenses,
        };
      },
    };
  }

  static evaluateLicenseMatrixAction() {
    return {
      name: "evaluate_license_matrix",
      description: "Evaluate a list of SPDX license identifiers against an outbound distribution model and return compatibility verdicts, copyleft flags, and required notice checklist.",
      effect: "read",
      availability: "bridge",
      callerOrigins: LicenseBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["distributionModel", "licenses"],
        properties: {
          distributionModel: {
            type: "string",
            enum: LicensePolicyEngine.distributionIds(),
            description: "Target outbound distribution model.",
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
            description: "Unique SPDX license identifiers.",
          },
        },
      },
      execute: (args) => ({
        ...LicensePolicyEngine.evaluateMatrix(args.licenses, args.distributionModel),
        pageUrl: LicenseBridgeActions.PAGE,
      }),
    };
  }

  static getLicenseObligationsAction() {
    return {
      name: "get_license_obligations",
      description: "Look up detailed compliance obligations, copyleft scope, and patent grant metadata for a single SPDX license identifier.",
      effect: "read",
      availability: "bridge",
      callerOrigins: LicenseBridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["spdxId"],
        properties: {
          spdxId: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "SPDX license identifier.",
          },
        },
      },
      execute: (args) => ({
        ...LicensePolicyEngine.getObligations(args.spdxId),
        pageUrl: LicenseBridgeActions.PAGE,
      }),
    };
  }
}

export const registerActions = LicenseBridgeActions.registerActions;
