#!/usr/bin/env node
/**
 * Deterministic OpenAI-compatible SSE streaming Mock Router for local browser E2E tests.
 * Supports /v1/models and /v1/chat/completions with CORS headers.
 */

import { realpathSync } from "node:fs";
import http from "node:http";
import { fileURLToPath } from "node:url";

export class MockSseRouter {
  constructor(port = 8089) {
    this.port = port;
    this.server = null;
    this.requests = [];
  }

  corsHeaders(origin = "*") {
    return {
      "Access-Control-Allow-Origin": origin || "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin",
    };
  }

  async start() {
    this.server = http.createServer((req, res) => this.handle(req, res));
    await new Promise((resolve) => this.server.listen(this.port, "127.0.0.1", resolve));
    return this.server.address().port;
  }

  async stop() {
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(resolve));
    this.server = null;
  }

  handle(req, res) {
    const origin = req.headers.origin || "*";
    const cors = this.corsHeaders(origin);
    if (req.method === "OPTIONS") {
      res.writeHead(204, cors);
      res.end();
      return;
    }

    const pathname = new URL(req.url, "http://127.0.0.1").pathname;
    if (pathname === "/agent-manifest.json" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json", ...cors });
      res.end(JSON.stringify({ llm_router: { mock: false } }));
      return;
    }
    if (pathname.endsWith("/models") && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json", ...cors });
      res.end(JSON.stringify({
        object: "list",
        data: [
          { id: "alibaba/qwen3.8-flash", object: "model" },
          { id: "gpt-4o-mini", object: "model" },
        ],
      }));
      return;
    }

    if (pathname.endsWith("/chat/completions") && req.method === "POST") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          const decision = this.decide(body);
          this.requests.push({
            time: Date.now(),
            origin,
            model: body.model,
            hasAuth: Boolean(req.headers.authorization),
            toolNames: (body.tools || []).map((t) => t.function?.name).filter(Boolean),
            decisionType: decision.toolCalls?.length ? `tool:${decision.toolCalls[0].function.name}` : "text",
          });
          this.writeSse(res, cors, body.model || "alibaba/qwen3.8-flash", decision);
        } catch (err) {
          res.writeHead(400, { "Content-Type": "text/plain", ...cors });
          res.end(err.message);
        }
      });
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain", ...cors });
    res.end("Not found");
  }

  decide(body) {
    const messages = Array.isArray(body.messages) ? body.messages : [];
    const sys = String(messages.find((m) => m.role === "system")?.content || "");
    const availableTools = new Set((body.tools || []).map((t) => t.function?.name).filter(Boolean));

    // Only inspect tool messages after the last user prompt so multi-turn conversations reset cleanly
    let lastUserIdx = -1;
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      if (messages[i].role === "user") {
        lastUserIdx = i;
        break;
      }
    }
    const lastUserText = lastUserIdx >= 0 ? String(messages[lastUserIdx].content || "") : "";
    const turnToolMsgs = lastUserIdx >= 0 ? messages.slice(lastUserIdx + 1).filter((m) => m.role === "tool") : [];
    const calledInTurn = new Set(turnToolMsgs.map((m) => m.name).filter(Boolean));

    // Case 1: Partner site LicenseLedger Peer
    if (sys.includes("LicenseLedger website")) {
      if (!calledInTurn.has("website_evaluate_license_matrix") && availableTools.has("website_evaluate_license_matrix")) {
        return {
          content: "",
          toolCalls: [{
            id: "call_partner_eval",
            type: "function",
            function: {
              name: "website_evaluate_license_matrix",
              arguments: JSON.stringify({
                distributionModel: "proprietary-saas",
                licenses: ["MIT", "AGPL-3.0-only", "GPL-3.0-only"],
              }),
            },
          }],
        };
      }
      const evalMsg = turnToolMsgs.find((m) => m.name === "website_evaluate_license_matrix");
      const raw = evalMsg ? String(evalMsg.content || "") : "";
      return {
        content: `LicenseLedger deterministic evaluation complete: ${raw.slice(0, 420)}`,
        toolCalls: [],
      };
    }

    // Case 2: DepShield cross-origin SPDX peer query
    if (/licenseledger|spdx|license/i.test(lastUserText)) {
      if (!calledInTurn.has("website_get_scan_state") && availableTools.has("website_get_scan_state")) {
        return {
          content: "",
          toolCalls: [{
            id: "call_scan_state_1",
            type: "function",
            function: { name: "website_get_scan_state", arguments: "{}" },
          }],
        };
      }
      if (!calledInTurn.has("license_policy_desk") && availableTools.has("license_policy_desk")) {
        return {
          content: "",
          toolCalls: [{
            id: "call_peer_license",
            type: "function",
            function: {
              name: "license_policy_desk",
              arguments: JSON.stringify({
                request: "Check proprietary-saas: MIT, AGPL-3.0-only, GPL-3.0-only",
              }),
            },
          }],
        };
      }
      const peerMsg = turnToolMsgs.find((m) => m.name === "license_policy_desk");
      const peerText = peerMsg ? String(peerMsg.content || "") : "";
      if (/declined|skipped|error/i.test(peerText)) {
        return {
          content: `Peer call did not complete (${peerText.slice(0, 120)}). You can open LicenseLedger directly from the page link.`,
          toolCalls: [],
        };
      }
      return {
        content: `LicenseLedger Peer reported: ${peerText.slice(0, 500)}`,
        toolCalls: [],
      };
    }

    // Case 3: Irreversible seal_security_attestation flow
    if (/seal|attestation/i.test(lastUserText)) {
      if (!calledInTurn.has("website_get_scan_state") && availableTools.has("website_get_scan_state")) {
        return {
          content: "",
          toolCalls: [{
            id: "call_scan_state_seal",
            type: "function",
            function: { name: "website_get_scan_state", arguments: "{}" },
          }],
        };
      }
      if (!calledInTurn.has("website_seal_security_attestation") && availableTools.has("website_seal_security_attestation")) {
        const stateMsg = turnToolMsgs.find((m) => m.name === "website_get_scan_state");
        let version = 1;
        try {
          const parsed = JSON.parse(String(stateMsg?.content || "{}"));
          if (Number.isInteger(parsed?.result?.version)) version = parsed.result.version;
          else if (Number.isInteger(parsed?.version)) version = parsed.version;
        } catch {}
        return {
          content: "",
          toolCalls: [{
            id: "call_seal_att",
            type: "function",
            function: {
              name: "website_seal_security_attestation",
              arguments: JSON.stringify({
                auditorName: "Jordan Vance",
                environment: "production",
                expectedVersion: version,
                note: "Verified in Chrome E2E",
              }),
            },
          }],
        };
      }
      const sealMsg = turnToolMsgs.find((m) => m.name === "website_seal_security_attestation");
      return {
        content: `Attestation result: ${String(sealMsg?.content || "").slice(0, 400)}`,
        toolCalls: [],
      };
    }

    // Default: read scan state & summarize
    if (!calledInTurn.has("website_get_scan_state") && availableTools.has("website_get_scan_state")) {
      return {
        content: "",
        toolCalls: [{
          id: "call_default_state",
          type: "function",
          function: { name: "website_get_scan_state", arguments: "{}" },
        }],
      };
    }
    const stateMsg = turnToolMsgs.find((m) => m.name === "website_get_scan_state");
    return {
      content: `DepShield summary: ${String(stateMsg?.content || "").slice(0, 400)}`,
      toolCalls: [],
    };
  }

  writeSse(res, cors, model, decision) {
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache",
      ...cors,
    });
    const sendChunk = (delta, finishReason = null) => {
      const payload = {
        id: "chatcmpl-mock",
        object: "chat.completion.chunk",
        model,
        choices: [{ index: 0, delta, finish_reason: finishReason }],
      };
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    if (decision.toolCalls && decision.toolCalls.length) {
      sendChunk({
        role: "assistant",
        tool_calls: decision.toolCalls.map((tc, index) => ({
          index,
          id: tc.id,
          type: "function",
          function: { name: tc.function.name, arguments: tc.function.arguments },
        })),
      }, null);
      sendChunk({}, "tool_calls");
    } else {
      sendChunk({ role: "assistant", content: decision.content || "" }, null);
      sendChunk({}, "stop");
    }
    res.write("data: [DONE]\n\n");
    res.end();
  }
}

const isEntry = process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
if (isEntry) {
  const port = Number(process.argv[2] || 8089);
  const router = new MockSseRouter(port);
  const actual = await router.start();
  console.log(`Mock SSE router listening on http://127.0.0.1:${actual}/v1`);
}
