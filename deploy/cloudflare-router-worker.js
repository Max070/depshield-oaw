/**
 * Spec Section 4 Optional Publisher-Funded Router Template (Cloudflare Worker).
 *
 * Allows visitors to chat immediately without entering a personal API key, while
 * keeping the site's provider secret strictly inside Cloudflare Worker env secrets.
 * Enforces strict Origin allowlist, per-IP rolling limit, model allowlist, and max_tokens.
 */

const ALLOWED_ORIGINS = new Set([
  "https://depshield.example",
  "https://licenseledger.example",
]);

const ALLOWED_MODELS = new Set([
  "alibaba/qwen3.8-flash",
]);

const ipWindows = new Map();
const WINDOW_MS = 60 * 60 * 1000;
const MAX_REQUESTS_PER_HOUR = 40;

function corsHeaders(origin) {
  const allow = ALLOWED_ORIGINS.has(origin) ? origin : "";
  return allow
    ? {
        "Access-Control-Allow-Origin": allow,
        "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Vary": "Origin",
      }
    : {};
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const cors = corsHeaders(origin);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    if (!ALLOWED_ORIGINS.has(origin)) {
      return new Response("Origin not permitted by publisher-funded router.", {
        status: 403,
        headers: { "Content-Type": "text/plain", ...cors },
      });
    }

    if (url.pathname.endsWith("/models") && request.method === "GET") {
      return Response.json(
        { object: "list", data: [...ALLOWED_MODELS].map((id) => ({ id, object: "model" })) },
        { headers: cors },
      );
    }

    if (!url.pathname.endsWith("/chat/completions") || request.method !== "POST") {
      return new Response("Not found", { status: 404, headers: cors });
    }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const now = Date.now();
    const record = ipWindows.get(ip) || { count: 0, resetAt: now + WINDOW_MS };
    if (now > record.resetAt) {
      record.count = 0;
      record.resetAt = now + WINDOW_MS;
    }
    if (record.count >= MAX_REQUESTS_PER_HOUR) {
      return new Response(
        "Today's free allowance on this site is used up. To keep going, add your own key in AI model settings.",
        { status: 429, headers: { "Content-Type": "text/plain", ...cors } },
      );
    }
    record.count += 1;
    ipWindows.set(ip, record);

    const bodyText = await request.text();
    if (bodyText.length > 64_000) {
      return new Response("Request exceeds 64KB router limit.", {
        status: 413,
        headers: { "Content-Type": "text/plain", ...cors },
      });
    }

    let payload;
    try {
      payload = JSON.parse(bodyText);
    } catch {
      return new Response("Invalid JSON body.", { status: 400, headers: { "Content-Type": "text/plain", ...cors } });
    }

    const model = ALLOWED_MODELS.has(payload.model) ? payload.model : "alibaba/qwen3.8-flash";
    const upstreamBody = {
      ...payload,
      model,
      max_tokens: Math.min(Number(payload.max_tokens || 1024), 1024),
    };

    // Never forward visitor Authorization headers to the publisher-funded upstream!
    const upstreamRes = await fetch(`${env.UPSTREAM_ROUTER_URL || "https://api.otari.ai/api/v1"}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${env.PUBLISHER_API_KEY}`,
      },
      body: JSON.stringify(upstreamBody),
    });

    const responseHeaders = new Headers(cors);
    responseHeaders.set("Content-Type", upstreamRes.headers.get("Content-Type") || "text/event-stream");
    return new Response(upstreamRes.body, { status: upstreamRes.status, headers: responseHeaders });
  },
};
