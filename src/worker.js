// x402 Audit API — Cloudflare Worker, zero dependencies.
// Paid audits (x402 exact, Solana mainnet USDC, PayAI facilitator):
//   POST /audit/mcp      $0.05
//   POST /audit/x402     $0.05
//   POST /audit/openapi  $0.02
// Free: GET / (checker page), /openapi.json, /llms.txt, /health,
//       /.well-known/x402.json, GET on paid paths (402 discovery probe).
//
// Env overrides (wrangler.toml [vars] / secrets):
//   PAY_TO            Solana owner wallet that receives USDC (its USDC ATA must exist)
//   FACILITATOR_URL   default https://facilitator.payai.network
//   FEE_PAYER         optional; otherwise read live from facilitator /supported
//   PAYMENTS_KV       optional KV binding for cross-isolate replay protection

// PAY_TO must be supplied via env (wrangler vars/secrets) before deploy/register.
// Placeholder keeps discovery shape locally but is not a payable address.
const payTo = (env = {}) => env.PAY_TO || "PAY_TO_NOT_CONFIGURED";
const contactEmail = (env = {}) => (typeof env.CONTACT_EMAIL === "string" && env.CONTACT_EMAIL.trim() ? env.CONTACT_EMAIL.trim() : null);
const USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"; // Solana mainnet USDC, 6 decimals
const NETWORK_V2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"; // CAIP-2, x402 v2
const NETWORK_V1 = "solana"; // x402 v1 literal
// Observed from PayAI GET /supported on 2026-12-25; only a fallback —
// the live value is fetched from /supported (fee payers can rotate).
const FALLBACK_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
const MAX_BODY_BYTES = 256 * 1024;

export const ROUTES = {
  "/audit/mcp": {
    priceUsd: "0.05",
    amount: "50000",
    title: "MCP manifest audit",
    name: "x402 Audit API - MCP manifest audit",
    category: "developer-tools",
    example: { manifest: { name: "demo", version: "1.0.0", tools: [{ name: "search", description: "Search the web for a query and return ranked results.", inputSchema: { type: "object", properties: { q: { type: "string", description: "query" } }, required: ["q"] } }] } },
    description:
      "Audit an MCP server manifest / tools/list payload: tool schemas, descriptions, annotations, duplicates, and agent-readiness. POST JSON: the manifest itself or {\"manifest\": {...}}.",
    audit: auditMcp,
  },
  "/audit/x402": {
    priceUsd: "0.05",
    amount: "50000",
    title: "x402 payment-requirements audit",
    name: "x402 Audit API - x402 payment-requirements audit",
    category: "developer-tools",
    example: { paymentRequired: { x402Version: 2, accepts: [{ scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "50000", asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", payTo: "11111111111111111111111111111111", extra: { feePayer: "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww" } }] } },
    description:
      "Audit an x402 402 response / accepts array: scheme, CAIP-2 network, asset mint, amount, payTo, feePayer, timeout and discovery metadata. POST JSON: the 402 body or {\"paymentRequired\": {...}}.",
    audit: auditX402,
  },
  "/audit/openapi": {
    priceUsd: "0.02",
    amount: "20000",
    title: "OpenAPI audit",
    name: "x402 Audit API - OpenAPI audit",
    category: "developer-tools",
    example: { openapi: { openapi: "3.1.0", info: { title: "Demo API", version: "1.0.0" }, servers: [{ url: "https://api.example.com" }], paths: { "/search": { post: { operationId: "search", summary: "Search", responses: { 200: { description: "ok" } } } } } } },
    description:
      "Audit an OpenAPI 3.x document: operations, operationIds, schemas, servers, security and x-payment-info coverage. POST JSON: the OpenAPI document or {\"openapi\": {...}}.",
    audit: auditOpenapi,
  },
};

// ---------------------------------------------------------------- helpers
const enc = new TextEncoder();
const b64 = (obj) => btoa(String.fromCharCode(...enc.encode(JSON.stringify(obj))));
function b64decodeJson(s) {
  const bin = atob(s.trim());
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, WWW-Authenticate",
      ...extraHeaders,
    },
  });
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------- payment plumbing
let feePayerCache = { value: null, at: 0 };
async function getFeePayer(env) {
  if (env.FEE_PAYER) return env.FEE_PAYER;
  if (feePayerCache.value && Date.now() - feePayerCache.at < 5 * 60 * 1000)
    return feePayerCache.value;
  try {
    const res = await fetch(`${facilitatorUrl(env)}/supported`);
    const data = await res.json();
    const kind = (data.kinds || []).find(
      (k) => k.x402Version === 2 && k.scheme === "exact" && k.network === NETWORK_V2
    );
    const fp = kind?.extra?.feePayer;
    if (fp) {
      feePayerCache = { value: fp, at: Date.now() };
      return fp;
    }
  } catch {
    /* fall through to fallback */
  }
  return FALLBACK_FEE_PAYER;
}
const facilitatorUrl = (env) =>
  (env.FACILITATOR_URL || "https://facilitator.payai.network").replace(/\/$/, "");

async function paymentRequirements(request, env, route, version) {
  const url = new URL(request.url);
  const resource = `${url.origin}${url.pathname}`;
  const feePayer = await getFeePayer(env);
  const base = {
    scheme: "exact",
    network: version === 1 ? NETWORK_V1 : NETWORK_V2,
    amount: route.amount, // v2 field name
    maxAmountRequired: route.amount, // v1 field name; same value
    asset: USDC_MINT,
    payTo: payTo(env),
    resource,
    description: route.description,
    mimeType: "application/json",
    maxTimeoutSeconds: 60,
    extra: { feePayer, decimals: 6, name: "USD Coin" },
  };
  return base;
}

async function paymentRequiredResponse(request, env, route, error = "Payment required") {
  const url = new URL(request.url);
  const accepts = [
    await paymentRequirements(request, env, route, 2),
    await paymentRequirements(request, env, route, 1),
  ];
  const body = {
    x402Version: 2,
    error,
    resource: {
      url: `${url.origin}${url.pathname}`,
      description: route.description,
      mimeType: "application/json",
    },
    accepts,
    extensions: {
      bazaar: {
        info: {
          name: route.name,
          category: route.category,
          input: { type: "http", method: "POST", bodyType: "json", body: route.example },
          output: { type: "json", example: { kind: "audit", score: 100, grade: "A", summary: { error: 0, warning: 0, info: 0 }, stats: {}, findings: [] } },
        },
      },
    },
    price: { amountUsd: route.priceUsd, currency: "USDC", network: NETWORK_V2 },
    hint: "Retry the same POST with PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1) header. No API key or account needed; the facilitator sponsors the Solana network fee.",
  };
  return json(body, 402, { "PAYMENT-REQUIRED": b64(body), "WWW-Authenticate": `Payment realm="x402-audit", protocol="x402", version="2", amount="${route.amount}", asset="${USDC_MINT}", network="${NETWORK_V2}"` });
}

const seenPayments = new Set(); // best-effort per-isolate replay guard; KV if bound

async function facilitatorCall(env, path, body) {
  const res = await fetch(`${facilitatorUrl(env)}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* keep {} */
  }
  return { status: res.status, data };
}

// Returns { ok, receipt } or { ok:false, response } (a fresh 402).
async function verifyAndSettle(request, env, route) {
  const sigHeader =
    request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
  const version = request.headers.get("PAYMENT-SIGNATURE") ? 2 : 1;
  let payload;
  try {
    payload = b64decodeJson(sigHeader);
  } catch {
    return {
      ok: false,
      response: await paymentRequiredResponse(request, env, route, "invalid_payment_header"),
    };
  }
  // Pick our canonical requirements matching what the client accepted;
  // never trust client-supplied payTo/amount.
  const acceptedNetwork = payload?.accepted?.network || payload?.network;
  const reqVersion = acceptedNetwork === NETWORK_V1 ? 1 : version;
  const requirements = await paymentRequirements(request, env, route, reqVersion);
  const body = {
    x402Version: reqVersion,
    paymentPayload: payload,
    paymentRequirements: requirements,
  };

  const replayKey = await sha256Hex(sigHeader);
  if (seenPayments.has(replayKey) || (env.PAYMENTS_KV && (await env.PAYMENTS_KV.get(replayKey)))) {
    return {
      ok: false,
      response: await paymentRequiredResponse(request, env, route, "payment_already_redeemed"),
    };
  }

  const verify = await facilitatorCall(env, "/verify", body);
  if (!verify.data.isValid) {
    return {
      ok: false,
      response: await paymentRequiredResponse(
        request,
        env,
        route,
        verify.data.invalidReason || "payment_verification_failed"
      ),
    };
  }
  const settle = await facilitatorCall(env, "/settle", body);
  if (!settle.data.success) {
    return {
      ok: false,
      response: await paymentRequiredResponse(
        request,
        env,
        route,
        settle.data.errorReason || "payment_settlement_failed"
      ),
    };
  }
  seenPayments.add(replayKey);
  if (env.PAYMENTS_KV)
    await env.PAYMENTS_KV.put(replayKey, settle.data.transaction || "settled", {
      expirationTtl: 7 * 24 * 3600,
    });
  return {
    ok: true,
    receipt: {
      success: true,
      transaction: settle.data.transaction || null,
      network: settle.data.network || requirements.network,
      payer: settle.data.payer || verify.data.payer || null,
      amount: route.amount,
    },
  };
}

// ------------------------------------------------------------------ audits
function makeReport(kind, findings, stats) {
  const weights = { error: 15, warning: 6, info: 2 };
  const score = Math.max(
    0,
    100 - findings.reduce((sum, f) => sum + (weights[f.severity] || 0), 0)
  );
  const counts = { error: 0, warning: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    kind,
    score,
    grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F",
    summary: counts,
    stats,
    findings,
  };
}
const F = (severity, code, path, message, fix) => ({ severity, code, path, message, fix });

function auditMcp(input) {
  const doc = isObj(input?.manifest) ? input.manifest : isObj(input?.server) ? input.server : input;
  const findings = [];
  const tools = Array.isArray(doc?.tools) ? doc.tools : null;
  if (!isObj(doc)) findings.push(F("error", "not_an_object", "$", "Manifest is not a JSON object.", "POST the manifest JSON object."));
  if (!doc?.name && !doc?.serverInfo?.name)
    findings.push(F("warning", "missing_name", "$.name", "No server name (name or serverInfo.name).", "Add a stable, unique server name."));
  if (!doc?.version && !doc?.serverInfo?.version)
    findings.push(F("info", "missing_version", "$.version", "No version declared.", "Add a semver version so clients can pin behavior."));
  if (!tools) {
    findings.push(F("error", "missing_tools", "$.tools", "No tools array found.", "Include tools[] as returned by tools/list."));
  } else {
    if (tools.length === 0)
      findings.push(F("error", "empty_tools", "$.tools", "tools array is empty.", "Expose at least one tool."));
    const seen = new Set();
    tools.forEach((tool, i) => {
      const p = `$.tools[${i}]`;
      if (!isObj(tool)) return findings.push(F("error", "tool_not_object", p, "Tool entry is not an object.", "Use {name, description, inputSchema}."));
      if (!tool.name) findings.push(F("error", "tool_missing_name", `${p}.name`, "Tool has no name.", "Give every tool a unique snake_case name."));
      else {
        if (seen.has(tool.name)) findings.push(F("error", "duplicate_tool_name", `${p}.name`, `Duplicate tool name "${tool.name}".`, "Rename one of the duplicates."));
        seen.add(tool.name);
        if (!/^[a-zA-Z0-9_-]+$/.test(tool.name))
          findings.push(F("warning", "tool_name_charset", `${p}.name`, `Tool name "${tool.name}" has characters some clients reject.`, "Use letters, digits, _ and -."));
      }
      if (!tool.description || String(tool.description).trim().length < 20)
        findings.push(F("warning", "weak_tool_description", `${p}.description`, "Description missing or under 20 chars; agents pick tools by description.", "Describe what it does, inputs, and when to use it."));
      const schema = tool.inputSchema || tool.input_schema;
      if (!isObj(schema)) {
        findings.push(F("error", "missing_input_schema", `${p}.inputSchema`, "No inputSchema object.", 'Add {"type":"object","properties":{...}}.'));
      } else {
        if (schema.type !== "object")
          findings.push(F("warning", "schema_type_not_object", `${p}.inputSchema.type`, `inputSchema.type is ${JSON.stringify(schema.type)}, MCP expects "object".`, 'Set type to "object".'));
        const props = isObj(schema.properties) ? schema.properties : {};
        for (const req of schema.required || [])
          if (!(req in props))
            findings.push(F("error", "required_not_in_properties", `${p}.inputSchema.required`, `Required field "${req}" is not in properties.`, "Declare it in properties or drop it from required."));
        for (const [prop, def] of Object.entries(props))
          if (isObj(def) && !def.description)
            findings.push(F("info", "property_missing_description", `${p}.inputSchema.properties.${prop}`, `Property "${prop}" has no description.`, "Add a one-line description; agents fill arguments from these."));
      }
      if (!tool.annotations)
        findings.push(F("info", "missing_annotations", `${p}.annotations`, "No annotations (readOnlyHint/destructiveHint).", "Add annotations so clients can gate destructive tools."));
      else if (tool.annotations.destructiveHint)
        findings.push(F("info", "destructive_tool", `${p}.annotations`, "Tool is marked destructive.", "Ensure clients confirm before calling it."));
    });
  }
  return makeReport("mcp", findings, { toolCount: tools ? tools.length : 0 });
}

const KNOWN_USDC = {
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": USDC_MINT,
  solana: USDC_MINT,
  "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  base: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
};
function auditX402(input) {
  const doc = isObj(input?.paymentRequired) ? input.paymentRequired : input;
  const findings = [];
  const accepts = Array.isArray(doc?.accepts) ? doc.accepts : Array.isArray(doc) ? doc : null;
  if (doc?.x402Version === undefined && !Array.isArray(doc))
    findings.push(F("warning", "missing_x402_version", "$.x402Version", "No x402Version; clients guess v1 vs v2 from headers.", "Set x402Version (1 or 2) explicitly."));
  if (!accepts || accepts.length === 0) {
    findings.push(F("error", "missing_accepts", "$.accepts", "No non-empty accepts array.", "Return accepts[] with at least one payment option."));
    return makeReport("x402", findings, { acceptsCount: 0 });
  }
  accepts.forEach((a, i) => {
    const p = `$.accepts[${i}]`;
    if (!isObj(a)) return findings.push(F("error", "accepts_not_object", p, "accepts entry is not an object.", "Use a PaymentRequirements object."));
    if (a.scheme !== "exact")
      findings.push(F("warning", "scheme_not_exact", `${p}.scheme`, `scheme is ${JSON.stringify(a.scheme)}; most clients/facilitators only settle "exact" on Solana.`, 'Use scheme "exact" unless you run a facilitator for it.'));
    const isSolana = typeof a.network === "string" && a.network.startsWith("solana");
    if (!a.network) findings.push(F("error", "missing_network", `${p}.network`, "No network.", "Use a CAIP-2 id (v2) or literal name (v1)."));
    else if (doc?.x402Version === 2 && !a.network.includes(":"))
      findings.push(F("error", "v2_network_not_caip2", `${p}.network`, `v2 network "${a.network}" is not CAIP-2.`, 'Use e.g. "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" or "eip155:8453".'));
    else if (doc?.x402Version === 1 && a.network.includes(":"))
      findings.push(F("error", "v1_network_caip2", `${p}.network`, `v1 network "${a.network}" must be a literal like "solana"/"base"; facilitators will not match it.`, "Drop the CAIP-2 form for v1, or declare x402Version 2."));
    const amount = a.amount ?? a.maxAmountRequired;
    if (amount === undefined) findings.push(F("error", "missing_amount", `${p}.amount`, "No amount/maxAmountRequired.", "Set the price in atomic units as a string."));
    else if (!/^\d+$/.test(String(amount)))
      findings.push(F("error", "amount_not_atomic_integer", `${p}.amount`, `Amount ${JSON.stringify(amount)} is not an atomic-unit integer string (USDC: 50000 = $0.05).`, "Send integer base units, not dollars."));
    else if (Number(amount) === 0)
      findings.push(F("warning", "zero_amount", `${p}.amount`, "Amount is zero.", "Charge a positive amount or make the route free."));
    if (a.amount !== undefined && a.maxAmountRequired !== undefined && String(a.amount) !== String(a.maxAmountRequired))
      findings.push(F("warning", "amount_fields_disagree", p, "amount and maxAmountRequired differ; v1/v2 clients will pay different prices.", "Keep both fields equal."));
    if (!a.asset) findings.push(F("error", "missing_asset", `${p}.asset`, "No asset (token mint/contract).", "Set the USDC mint/contract for the network."));
    else if (KNOWN_USDC[a.network] && a.asset !== KNOWN_USDC[a.network])
      findings.push(F("warning", "asset_not_canonical_usdc", `${p}.asset`, `Asset is not the canonical USDC for ${a.network}.`, `Expected ${KNOWN_USDC[a.network]} if you mean USDC.`));
    if (!a.payTo) findings.push(F("error", "missing_pay_to", `${p}.payTo`, "No payTo address.", "Set the receiving owner wallet (not its token account)."));
    else if (isSolana && !BASE58_RE.test(a.payTo))
      findings.push(F("error", "pay_to_not_base58", `${p}.payTo`, "payTo is not a base58 Solana pubkey.", "Use the 32-byte owner wallet address."));
    if (isSolana && !a.extra?.feePayer)
      findings.push(F("error", "missing_fee_payer", `${p}.extra.feePayer`, "Solana exact payments need extra.feePayer (usually the facilitator); without it buyers need SOL and most clients fail.", "Copy feePayer from your facilitator's /supported."));
    if (!a.resource && !doc?.resource)
      findings.push(F("info", "missing_resource", `${p}.resource`, "No resource URL.", "Set resource to the paid URL for discovery/indexing."));
    if (!a.description)
      findings.push(F("info", "missing_description", `${p}.description`, "No description; directories and agents rank by it.", "Add a one-line description of what the payment buys."));
    if (a.maxTimeoutSeconds !== undefined && (a.maxTimeoutSeconds < 10 || a.maxTimeoutSeconds > 600))
      findings.push(F("warning", "odd_timeout", `${p}.maxTimeoutSeconds`, `maxTimeoutSeconds=${a.maxTimeoutSeconds} is outside the usual 10–600 range.`, "60 is a sane default."));
  });
  return makeReport("x402", findings, { acceptsCount: accepts.length });
}

function auditOpenapi(input) {
  const doc = isObj(input?.openapi) && !input?.paths ? input.openapi : input;
  const findings = [];
  if (!isObj(doc)) return makeReport("openapi", [F("error", "not_an_object", "$", "Document is not a JSON object.", "POST the OpenAPI JSON.")], {});
  if (!String(doc.openapi || "").startsWith("3."))
    findings.push(F("error", "not_openapi_3", "$.openapi", `openapi field is ${JSON.stringify(doc.openapi)}; agent tooling expects 3.x.`, 'Set "openapi": "3.1.0" (or 3.0.x) and migrate Swagger 2.0 fields.'));
  if (!doc.info?.title) findings.push(F("warning", "missing_title", "$.info.title", "No info.title.", "Add a title."));
  if (!doc.info?.version) findings.push(F("warning", "missing_version", "$.info.version", "No info.version.", "Add a version."));
  if (!doc.info?.description)
    findings.push(F("info", "missing_description", "$.info.description", "No info.description; agents use it to decide whether to call you.", "Add 1–3 sentences on what the API does and how payment works."));
  const servers = Array.isArray(doc.servers) ? doc.servers : [];
  if (servers.length === 0)
    findings.push(F("warning", "missing_servers", "$.servers", "No servers[]; clients cannot resolve the base URL.", "Add servers with an https URL."));
  servers.forEach((s, i) => {
    if (s?.url && !String(s.url).startsWith("https://") && !String(s.url).startsWith("/"))
      findings.push(F("warning", "server_not_https", `$.servers[${i}].url`, `Server URL ${s.url} is not https.`, "Serve the API over https; payment headers must not travel in cleartext."));
  });
  const paths = isObj(doc.paths) ? doc.paths : {};
  const pathNames = Object.keys(paths);
  if (pathNames.length === 0)
    findings.push(F("error", "missing_paths", "$.paths", "No paths defined.", "Define at least one path/operation."));
  const opIds = new Set();
  let operations = 0;
  let paidOperations = 0;
  for (const [path, item] of Object.entries(paths)) {
    if (!isObj(item)) continue;
    for (const method of ["get", "post", "put", "patch", "delete"]) {
      const op = item[method];
      if (!isObj(op)) continue;
      operations++;
      const p = `$.paths["${path}"].${method}`;
      if (!op.operationId) findings.push(F("warning", "missing_operation_id", `${p}.operationId`, "No operationId; MCP/codegen tools synthesize unstable names.", "Add a unique camelCase operationId."));
      else {
        if (opIds.has(op.operationId)) findings.push(F("error", "duplicate_operation_id", `${p}.operationId`, `Duplicate operationId "${op.operationId}".`, "Make operationIds unique."));
        opIds.add(op.operationId);
      }
      if (!op.summary && !op.description)
        findings.push(F("warning", "missing_summary", p, "No summary/description.", "Describe the operation for agent callers."));
      if (!isObj(op.responses) || Object.keys(op.responses).length === 0)
        findings.push(F("error", "missing_responses", `${p}.responses`, "No responses defined.", "Define at least a 200 and error responses."));
      else if (op["x-payment-info"] && !op.responses["402"])
        findings.push(F("warning", "paid_op_missing_402_response", `${p}.responses`, "Paid operation does not document a 402 response.", "Add a 402 response describing payment requirements."));
      if (op["x-payment-info"]) paidOperations++;
      const bodySchema = op.requestBody?.content?.["application/json"]?.schema;
      if (method === "post" && op.requestBody && !bodySchema)
        findings.push(F("info", "request_body_no_json_schema", `${p}.requestBody`, "requestBody has no application/json schema.", "Add a JSON schema so agents can construct calls."));
    }
  }
  if (operations > 0 && paidOperations === 0)
    findings.push(F("info", "no_x_payment_info", "$.paths", "No operation carries x-payment-info; x402 directories cannot price this API from the spec.", "Add x-payment-info {price, protocols:[{x402:{}}]} to paid operations."));
  return makeReport("openapi", findings, { pathCount: pathNames.length, operationCount: operations, paidOperationCount: paidOperations });
}

// ------------------------------------------------------------- free pages
function openapiDoc(origin, env = {}) {
  const paid = (path, route) => ({
    post: {
      operationId: "audit" + path.split("/")[2].replace(/^./, (c) => c.toUpperCase()),
      summary: route.title,
      description: route.description,
      "x-payment-info": {
        price: { mode: "fixed", currency: "USD", amount: route.priceUsd },
        protocols: [{ x402: {} }],
        x402: {
          scheme: "exact",
          network: NETWORK_V2,
          asset: USDC_MINT,
          amount: route.amount,
          payTo: payTo(env),
          facilitator: "https://facilitator.payai.network",
        },
      },
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: { type: "object", description: "Document to audit (see description)." },
          },
        },
      },
      responses: {
        200: {
          description: "Audit report",
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  kind: { type: "string" },
                  score: { type: "integer", minimum: 0, maximum: 100 },
                  grade: { type: "string" },
                  summary: { type: "object" },
                  stats: { type: "object" },
                  findings: {
                    type: "array",
                    items: {
                      type: "object",
                      properties: {
                        severity: { type: "string", enum: ["error", "warning", "info"] },
                        code: { type: "string" },
                        path: { type: "string" },
                        message: { type: "string" },
                        fix: { type: "string" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        400: { description: "Body is not a JSON object/array (not charged)." },
        402: { description: "Payment required; see PAYMENT-REQUIRED header / accepts[]." },
      },
    },
  });
  return {
    openapi: "3.1.0",
    info: {
      title: "x402 Audit API",
      version: "1.0.0",
      ...(contactEmail(env) ? { contact: { email: contactEmail(env) } } : {}),
      "x-guidance":
        "POST a JSON document to /audit/mcp ($0.05), /audit/x402 ($0.05), or /audit/openapi ($0.02). Unpaid requests return 402 with accepts[]; retry with PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1). No account or API key.",
      description:
        "Pay-per-call audits for agent-facing APIs: MCP manifests, x402 payment requirements, and OpenAPI documents. No account or API key — pay per request in Solana USDC via x402 (PayAI facilitator sponsors network fees). Free checker at / and machine guide at /llms.txt.",
    },
    servers: [{ url: origin }],
    paths: Object.fromEntries(
      Object.entries(ROUTES).map(([path, route]) => [path, paid(path, route)])
    ),
  };
}

const llmsTxt = (origin, env = {}) => `# x402 Audit API

Pay-per-call audits for agent-facing APIs. No account, no API key.
Pay in Solana mainnet USDC via x402 (exact scheme, PayAI facilitator
sponsors the network fee, so buyers need no SOL).

## Paid endpoints
- POST ${origin}/audit/mcp — $0.05 USDC — audit an MCP manifest / tools/list payload
- POST ${origin}/audit/x402 — $0.05 USDC — audit an x402 402 body / accepts array
- POST ${origin}/audit/openapi — $0.02 USDC — audit an OpenAPI 3.x document

## How to pay
1. POST the JSON document to audit (the document itself, or wrapped:
   {"manifest": {...}} / {"paymentRequired": {...}} / {"openapi": {...}}).
2. Unpaid requests return HTTP 402 with payment terms in the body and in
   the base64 PAYMENT-REQUIRED header (x402 v2; a v1 accepts entry is also
   included). Network: ${NETWORK_V2}; asset (USDC mint): ${USDC_MINT};
   payTo: ${payTo(env)}.
3. Sign the payment with any x402 client (@x402/fetch + @x402/svm) and
   retry the same POST with the PAYMENT-SIGNATURE header (v2) or
   X-PAYMENT header (v1). The 200 response carries the audit report and a
   PAYMENT-RESPONSE receipt header.
Malformed JSON returns 400 and is never charged.

## Free
- GET ${origin}/ — browser checker (shallow local checks, no payment)
- GET ${origin}/openapi.json — OpenAPI 3.1 with x-payment-info per operation
- GET ${origin}/.well-known/x402.json — machine-readable price list
- GET ${origin}/health

## Response shape
{"kind","score" (0-100),"grade","summary":{"error","warning","info"},
 "stats":{...},"findings":[{"severity","code","path","message","fix"}]}
`;

const checkerPage = (origin) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>x402 Audit API — free checker</title>
<style>
body{font-family:system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;line-height:1.5}
textarea{width:100%;height:220px;font-family:ui-monospace,monospace}
button{padding:.5rem 1rem;margin:.5rem .5rem .5rem 0;cursor:pointer}
pre{background:#111;color:#eee;padding:1rem;overflow:auto;white-space:pre-wrap}
table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.35rem .7rem;text-align:left}
</style></head><body>
<h1>x402 Audit API</h1>
<p>Pay-per-call audits for agent-facing APIs, in Solana USDC via
<a href="https://www.x402.org">x402</a>. No account or API key.</p>
<table><tr><th>Endpoint</th><th>Price</th><th>Audits</th></tr>
<tr><td><code>POST /audit/mcp</code></td><td>$0.05</td><td>MCP manifest / tools list</td></tr>
<tr><td><code>POST /audit/x402</code></td><td>$0.05</td><td>x402 402 body / accepts array</td></tr>
<tr><td><code>POST /audit/openapi</code></td><td>$0.02</td><td>OpenAPI 3.x document</td></tr></table>
<p>Machine-readable: <a href="/openapi.json">/openapi.json</a> ·
<a href="/llms.txt">/llms.txt</a> · <a href="/.well-known/x402.json">/.well-known/x402.json</a></p>
<h2>Free shallow checker</h2>
<p>Paste a manifest, 402 body, or OpenAPI document. This runs locally in
your browser (top issues only); the paid endpoints return the full scored report.</p>
<textarea id="input" placeholder='{"tools":[{"name":"search"}]}'></textarea><br>
<button onclick="check()">Check locally (free)</button>
<button onclick="probe()">Probe paid endpoint (shows 402 terms)</button>
<select id="route"><option>/audit/mcp</option><option>/audit/x402</option><option>/audit/openapi</option></select>
<pre id="out">Results appear here.</pre>
<script>
const out=document.getElementById('out');
function check(){
  let doc; try{doc=JSON.parse(document.getElementById('input').value)}
  catch(e){out.textContent='Not valid JSON: '+e.message;return}
  const issues=[];
  if(Array.isArray(doc.tools)){ if(!doc.tools.length)issues.push('tools[] is empty');
    doc.tools.forEach((t,i)=>{ if(!t.name)issues.push('tools['+i+'] has no name');
      if(!t.description)issues.push('tools['+i+'] has no description');
      if(!t.inputSchema)issues.push('tools['+i+'] has no inputSchema'); }); }
  else if(Array.isArray(doc.accepts)){ doc.accepts.forEach((a,i)=>{
      if(a.scheme!=='exact')issues.push('accepts['+i+'].scheme is not "exact"');
      if(!a.payTo)issues.push('accepts['+i+'] has no payTo');
      if(String(a.network||'').startsWith('solana')&&!(a.extra&&a.extra.feePayer))
        issues.push('accepts['+i+'] missing extra.feePayer (required on Solana)'); }); }
  else if(doc.openapi||doc.paths){ if(!String(doc.openapi||'').startsWith('3.'))issues.push('openapi field is not 3.x');
    if(!doc.paths||!Object.keys(doc.paths).length)issues.push('no paths defined'); }
  else issues.push('Unrecognized shape: expected tools[], accepts[], or an OpenAPI document.');
  out.textContent=issues.length?('Shallow issues:\\n- '+issues.slice(0,8).join('\\n- ')
    +'\\n\\nFull scored report: POST this JSON to the paid endpoint with an x402 client.')
    :'No shallow issues found. Full scored report: POST to the paid endpoint with an x402 client.';
}
async function probe(){
  const route=document.getElementById('route').value;
  const res=await fetch(route,{method:'POST',headers:{'content-type':'application/json'},
    body:document.getElementById('input').value||'{}'});
  out.textContent='HTTP '+res.status+'\\n'+await res.text();
}
</script>
<p>Origin: <code>${origin}</code></p>
</body></html>`;

// ------------------------------------------------------------------- main
export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";

    if (request.method === "OPTIONS")
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type, PAYMENT-SIGNATURE, X-PAYMENT",
          "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, WWW-Authenticate",
        },
      });

    if (path === "/" && request.method === "GET")
      return new Response(checkerPage(url.origin), {
        headers: { "content-type": "text/html; charset=utf-8", "access-control-allow-origin": "*" },
      });
    if (path === "/health")
      return json({ ok: true, service: "x402-audit", routes: Object.keys(ROUTES) });
    if (path === "/openapi.json" || path === "/.well-known/openapi.json") return json(openapiDoc(url.origin, env));
    if (path === "/llms.txt")
      return new Response(llmsTxt(url.origin, env), {
        headers: { "content-type": "text/plain; charset=utf-8", "access-control-allow-origin": "*" },
      });
    if (path === "/.well-known/x402.json" || path === "/.well-known/x402")
      return json({
        x402Version: 2,
        facilitator: facilitatorUrl(env),
        network: NETWORK_V2,
        asset: USDC_MINT,
        payTo: payTo(env),
        resources: Object.entries(ROUTES).map(([p, r]) => ({
          resource: `${url.origin}${p}`,
          method: "POST",
          description: r.description,
          price: { amountUsd: r.priceUsd, amount: r.amount, currency: "USDC" },
        })),
      });

    const route = ROUTES[path];
    if (route) {
      // Discovery probes (directories crawl with GET) get the 402 terms.
      if (request.method === "GET")
        return paymentRequiredResponse(request, env, route);
      if (request.method !== "POST")
        return json({ error: "method_not_allowed", allow: ["GET", "POST"] }, 405);

      const hasPaymentEarly =
        request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
      // x402scan probe rule: unpaid requests reach 402 before body validation.
      if (!hasPaymentEarly) return paymentRequiredResponse(request, env, route);

      const text = await request.text();
      if (text.length > MAX_BODY_BYTES)
        return json({ error: "body_too_large", maxBytes: MAX_BODY_BYTES }, 413);
      let input = {};
      if (text.trim()) {
        try {
          input = JSON.parse(text);
        } catch {
          return json({ error: "invalid_json", hint: "POST a JSON document to audit. Not charged." }, 400);
        }
        if (!isObj(input) && !Array.isArray(input))
          return json({ error: "expected_json_object", hint: "POST a JSON object/array. Not charged." }, 400);
      }

      // Compute first, settle second: a failed audit never charges,
      // and the report is only released after successful settlement.
      const report = route.audit(input);
      const payment = await verifyAndSettle(request, env, route);
      if (!payment.ok) return payment.response;
      const receipt = b64(payment.receipt);
      return json(report, 200, {
        "PAYMENT-RESPONSE": receipt,
        "X-PAYMENT-RESPONSE": receipt,
      });
    }

    return json(
      {
        error: "not_found",
        free: ["/", "/openapi.json", "/llms.txt", "/health", "/.well-known/x402.json"],
        paid: Object.keys(ROUTES),
      },
      404
    );
  },
};
