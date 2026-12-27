// Node adapter: runs the Cloudflare Worker fetch handler on Render/Railway,
// so x402-audit can go live without `wrangler login`. Zero dependencies.
import { createServer } from "node:http";
import worker from "./src/worker.js";

const port = Number(process.env.PORT || 10000);
const env = {
  PAY_TO: process.env.PAY_TO || "",
  CONTACT_EMAIL: process.env.CONTACT_EMAIL || "",
  FACILITATOR_URL: process.env.FACILITATOR_URL || undefined,
  FEE_PAYER: process.env.FEE_PAYER || undefined,
};
if (!env.PAY_TO) console.warn("PAY_TO not set: paid routes will advertise PAY_TO_NOT_CONFIGURED");

const server = createServer(async (req, res) => {
  try {
    const proto = req.headers["x-forwarded-proto"] || "http";
    const url = `${proto}://${req.headers.host}${req.url}`;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const request = new Request(url, {
      method: req.method,
      headers: req.headers,
      body: ["GET", "HEAD"].includes(req.method) || body.length === 0 ? undefined : body,
    });
    const response = await worker.fetch(request, env);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch (err) {
    console.error(err);
    res.writeHead(500, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "internal_error" }));
  }
});
server.listen(port, () => console.log(`x402-audit listening on :${port}`));
