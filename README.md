# x402-audit Render 版（2026-12-27 晚备好，本地实测）

不用 wrangler login：server.mjs 是零依赖 Node 适配层，直接跑原 Worker 的 fetch handler。
实测：node test/test.mjs 32/32；本地起服务 GET /openapi.json 200，未付费 POST /audit/mcp 返 402 + PAYMENT-REQUIRED + WWW-Authenticate，payTo 为 Chenbao 2026-12-27 确认的 Solana 地址。

上线路径（Muse 代做，Chenbao 无需操作）：推到 GitHub chenbao-agent 新仓 → Render（已用 GitHub 注册、未绑卡）New Web Service 连该仓，render.yaml 已含 free plan、start 命令与 PAY_TO/CONTACT_EMAIL 环境变量 → 拿到 https://x402-audit*.onrender.com 后冒烟，再上免费目录。
取舍：Render free 会休眠、冷启动约 1 分钟，付费调用可能超时；先上线验证，有流量再迁 Cloudflare（部署包仍在 x402-deploy/）。首笔付款前仍需确认 Solana 地址 USDC ATA 已存在。
