module.exports = async (req, res) => {
  const forwardedHost = String(req.headers["x-forwarded-host"] || "");
  const requestHost = String(req.headers.host || "");
  const hosts = [forwardedHost, requestHost]
    .flatMap((value) => value.split(","))
    .map((value) => value.trim().split(":")[0].toLowerCase());

  const origin = String(req.headers.origin || "");
  const referer = String(req.headers.referer || "");
  let refererAllowed = false;
  try {
    const parsedReferer = new URL(referer);
    refererAllowed =
      parsedReferer.origin === "https://ot-alerts.co.il" &&
      parsedReferer.pathname === "/govmap-check.html";
  } catch {}

  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("Content-Type", "application/json; charset=utf-8");

  if (
    !hosts.includes("ot-alerts.co.il") ||
    origin !== "https://ot-alerts.co.il" ||
    !refererAllowed
  ) {
    return res.status(403).json({ ok: false, error: "Request is restricted to the approved GOVMAP test page." });
  }

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ ok: false, error: "Method not allowed." });
  }

  const contentLength = Number(req.headers["content-length"] || 0);
  if (contentLength > 8192) {
    return res.status(413).json({ ok: false, error: "Request is too large." });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch {
      return res.status(400).json({ ok: false, error: "Invalid JSON." });
    }
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return res.status(400).json({ ok: false, error: "Invalid request body." });
  }

  const searchText = typeof body.searchText === "string" ? body.searchText.trim() : "";
  const result = body.result && typeof body.result === "object" ? body.result : {};
  const text = typeof result.text === "string" ? result.text.trim() : "";
  const type = typeof result.type === "string" ? result.type.trim() : "";
  const centroid = typeof result.centroid === "string" ? result.centroid.trim() : "";

  if (!searchText || searchText.length > 200 || !text || text.length > 400 ||
      type.length > 80 || centroid.length > 256) {
    return res.status(400).json({ ok: false, error: "Search text or selected result is invalid." });
  }

  const webhookUrl = process.env.N8N_GOVMAP_WEBHOOK_URL || "";
  const secret = process.env.N8N_GOVMAP_WEBHOOK_SECRET || "";
  let parsedWebhook;
  try { parsedWebhook = new URL(webhookUrl); } catch {}
  if (
    !parsedWebhook ||
    parsedWebhook.protocol !== "https:" ||
    parsedWebhook.hostname !== "biz-alerts.app.n8n.cloud" ||
    !/^\/webhook\/ot-govmap-intake-[a-f0-9]{16}$/.test(parsedWebhook.pathname) ||
    parsedWebhook.search ||
    secret.length < 32
  ) {
    return res.status(503).json({ ok: false, error: "The secure n8n bridge is not configured." });
  }

  try {
    const upstream = await fetch(parsedWebhook.toString(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-OT-GovMap-Bridge": secret
      },
      body: JSON.stringify({
        source: "govmap-browser",
        searchText,
        result: { text, type, centroid },
        receivedAt: new Date().toISOString()
      }),
      signal: AbortSignal.timeout(10000)
    });
    if (!upstream.ok) {
      return res.status(502).json({ ok: false, error: "The n8n intake did not accept the result." });
    }
    return res.status(202).json({ ok: true });
  } catch {
    return res.status(502).json({ ok: false, error: "The n8n intake is temporarily unavailable." });
  }
};
