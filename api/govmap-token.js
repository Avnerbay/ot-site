module.exports = (req, res) => {
  const forwardedHost = String(req.headers["x-forwarded-host"] || "");
  const requestHost = String(req.headers.host || "");
  const hosts = [forwardedHost, requestHost]
    .flatMap((value) => value.split(","))
    .map((value) => value.trim().split(":")[0].toLowerCase());

  const origin = String(req.headers.origin || "");
  if (
    !hosts.includes("ot-alerts.co.il") ||
    (origin && origin !== "https://ot-alerts.co.il")
  ) {
    return res.status(403).json({ error: "This key is restricted to the approved domain." });
  }

  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed." });
  }

  const apiKey = process.env.GOVMAP_API_KEY;
  if (!apiKey) {
    return res.status(503).json({ error: "GOVMAP API key is not configured." });
  }

  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  return res.status(200).json({ apiKey });
};
