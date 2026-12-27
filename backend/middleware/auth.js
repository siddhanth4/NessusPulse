import crypto from "node:crypto";

export function safeEqualToken(provided, expected) {
  const a = Buffer.from(provided, "utf-8");
  const b = Buffer.from(expected, "utf-8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function isSameOriginRequest(req) {
  const customHeader = req.get("x-requested-with");
  if (customHeader === "NessusPulse") return true;
  const origin = req.get("origin");
  const host = req.get("x-forwarded-host") || req.get("host");
  if (!origin || !host) return false;
  try {
    const parsedOrigin = new URL(origin);
    return parsedOrigin.host === host;
  } catch {
    return false;
  }
}

export function requireSameOrigin(req, res, next) {
  if (!isSameOriginRequest(req)) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }
  next();
}
