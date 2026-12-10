const crypto = require("crypto");
const { ADMIN_PASSWORD, TOKEN_SECRET } = require("./config");

const COOKIE_NAME = "jack_admin_token";
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function timingSafeMatch(a, b) {
  const bufA = Buffer.from(String(a), "utf8");
  const bufB = Buffer.from(String(b), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  if (!timingSafeMatch(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!parsed || typeof parsed.exp !== "number" || Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function createAdminToken() {
  return signToken({ role: "admin", iat: Date.now(), exp: Date.now() + TOKEN_TTL_MS });
}

function parseCookies(cookieHeader) {
  const map = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) map[k] = decodeURIComponent(v);
  }
  return map;
}

function extractTokenFromRequest(req) {
  const authHeader = req.headers.authorization || "";
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[COOKIE_NAME] || null;
}

function requireAdmin(req, res, next) {
  const token = extractTokenFromRequest(req);
  const verified = verifyToken(token);
  if (!verified || verified.role !== "admin") {
    return res.status(401).json({ ok: false, error: "Unauthorized. Please log in." });
  }
  req.admin = verified;
  next();
}

function verifyAdminPassword(password) {
  return timingSafeMatch(password || "", ADMIN_PASSWORD);
}

module.exports = {
  COOKIE_NAME,
  TOKEN_TTL_MS,
  createAdminToken,
  verifyToken,
  extractTokenFromRequest,
  requireAdmin,
  verifyAdminPassword
};
