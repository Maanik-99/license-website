const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { PORT, IS_DEFAULT_PASSWORD } = require("./src/config");
const { loadDb, persistDb, addLog } = require("./src/store");
const {
  generateLicenseKey,
  normalizeKey,
  computeLicenseStatus,
  adjustLicenseTime,
  setLicenseRemainingTime,
  pauseLicense,
  resumeLicense,
  serializeLicense
} = require("./src/licenseLogic");
const {
  COOKIE_NAME,
  TOKEN_TTL_MS,
  createAdminToken,
  verifyToken,
  extractTokenFromRequest,
  requireAdmin,
  verifyAdminPassword
} = require("./src/auth");

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "256kb" }));

// Allow Chrome Extension & external clients to call license APIs
app.use("/api/license", (req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/api/health", (req, res) => {
  res.json({ ok: true, serverNow: Date.now(), status: "online" });
});

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || "unknown";
}

function checkAndBindDevice(lic, deviceId, ip, now) {
  const cleanDeviceId = String(deviceId || "").trim().slice(0, 128);
  if (!cleanDeviceId) {
    return { ok: false, reason: "Missing device ID from extension." };
  }
  if (!Array.isArray(lic.devices)) lic.devices = [];
  const existing = lic.devices.find((d) => d.deviceId === cleanDeviceId);
  if (existing) {
    existing.lastSeenAt = now;
    existing.ip = ip;
    return { ok: true };
  }
  const max = Number(lic.maxDevices) || 0;
  if (max > 0 && lic.devices.length >= max) {
    return {
      ok: false,
      state: "device_limit",
      reason: `Device limit reached (${lic.devices.length}/${max}). Contact admin to reset device.`
    };
  }
  lic.devices.push({
    deviceId: cleanDeviceId,
    firstSeenAt: now,
    lastSeenAt: now,
    ip
  });
  return { ok: true };
}

// ---------- EXTENSION LICENSE ENDPOINTS ----------

app.post("/api/license/activate", async (req, res) => {
  const now = Date.now();
  const key = normalizeKey(req.body?.key);
  const deviceId = req.body?.deviceId;
  const ip = getClientIp(req);

  if (!key) {
    return res.status(400).json({ ok: false, valid: false, status: "invalid", reason: "Please enter a license key." });
  }

  const db = loadDb();
  const lic = db.licenses.find((item) => item.key === key);
  if (!lic) {
    addLog("auth_fail", key, `Invalid key attempt from ${ip}`);
    await persistDb();
    return res.status(404).json({ ok: false, valid: false, status: "invalid", reason: "Invalid license key." });
  }

  if (lic.revoked) {
    return res.status(403).json({ ok: false, valid: false, status: "revoked", reason: "License has been revoked by admin." });
  }
  if (lic.paused) {
    return res.status(403).json({
      ok: false,
      valid: false,
      status: "paused",
      remainingMs: Math.max(0, Number(lic.pausedRemainingMs) || 0),
      reason: "License is currently paused by admin."
    });
  }

  // If already activated or immediate mode, check expiration first
  if (lic.activatedAt || lic.activationMode === "immediate") {
    const status = computeLicenseStatus(lic, now);
    if (!status.active) {
      return res.status(403).json({
        ok: false,
        valid: false,
        status: status.state,
        expiresAt: status.expiresAt,
        serverNow: now,
        reason: "License has expired."
      });
    }
  }

  // Check device lock
  const devCheck = checkAndBindDevice(lic, deviceId, ip, now);
  if (!devCheck.ok) {
    addLog("device_block", lic.key, devCheck.reason);
    await persistDb();
    return res.status(403).json({
      ok: false,
      valid: false,
      status: devCheck.state || "device_limit",
      reason: devCheck.reason
    });
  }

  // Activate on first login if pending
  let firstActivation = false;
  if (!lic.activatedAt) {
    lic.activatedAt = now;
    if (lic.activationMode === "first_use" || !lic.expiresAt) {
      lic.expiresAt = now + (Number(lic.durationMs) || 24 * 60 * 60 * 1000);
    }
    firstActivation = true;
  }

  lic.lastCheckAt = now;
  lic.totalChecks = (lic.totalChecks || 0) + 1;

  const status = computeLicenseStatus(lic, now);
  if (!status.active) {
    await persistDb();
    return res.status(403).json({
      ok: false,
      valid: false,
      status: status.state,
      expiresAt: status.expiresAt,
      serverNow: now,
      reason: "License has expired."
    });
  }

  if (firstActivation) {
    addLog("activated", lic.key, `Activated on first login (${ip})`);
  }
  await persistDb();

  return res.json({
    ok: true,
    valid: true,
    status: "active",
    key: lic.key,
    label: lic.label || "",
    activatedAt: lic.activatedAt,
    expiresAt: status.expiresAt,
    remainingMs: status.remainingMs,
    serverNow: now,
    maxDevices: Number(lic.maxDevices) || 0,
    usedDevices: lic.devices.length
  });
});

app.post("/api/license/verify", async (req, res) => {
  const now = Date.now();
  const key = normalizeKey(req.body?.key);
  const deviceId = req.body?.deviceId;
  const ip = getClientIp(req);

  if (!key) {
    return res.status(400).json({ ok: false, valid: false, status: "invalid", reason: "Missing license key.", serverNow: now });
  }

  const db = loadDb();
  const lic = db.licenses.find((item) => item.key === key);
  if (!lic) {
    return res.status(404).json({ ok: false, valid: false, status: "invalid", reason: "License key no longer exists.", serverNow: now });
  }

  if (lic.revoked) {
    return res.json({ ok: true, valid: false, status: "revoked", reason: "License was revoked by admin.", serverNow: now });
  }
  if (lic.paused) {
    return res.json({
      ok: true,
      valid: false,
      status: "paused",
      remainingMs: Math.max(0, Number(lic.pausedRemainingMs) || 0),
      reason: "License is paused by admin.",
      serverNow: now
    });
  }

  const status = computeLicenseStatus(lic, now);
  if (!status.active) {
    return res.json({
      ok: true,
      valid: false,
      status: status.state,
      expiresAt: status.expiresAt,
      remainingMs: 0,
      reason: status.state === "pending" ? "License not activated yet." : "License has expired.",
      serverNow: now
    });
  }

  // Ensure device is still bound (e.g. if admin clicked Reset Devices, require re-login or re-bind if slot free)
  const devCheck = checkAndBindDevice(lic, deviceId, ip, now);
  if (!devCheck.ok) {
    await persistDb();
    return res.json({
      ok: true,
      valid: false,
      status: devCheck.state || "device_limit",
      reason: devCheck.reason,
      serverNow: now
    });
  }

  lic.lastCheckAt = now;
  lic.totalChecks = (lic.totalChecks || 0) + 1;
  await persistDb();

  return res.json({
    ok: true,
    valid: true,
    status: "active",
    key: lic.key,
    label: lic.label || "",
    expiresAt: status.expiresAt,
    remainingMs: status.remainingMs,
    serverNow: now,
    maxDevices: Number(lic.maxDevices) || 0,
    usedDevices: lic.devices.length
  });
});

// ---------- ADMIN AUTH ENDPOINTS ----------

app.post("/api/admin/login", (req, res) => {
  const password = req.body?.password;
  if (!verifyAdminPassword(password)) {
    return res.status(401).json({ ok: false, error: "Incorrect admin password." });
  }
  const token = createAdminToken();
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    maxAge: TOKEN_TTL_MS,
    path: "/"
  });
  res.json({ ok: true, token });
});

app.post("/api/admin/logout", (req, res) => {
  res.clearCookie(COOKIE_NAME, { path: "/" });
  res.json({ ok: true });
});

app.get("/api/admin/me", (req, res) => {
  const token = extractTokenFromRequest(req);
  const verified = verifyToken(token);
  if (!verified) return res.status(401).json({ ok: false });
  res.json({ ok: true, serverNow: Date.now() });
});

// ---------- ADMIN LICENSE MANAGEMENT ENDPOINTS ----------

app.get("/api/admin/licenses", requireAdmin, (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const items = db.licenses.map((lic) => serializeLicense(lic, now));

  const stats = { total: items.length, active: 0, pending: 0, paused: 0, expired: 0, revoked: 0 };
  for (const item of items) {
    if (stats[item.state] !== undefined) stats[item.state]++;
  }

  res.json({
    ok: true,
    serverNow: now,
    stats,
    licenses: items,
    logs: db.logs.slice(0, 40)
  });
});

app.post("/api/admin/licenses", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();

  const count = Math.min(50, Math.max(1, parseInt(req.body?.count, 10) || 1));
  const label = String(req.body?.label || "").trim().slice(0, 80);
  const prefix = String(req.body?.prefix || "DAVE").trim();
  const customKey = count === 1 ? normalizeKey(req.body?.customKey) : "";
  const activationMode = req.body?.activationMode === "immediate" ? "immediate" : "first_use";
  const rawMax = req.body?.maxDevices === undefined || req.body?.maxDevices === "" ? 1 : parseInt(req.body.maxDevices, 10);
  const maxDevices = Number.isNaN(rawMax) ? 1 : Math.max(0, Math.min(100, rawMax));

  const days = Math.max(0, Number(req.body?.days) || 0);
  const hours = Math.max(0, Number(req.body?.hours) || 0);
  const minutes = Math.max(0, Number(req.body?.minutes) || 0);
  const durationMs = Math.round(((days * 24 + hours) * 60 + minutes) * 60 * 1000);

  if (durationMs < 60 * 1000) {
    return res.status(400).json({ ok: false, error: "Duration must be at least 1 minute." });
  }

  if (customKey) {
    if (customKey.length < 4) {
      return res.status(400).json({ ok: false, error: "Custom key must be at least 4 characters." });
    }
    if (db.licenses.some((l) => l.key === customKey)) {
      return res.status(409).json({ ok: false, error: "That license key already exists." });
    }
  }

  const created = [];
  for (let i = 0; i < count; i++) {
    let key = customKey;
    if (!key) {
      do {
        key = generateLicenseKey(prefix);
      } while (db.licenses.some((l) => l.key === key));
    }

    const lic = {
      id: crypto.randomUUID(),
      key,
      label: count > 1 && label ? `${label} #${i + 1}` : label,
      createdAt: now,
      durationMs,
      activationMode,
      activatedAt: activationMode === "immediate" ? now : null,
      expiresAt: activationMode === "immediate" ? now + durationMs : null,
      paused: false,
      pausedRemainingMs: null,
      revoked: false,
      maxDevices,
      devices: [],
      lastCheckAt: null,
      totalChecks: 0
    };
    db.licenses.unshift(lic);
    created.push(serializeLicense(lic, now));
  }

  addLog(
    "created",
    created.length === 1 ? created[0].key : `${created.length} KEYS`,
    `Created ${created.length} license(s) (${Math.round(durationMs / 60000)}m, mode: ${activationMode})`
  );
  await persistDb();

  res.status(201).json({ ok: true, serverNow: now, created });
});

app.post("/api/admin/licenses/:id/adjust", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const lic = db.licenses.find((l) => l.id === req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  if (typeof req.body?.setRemainingMs === "number") {
    setLicenseRemainingTime(lic, req.body.setRemainingMs, now);
    addLog("time_set", lic.key, `Set remaining time to ${Math.round(req.body.setRemainingMs / 60000)} min`);
  } else if (typeof req.body?.expiresAt === "number") {
    const targetRemaining = Math.max(0, req.body.expiresAt - now);
    if (!lic.activatedAt && lic.activationMode === "first_use") {
      lic.activatedAt = now;
      lic.activationMode = "immediate";
    }
    setLicenseRemainingTime(lic, targetRemaining, now);
    addLog("time_set", lic.key, `Updated exact expiry time`);
  } else if (typeof req.body?.deltaMs === "number") {
    adjustLicenseTime(lic, req.body.deltaMs, now);
    const mins = Math.round(req.body.deltaMs / 60000);
    addLog("time_adjust", lic.key, `${mins >= 0 ? "+" : ""}${mins} min adjusted`);
  } else {
    return res.status(400).json({ ok: false, error: "Provide deltaMs, setRemainingMs, or expiresAt." });
  }

  await persistDb();
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
});

app.post("/api/admin/licenses/:id/pause", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const lic = db.licenses.find((l) => l.id === req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  const wantPause = typeof req.body?.paused === "boolean" ? req.body.paused : !lic.paused;
  if (wantPause) {
    pauseLicense(lic, now);
    addLog("paused", lic.key, "License paused by admin");
  } else {
    resumeLicense(lic, now);
    addLog("resumed", lic.key, "License resumed by admin");
  }

  await persistDb();
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
});

app.post("/api/admin/licenses/:id/revoke", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const lic = db.licenses.find((l) => l.id === req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  lic.revoked = typeof req.body?.revoked === "boolean" ? req.body.revoked : !lic.revoked;
  addLog(lic.revoked ? "revoked" : "enabled", lic.key, lic.revoked ? "License revoked" : "License re-enabled");
  await persistDb();
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
});

app.post("/api/admin/licenses/:id/reset-devices", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const lic = db.licenses.find((l) => l.id === req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  const prevCount = Array.isArray(lic.devices) ? lic.devices.length : 0;
  lic.devices = [];
  addLog("device_reset", lic.key, `Cleared ${prevCount} bound device(s)`);
  await persistDb();
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
});

app.patch("/api/admin/licenses/:id", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const lic = db.licenses.find((l) => l.id === req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  if (typeof req.body?.label === "string") {
    lic.label = req.body.label.trim().slice(0, 80);
  }
  if (req.body?.maxDevices !== undefined) {
    lic.maxDevices = Math.max(0, Math.min(100, parseInt(req.body.maxDevices, 10) || 0));
  }

  await persistDb();
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
});

app.delete("/api/admin/licenses/:id", requireAdmin, async (req, res) => {
  const now = Date.now();
  const db = loadDb();
  const idx = db.licenses.findIndex((l) => l.id === req.params.id);
  if (idx === -1) return res.status(404).json({ ok: false, error: "License not found." });

  const [removed] = db.licenses.splice(idx, 1);
  addLog("deleted", removed.key, "License deleted");
  await persistDb();
  res.json({ ok: true, serverNow: now });
});

// Serve Admin Website
app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

if (require.main === module) {
  loadDb();
  app.listen(PORT, () => {
    console.log(`Dave License Server running on http://localhost:${PORT}`);
    if (IS_DEFAULT_PASSWORD) {
      console.log("WARNING: Using default ADMIN_PASSWORD (daveadmin123). Set ADMIN_PASSWORD in .env before deploying online!");
    }
  });
}

module.exports = app;
