const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { PORT, IS_DEFAULT_PASSWORD } = require("./src/config");
const {
  initStore,
  getStorageMode,
  listLicensesAndLogs,
  findLicenseByKey,
  findLicenseById,
  getAllKeys,
  insertLicenses,
  saveLicense,
  deleteLicenseById,
  addLog
} = require("./src/store");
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

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, serverNow: Date.now(), status: "online", storage: getStorageMode() });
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

app.post("/api/license/activate", asyncHandler(async (req, res) => {
  const now = Date.now();
  const key = normalizeKey(req.body?.key);
  const deviceId = req.body?.deviceId;
  const ip = getClientIp(req);

  if (!key) {
    return res.status(400).json({ ok: false, valid: false, status: "invalid", reason: "Please enter a license key." });
  }

  const lic = await findLicenseByKey(key);
  if (!lic) {
    await addLog("auth_fail", key, `Invalid key attempt from ${ip}`);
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
    await addLog("device_block", lic.key, devCheck.reason);
    await saveLicense(lic);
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
    await saveLicense(lic);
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
    await addLog("activated", lic.key, `Activated on first login (${ip})`);
  }
  await saveLicense(lic);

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
}));

app.post("/api/license/verify", asyncHandler(async (req, res) => {
  const now = Date.now();
  const key = normalizeKey(req.body?.key);
  const deviceId = req.body?.deviceId;
  const ip = getClientIp(req);

  if (!key) {
    return res.status(400).json({ ok: false, valid: false, status: "invalid", reason: "Missing license key.", serverNow: now });
  }

  const lic = await findLicenseByKey(key);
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
    await saveLicense(lic);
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
  await saveLicense(lic);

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
}));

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

app.get("/api/admin/licenses", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const { licenses, logs } = await listLicensesAndLogs(40);
  const items = licenses.map((lic) => serializeLicense(lic, now));

  const stats = { total: items.length, active: 0, pending: 0, paused: 0, expired: 0, revoked: 0 };
  for (const item of items) {
    if (stats[item.state] !== undefined) stats[item.state]++;
  }

  res.json({
    ok: true,
    serverNow: now,
    storage: getStorageMode(),
    stats,
    licenses: items,
    logs
  });
}));

app.post("/api/admin/licenses", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();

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

  const existingKeys = await getAllKeys();

  if (customKey) {
    if (customKey.length < 4) {
      return res.status(400).json({ ok: false, error: "Custom key must be at least 4 characters." });
    }
    if (existingKeys.has(customKey)) {
      return res.status(409).json({ ok: false, error: "That license key already exists." });
    }
  }

  const newLicenses = [];
  const created = [];
  for (let i = 0; i < count; i++) {
    let key = customKey;
    if (!key) {
      do {
        key = generateLicenseKey(prefix);
      } while (existingKeys.has(key));
    }
    existingKeys.add(key);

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
    newLicenses.push(lic);
    created.push(serializeLicense(lic, now));
  }

  await insertLicenses(newLicenses);
  await addLog(
    "created",
    created.length === 1 ? created[0].key : `${created.length} KEYS`,
    `Created ${created.length} license(s) (${Math.round(durationMs / 60000)}m, mode: ${activationMode})`
  );

  res.status(201).json({ ok: true, serverNow: now, created });
}));

app.post("/api/admin/licenses/:id/adjust", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const lic = await findLicenseById(req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  let logType = "";
  let logMsg = "";
  if (typeof req.body?.setRemainingMs === "number") {
    setLicenseRemainingTime(lic, req.body.setRemainingMs, now);
    logType = "time_set";
    logMsg = `Set remaining time to ${Math.round(req.body.setRemainingMs / 60000)} min`;
  } else if (typeof req.body?.expiresAt === "number") {
    const targetRemaining = Math.max(0, req.body.expiresAt - now);
    if (!lic.activatedAt && lic.activationMode === "first_use") {
      lic.activatedAt = now;
      lic.activationMode = "immediate";
    }
    setLicenseRemainingTime(lic, targetRemaining, now);
    logType = "time_set";
    logMsg = "Updated exact expiry time";
  } else if (typeof req.body?.deltaMs === "number") {
    adjustLicenseTime(lic, req.body.deltaMs, now);
    const mins = Math.round(req.body.deltaMs / 60000);
    logType = "time_adjust";
    logMsg = `${mins >= 0 ? "+" : ""}${mins} min adjusted`;
  } else {
    return res.status(400).json({ ok: false, error: "Provide deltaMs, setRemainingMs, or expiresAt." });
  }

  await saveLicense(lic);
  await addLog(logType, lic.key, logMsg);
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
}));

app.post("/api/admin/licenses/:id/pause", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const lic = await findLicenseById(req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  const wantPause = typeof req.body?.paused === "boolean" ? req.body.paused : !lic.paused;
  if (wantPause) {
    pauseLicense(lic, now);
  } else {
    resumeLicense(lic, now);
  }

  await saveLicense(lic);
  await addLog(wantPause ? "paused" : "resumed", lic.key, wantPause ? "License paused by admin" : "License resumed by admin");
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
}));

app.post("/api/admin/licenses/:id/revoke", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const lic = await findLicenseById(req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  lic.revoked = typeof req.body?.revoked === "boolean" ? req.body.revoked : !lic.revoked;
  await saveLicense(lic);
  await addLog(lic.revoked ? "revoked" : "enabled", lic.key, lic.revoked ? "License revoked" : "License re-enabled");
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
}));

app.post("/api/admin/licenses/:id/reset-devices", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const lic = await findLicenseById(req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  const prevCount = Array.isArray(lic.devices) ? lic.devices.length : 0;
  lic.devices = [];
  await saveLicense(lic);
  await addLog("device_reset", lic.key, `Cleared ${prevCount} bound device(s)`);
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
}));

app.patch("/api/admin/licenses/:id", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const lic = await findLicenseById(req.params.id);
  if (!lic) return res.status(404).json({ ok: false, error: "License not found." });

  if (typeof req.body?.label === "string") {
    lic.label = req.body.label.trim().slice(0, 80);
  }
  if (req.body?.maxDevices !== undefined) {
    lic.maxDevices = Math.max(0, Math.min(100, parseInt(req.body.maxDevices, 10) || 0));
  }

  await saveLicense(lic);
  res.json({ ok: true, serverNow: now, license: serializeLicense(lic, now) });
}));

app.delete("/api/admin/licenses/:id", requireAdmin, asyncHandler(async (req, res) => {
  const now = Date.now();
  const removed = await deleteLicenseById(req.params.id);
  if (!removed) return res.status(404).json({ ok: false, error: "License not found." });

  await addLog("deleted", removed.key, "License deleted");
  res.json({ ok: true, serverNow: now });
}));

// Error handler for async routes
app.use((err, req, res, next) => {
  console.error("Server error:", err);
  if (res.headersSent) return next(err);
  res.status(500).json({ ok: false, error: "Internal server error." });
});

// Serve Admin Website
app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

if (require.main === module) {
  initStore()
    .then(() => {
      app.listen(PORT, () => {
        console.log(`Dave License Server running on http://localhost:${PORT} (storage: ${getStorageMode()})`);
        if (IS_DEFAULT_PASSWORD) {
          console.log("WARNING: Using default ADMIN_PASSWORD (daveadmin123). Set ADMIN_PASSWORD in .env before deploying online!");
        }
      });
    })
    .catch((err) => {
      console.error("Failed to initialize storage:", err);
      process.exit(1);
    });
}

module.exports = app;
