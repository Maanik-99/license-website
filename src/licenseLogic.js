const crypto = require("crypto");

const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randomBlock(len = 4) {
  let out = "";
  const bytes = crypto.randomBytes(len);
  for (let i = 0; i < len; i++) {
    out += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
  }
  return out;
}

function generateLicenseKey(prefix = "DAVE") {
  const cleanPrefix = (prefix || "DAVE").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8) || "DAVE";
  return `${cleanPrefix}-${randomBlock(4)}-${randomBlock(4)}-${randomBlock(4)}`;
}

function normalizeKey(key) {
  return String(key || "").trim().toUpperCase();
}

function computeLicenseStatus(lic, now = Date.now()) {
  if (!lic) {
    return { state: "invalid", active: false, remainingMs: 0, expiresAt: null };
  }
  if (lic.revoked) {
    return { state: "revoked", active: false, remainingMs: 0, expiresAt: lic.expiresAt || null };
  }
  if (lic.paused) {
    const rem = Math.max(0, Number(lic.pausedRemainingMs) || 0);
    return { state: "paused", active: false, remainingMs: rem, expiresAt: null };
  }
  if (!lic.activatedAt && lic.activationMode === "first_use") {
    const rem = Math.max(0, Number(lic.durationMs) || 0);
    return { state: "pending", active: false, remainingMs: rem, expiresAt: null };
  }
  const expiresAt = Number(lic.expiresAt) || 0;
  const remainingMs = Math.max(0, expiresAt - now);
  if (remainingMs <= 0) {
    return { state: "expired", active: false, remainingMs: 0, expiresAt };
  }
  return { state: "active", active: true, remainingMs, expiresAt };
}

function adjustLicenseTime(lic, deltaMs, now = Date.now()) {
  const delta = Number(deltaMs) || 0;
  if (lic.paused) {
    lic.pausedRemainingMs = Math.max(0, (Number(lic.pausedRemainingMs) || 0) + delta);
    return;
  }
  if (!lic.activatedAt && lic.activationMode === "first_use") {
    lic.durationMs = Math.max(60 * 1000, (Number(lic.durationMs) || 0) + delta);
    return;
  }
  const currentExpires = Number(lic.expiresAt) || now;
  if (currentExpires <= now && delta > 0) {
    // Revive an expired key from current time
    lic.expiresAt = now + delta;
  } else {
    lic.expiresAt = Math.max(now, currentExpires + delta);
  }
}

function setLicenseRemainingTime(lic, targetMs, now = Date.now()) {
  const target = Math.max(0, Number(targetMs) || 0);
  if (lic.paused) {
    lic.pausedRemainingMs = target;
    return;
  }
  if (!lic.activatedAt && lic.activationMode === "first_use") {
    lic.durationMs = Math.max(60 * 1000, target);
    return;
  }
  lic.expiresAt = now + target;
}

function pauseLicense(lic, now = Date.now()) {
  if (lic.paused) return;
  const status = computeLicenseStatus(lic, now);
  lic.pausedRemainingMs = status.remainingMs;
  lic.paused = true;
}

function resumeLicense(lic, now = Date.now()) {
  if (!lic.paused) return;
  const savedMs = Math.max(0, Number(lic.pausedRemainingMs) || 0);
  lic.paused = false;
  lic.pausedRemainingMs = null;
  if (!lic.activatedAt && lic.activationMode === "first_use") {
    lic.durationMs = Math.max(60 * 1000, savedMs);
  } else {
    lic.expiresAt = now + savedMs;
  }
}

function serializeLicense(lic, now = Date.now()) {
  const computed = computeLicenseStatus(lic, now);
  return {
    id: lic.id,
    key: lic.key,
    label: lic.label || "",
    createdAt: lic.createdAt,
    durationMs: lic.durationMs,
    activationMode: lic.activationMode,
    activatedAt: lic.activatedAt,
    expiresAt: computed.expiresAt,
    paused: Boolean(lic.paused),
    revoked: Boolean(lic.revoked),
    maxDevices: Number(lic.maxDevices) || 0,
    devices: Array.isArray(lic.devices) ? lic.devices : [],
    lastCheckAt: lic.lastCheckAt || null,
    totalChecks: lic.totalChecks || 0,
    state: computed.state,
    active: computed.active,
    remainingMs: computed.remainingMs
  };
}

module.exports = {
  generateLicenseKey,
  normalizeKey,
  computeLicenseStatus,
  adjustLicenseTime,
  setLicenseRemainingTime,
  pauseLicense,
  resumeLicense,
  serializeLicense
};
