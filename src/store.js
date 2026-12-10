const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
const { DATA_DIR, DATABASE_URL, DATABASE_SSL } = require("./config");

const DB_PATH = path.join(DATA_DIR, "db.json");
const TMP_PATH = path.join(DATA_DIR, "db.json.tmp");
const MAX_LOGS = 150;

const LICENSE_COLUMNS = `
  id, key, label, created_at, duration_ms, activation_mode,
  activated_at, expires_at, paused, paused_remaining_ms,
  revoked, max_devices, devices, last_check_at, total_checks
`;

let mode = DATABASE_URL ? "postgres" : "json";
let pool = null;
let initPromise = null;
let jsonCache = null;
let jsonWriteQueue = Promise.resolve();

function buildPoolConfig(databaseUrl, databaseSsl) {
  let cleanUrl = databaseUrl;
  let isLocal = false;
  let urlSslMode = "";
  try {
    const parsed = new URL(databaseUrl);
    isLocal =
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "::1";
    urlSslMode = (parsed.searchParams.get("sslmode") || "").toLowerCase();
    // Strip sslmode so node-postgres doesn't override ssl with strict verify-full on pooler certs
    if (urlSslMode && databaseSsl !== "strict") {
      parsed.searchParams.delete("sslmode");
      cleanUrl = parsed.toString();
    }
  } catch {
    // Keep raw URL if URL constructor rejects custom formats
  }

  let ssl = false;
  if (databaseSsl === "disable" || urlSslMode === "disable") {
    ssl = false;
  } else if (databaseSsl === "strict") {
    ssl = { rejectUnauthorized: true };
  } else if (!isLocal || databaseSsl === "require") {
    ssl = { rejectUnauthorized: false };
  }

  return {
    connectionString: cleanUrl,
    ssl,
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
  };
}

function mapRowToLicense(row) {
  if (!row) return null;
  return {
    id: row.id,
    key: row.key,
    label: row.label || "",
    createdAt: Number(row.created_at),
    durationMs: Number(row.duration_ms),
    activationMode: row.activation_mode === "immediate" ? "immediate" : "first_use",
    activatedAt: row.activated_at !== null && row.activated_at !== undefined ? Number(row.activated_at) : null,
    expiresAt: row.expires_at !== null && row.expires_at !== undefined ? Number(row.expires_at) : null,
    paused: Boolean(row.paused),
    pausedRemainingMs:
      row.paused_remaining_ms !== null && row.paused_remaining_ms !== undefined
        ? Number(row.paused_remaining_ms)
        : null,
    revoked: Boolean(row.revoked),
    maxDevices: Number(row.max_devices) || 0,
    devices: Array.isArray(row.devices) ? row.devices : [],
    lastCheckAt: row.last_check_at !== null && row.last_check_at !== undefined ? Number(row.last_check_at) : null,
    totalChecks: Number(row.total_checks) || 0
  };
}

function licenseToParams(lic) {
  return [
    lic.id,
    lic.key,
    lic.label || "",
    Number(lic.createdAt),
    Number(lic.durationMs),
    lic.activationMode === "immediate" ? "immediate" : "first_use",
    lic.activatedAt !== null && lic.activatedAt !== undefined ? Number(lic.activatedAt) : null,
    lic.expiresAt !== null && lic.expiresAt !== undefined ? Number(lic.expiresAt) : null,
    Boolean(lic.paused),
    lic.pausedRemainingMs !== null && lic.pausedRemainingMs !== undefined ? Number(lic.pausedRemainingMs) : null,
    Boolean(lic.revoked),
    Number(lic.maxDevices) || 0,
    JSON.stringify(Array.isArray(lic.devices) ? lic.devices : []),
    lic.lastCheckAt !== null && lic.lastCheckAt !== undefined ? Number(lic.lastCheckAt) : null,
    Number(lic.totalChecks) || 0
  ];
}

// ---------- JSON FALLBACK HELPERS ----------

function ensureJsonDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadJsonDb() {
  if (jsonCache) return jsonCache;
  ensureJsonDir();
  if (!fs.existsSync(DB_PATH)) {
    jsonCache = { licenses: [], logs: [] };
    fs.writeFileSync(DB_PATH, JSON.stringify(jsonCache, null, 2), "utf8");
    return jsonCache;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, "utf8");
    const parsed = JSON.parse(raw);
    jsonCache = {
      licenses: Array.isArray(parsed.licenses) ? parsed.licenses : [],
      logs: Array.isArray(parsed.logs) ? parsed.logs : []
    };
  } catch (err) {
    console.error("Failed to parse db.json, using empty state:", err.message);
    jsonCache = { licenses: [], logs: [] };
  }
  return jsonCache;
}

function persistJsonDb() {
  const snapshot = JSON.stringify(loadJsonDb(), null, 2);
  jsonWriteQueue = jsonWriteQueue
    .then(async () => {
      ensureJsonDir();
      await fs.promises.writeFile(TMP_PATH, snapshot, "utf8");
      await fs.promises.rename(TMP_PATH, DB_PATH);
    })
    .catch((err) => {
      console.error("DB write error:", err);
    });
  return jsonWriteQueue;
}

// ---------- STORE LIFECYCLE ----------

async function initStore() {
  if (initPromise) return initPromise;

  initPromise = (async () => {
    if (mode === "postgres") {
      pool = new Pool(buildPoolConfig(DATABASE_URL, DATABASE_SSL));
      await pool.query(`
        CREATE TABLE IF NOT EXISTS licenses (
          id TEXT PRIMARY KEY,
          key TEXT UNIQUE NOT NULL,
          label TEXT NOT NULL DEFAULT '',
          created_at BIGINT NOT NULL,
          duration_ms BIGINT NOT NULL,
          activation_mode TEXT NOT NULL DEFAULT 'first_use',
          activated_at BIGINT,
          expires_at BIGINT,
          paused BOOLEAN NOT NULL DEFAULT FALSE,
          paused_remaining_ms BIGINT,
          revoked BOOLEAN NOT NULL DEFAULT FALSE,
          max_devices INTEGER NOT NULL DEFAULT 1,
          devices JSONB NOT NULL DEFAULT '[]'::jsonb,
          last_check_at BIGINT,
          total_checks INTEGER NOT NULL DEFAULT 0
        );
      `);
      await pool.query(`
        CREATE TABLE IF NOT EXISTS logs (
          id BIGSERIAL PRIMARY KEY,
          ts BIGINT NOT NULL,
          type TEXT NOT NULL,
          key TEXT NOT NULL DEFAULT '-',
          message TEXT NOT NULL
        );
      `);
      await pool.query(`CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs (ts DESC, id DESC);`);
    } else {
      loadJsonDb();
    }
  })().catch((err) => {
    initPromise = null;
    throw err;
  });

  return initPromise;
}

function getStorageMode() {
  return mode;
}

async function closeStore() {
  if (pool) {
    await pool.end();
    pool = null;
  }
  initPromise = null;
}

// ---------- STORE OPERATIONS ----------

async function listLicensesAndLogs(logLimit = 40) {
  await initStore();
  if (mode === "postgres") {
    const [licRes, logRes] = await Promise.all([
      pool.query(`SELECT ${LICENSE_COLUMNS} FROM licenses ORDER BY created_at DESC`),
      pool.query(`SELECT ts, type, key, message FROM logs ORDER BY ts DESC, id DESC LIMIT $1`, [logLimit])
    ]);
    return {
      licenses: licRes.rows.map(mapRowToLicense),
      logs: logRes.rows.map((r) => ({
        ts: Number(r.ts),
        type: r.type,
        key: r.key,
        message: r.message
      }))
    };
  }

  const db = loadJsonDb();
  return {
    licenses: db.licenses,
    logs: db.logs.slice(0, logLimit)
  };
}

async function findLicenseByKey(key) {
  await initStore();
  if (mode === "postgres") {
    const res = await pool.query(`SELECT ${LICENSE_COLUMNS} FROM licenses WHERE key = $1 LIMIT 1`, [key]);
    return mapRowToLicense(res.rows[0]);
  }
  const db = loadJsonDb();
  return db.licenses.find((item) => item.key === key) || null;
}

async function findLicenseById(id) {
  await initStore();
  if (mode === "postgres") {
    const res = await pool.query(`SELECT ${LICENSE_COLUMNS} FROM licenses WHERE id = $1 LIMIT 1`, [id]);
    return mapRowToLicense(res.rows[0]);
  }
  const db = loadJsonDb();
  return db.licenses.find((item) => item.id === id) || null;
}

async function getAllKeys() {
  await initStore();
  if (mode === "postgres") {
    const res = await pool.query("SELECT key FROM licenses");
    return new Set(res.rows.map((r) => r.key));
  }
  const db = loadJsonDb();
  return new Set(db.licenses.map((l) => l.key));
}

async function insertLicenses(licenses) {
  if (!licenses || licenses.length === 0) return;
  await initStore();
  if (mode === "postgres") {
    const values = [];
    const placeholders = [];
    const colsPerRow = 15;

    licenses.forEach((lic, idx) => {
      const base = idx * colsPerRow;
      const rowPlaceholders = [];
      for (let c = 1; c <= colsPerRow; c++) {
        rowPlaceholders.push(c === 13 ? `$${base + c}::jsonb` : `$${base + c}`);
      }
      placeholders.push(`(${rowPlaceholders.join(", ")})`);
      values.push(...licenseToParams(lic));
    });

    await pool.query(
      `INSERT INTO licenses (${LICENSE_COLUMNS}) VALUES ${placeholders.join(", ")}`,
      values
    );
    return;
  }

  const db = loadJsonDb();
  for (let i = licenses.length - 1; i >= 0; i--) {
    db.licenses.unshift(licenses[i]);
  }
  await persistJsonDb();
}

async function saveLicense(lic) {
  await initStore();
  if (mode === "postgres") {
    await pool.query(
      `UPDATE licenses SET
        key = $2,
        label = $3,
        created_at = $4,
        duration_ms = $5,
        activation_mode = $6,
        activated_at = $7,
        expires_at = $8,
        paused = $9,
        paused_remaining_ms = $10,
        revoked = $11,
        max_devices = $12,
        devices = $13::jsonb,
        last_check_at = $14,
        total_checks = $15
      WHERE id = $1`,
      licenseToParams(lic)
    );
    return;
  }

  await persistJsonDb();
}

async function deleteLicenseById(id) {
  await initStore();
  if (mode === "postgres") {
    const res = await pool.query(
      `DELETE FROM licenses WHERE id = $1 RETURNING ${LICENSE_COLUMNS}`,
      [id]
    );
    return mapRowToLicense(res.rows[0]);
  }

  const db = loadJsonDb();
  const idx = db.licenses.findIndex((l) => l.id === id);
  if (idx === -1) return null;
  const [removed] = db.licenses.splice(idx, 1);
  await persistJsonDb();
  return removed;
}

async function addLog(type, key, message) {
  await initStore();
  const ts = Date.now();
  const cleanKey = key || "-";

  if (mode === "postgres") {
    await pool.query(
      "INSERT INTO logs (ts, type, key, message) VALUES ($1, $2, $3, $4)",
      [ts, type, cleanKey, message]
    );
    await pool.query(
      `DELETE FROM logs WHERE id IN (
        SELECT id FROM logs ORDER BY ts DESC, id DESC OFFSET $1
      )`,
      [MAX_LOGS]
    );
    return;
  }

  const db = loadJsonDb();
  db.logs.unshift({ ts, type, key: cleanKey, message });
  if (db.logs.length > MAX_LOGS) {
    db.logs.length = MAX_LOGS;
  }
  await persistJsonDb();
}

module.exports = {
  initStore,
  getStorageMode,
  closeStore,
  listLicensesAndLogs,
  findLicenseByKey,
  findLicenseById,
  getAllKeys,
  insertLicenses,
  saveLicense,
  deleteLicenseById,
  addLog,
  DB_PATH
};
