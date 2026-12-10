const fs = require("fs");
const path = require("path");
const { DATA_DIR } = require("./config");

const DB_PATH = path.join(DATA_DIR, "db.json");
const TMP_PATH = path.join(DATA_DIR, "db.json.tmp");

const DEFAULT_DB = {
  licenses: [],
  logs: []
};

let cache = null;
let writeQueue = Promise.resolve();

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadDb() {
  if (cache) return cache;
  ensureDir();
  if (!fs.existsSync(DB_PATH)) {
    cache = { licenses: [], logs: [] };
    fs.writeFileSync(DB_PATH, JSON.stringify(cache, null, 2), "utf8");
    return cache;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, "utf8");
    const parsed = JSON.parse(raw);
    cache = {
      licenses: Array.isArray(parsed.licenses) ? parsed.licenses : [],
      logs: Array.isArray(parsed.logs) ? parsed.logs : []
    };
  } catch (err) {
    console.error("Failed to parse db.json, using empty state:", err.message);
    cache = { ...DEFAULT_DB, licenses: [], logs: [] };
  }
  return cache;
}

function persistDb() {
  const snapshot = JSON.stringify(loadDb(), null, 2);
  writeQueue = writeQueue.then(async () => {
    ensureDir();
    await fs.promises.writeFile(TMP_PATH, snapshot, "utf8");
    await fs.promises.rename(TMP_PATH, DB_PATH);
  }).catch((err) => {
    console.error("DB write error:", err);
  });
  return writeQueue;
}

function addLog(type, key, message) {
  const db = loadDb();
  db.logs.unshift({
    ts: Date.now(),
    type,
    key: key || "-",
    message
  });
  if (db.logs.length > 150) {
    db.logs.length = 150;
  }
}

module.exports = {
  loadDb,
  persistDb,
  addLog,
  DB_PATH
};
