const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadEnvFile(path.join(__dirname, "..", ".env"));

const PORT = parseInt(process.env.PORT, 10) || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "daveadmin123";
const DATA_DIR = path.resolve(__dirname, "..", process.env.DATA_DIR || "./data");
const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const DATABASE_SSL = (process.env.DATABASE_SSL || "").trim().toLowerCase();
const TOKEN_SECRET =
  process.env.TOKEN_SECRET ||
  crypto.createHash("sha256").update(`dave-license:${ADMIN_PASSWORD}:${DATA_DIR}`).digest("hex");

module.exports = {
  PORT,
  ADMIN_PASSWORD,
  DATA_DIR,
  DATABASE_URL,
  DATABASE_SSL,
  TOKEN_SECRET,
  IS_DEFAULT_PASSWORD: !process.env.ADMIN_PASSWORD
};
