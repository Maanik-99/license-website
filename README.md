# Dave License Control — Online Website & API

A Node.js + Express online license key server and admin dashboard for **Dave Paypal Sender**.

## Features
- **Daily & Custom Timed Keys:** Create keys for 1 hour, 12 hours, 1 day (24h), 3 days, 7 days, 30 days, or any custom Days/Hours/Minutes.
- **Timer Mode:** Start countdown on **First Login** (recommended for daily keys) or **Immediately on Create**.
- **Full Time Control After Creation:**
  - Quick buttons (`-1h`, `+1h`, `+6h`, `+1d`)
  - Custom `Add / Subtract` time, `Set Exact Remaining Time`, or `Pick Expiry Date & Time`
  - **Pause / Resume** (freezes remaining time and immediately locks the extension)
  - **Revoke / Enable** and **Reset Device** lock
- **Device Binding:** Locks each key to 1 browser/device by default (configurable to 2, 5, or Unlimited).

## Run Locally
```bash
cd license-website
npm install
npm start
```
Open `http://localhost:3000` in your browser.
Default password: `daveadmin123` (change it via `.env`).

## Deploy Online (Render / Railway / VPS)
1. Upload/push the `license-website` folder to GitHub or your server.
2. Create a new **Web Service** (Render / Railway):
   - **Root Directory:** `license-website` (if inside the repo)
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
3. Set Environment Variables:
   - `ADMIN_PASSWORD` = your strong admin password
   - `TOKEN_SECRET` = a long random secret string
   - `DATABASE_URL` = your free PostgreSQL URL (e.g. **Supabase Session Pooler** URI or **Neon** connection string — tables are created automatically on first start!)
   - `DATA_DIR` = `/var/data` *(only needed if you omit `DATABASE_URL` and use a paid Render Persistent Disk)*
4. Copy your live HTTPS URL (e.g. `https://your-license-panel.onrender.com`).
5. Open `../background.js` line 2 and set:
   ```js
   const LICENSE_API_URL = "https://your-license-panel.onrender.com";
   ```
6. Reload the extension in `chrome://extensions`.
