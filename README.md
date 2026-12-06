# ASIAN BISTRO V4.8.1 — Complete standalone package

This release reconstructs the missing V4.8 server by integrating the uploaded hardened backend with the V4.8 frontend, database and security modules. It contains a full app, not an incremental patch. Single restaurant, one Node process, SQLite. Use a supported patched Node LTS (minimum 22.13). See `START-HERE.md` for the Mac installation steps.

## Fresh install or existing data migration

- Stop any previous Node server and retain a private, complete backup of the old project. Extract this ZIP to a separate folder. No old application files are required.
- The default `data/restaurant.json` contains the supplied Asian Bistro menu (107 dishes, 20 tables). `data/orders.json` is empty. SQLite and photo directory are created on first start; no real credentials, previous database, live payment records or node_modules are distributed.
- To preserve previous history and custom menu/settings/photos, copy the complete stopped old `data/` folder (including SQLite/WAL/SHM files and photos) into the new folder BEFORE first start. If you configured `DATA_DIR`, copy that directory instead. Keep the original backup. Legacy raw authentication tokens are invalidated on startup. Old devices must be reapproved; restart with no guests dining. Do not copy old source files or overwrite the new code.
- In the new folder run `npm ci`, `npm run setup:secure`, `npm run check`, `npm test`, `npm run test:security`, `npm run test:stability`, then `npm start`. The setup asks for a new strong password and verifies a time-based authenticator code before creating a private `.env`. Use the current code from your own authenticator at login. No default password. Do not share `.env` or setup key.
- Open `http://localhost:3001/admin.html`, `http://localhost:3001/?table=1`. Optional mobile LAN test: set `HOST=0.0.0.0` in `.env` while using only a trusted private Wi-Fi; use the Mac LAN IP. Do not expose plain HTTP to the public.
- `web-push` is an optional dependency; install with internet, check `npm ls web-push` and configure a real VAPID subject and supported HTTPS device. All core features work without it. Do not use public GitHub to share private restaurant data, uploads or `.env`.

## Enable 2FA and secrets in an existing .env

If `.env` already exists, keep all existing `DATA_DIR`, port, UPI-related configurations, etc. Generate a fresh password hash if needed: `npm run hash-password`. Copy the printed `ADMIN_PASSWORD_HASH='...'` line into `.env`, replacing the previous value, and remove plaintext `ADMIN_PASSWORD`. Node 22.16 uses Scrypt; supported newer runtimes can use Argon2id. If moving to a runtime without Argon2 support, generate a compatible hash before migration.

Generate a strong random session secret locally: `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`. Put it in `SESSION_SECRET` (keep a stable value across restarts). Run `npm run hash-password -- --totp`, add the Base32 key as a time-based account in a compatible authenticator, and set `ADMIN_TOTP_SECRET` in `.env`. Set `REQUIRE_MFA=true`. Store the key securely offline for recovery. Restart, log in using password plus current authenticator code. Do not share or screenshot the key; `chmod 600 .env`. If locked out, stop the server and reset the TOTP secret using authorised local server access. Production configuration requires MFA, a configured hash and HTTPS; never use demo credentials. Test login before allowing customer access.

## HTTPS public deployment template

Actual domain, DNS, host and certificates are not included. For a new config: `npm run setup:secure -- --production your.actual.domain` (replace with your real domain). For existing `.env`, merge these values:

```dotenv
NODE_ENV=production
HOST=127.0.0.1
PORT=3001
TRUST_PROXY=1
REQUIRE_HTTPS=true
REQUIRE_MFA=true
ALLOWED_HOSTS=your.actual.domain
ALLOWED_ORIGINS=https://your.actual.domain
ENABLE_HSTS=true
```

Set a real `ADMIN_PASSWORD_HASH`, `ADMIN_TOTP_SECRET`, `SESSION_SECRET`, `VAPID_SUBJECT=mailto:your-real-email`, persistent `DATA_DIR` and private `BACKUP_DIR`. Use `Caddyfile.example` as a starting point; replace the domain, configure DNS, install/run Caddy (one trusted reverse proxy) and expose ports 80/443 only. Node listens on loopback. Never allow public access to the Node port or trust forwarding headers from arbitrary clients. This template assumes exactly one proxy; adapt only after reviewing your hosting topology. HTTPS mode rejects direct HTTP except the minimal health endpoint; secure cookies/HSTS activate through the trusted proxy. Enable service supervision and monitor logs. Verify certificate, routing, correct proxy IP handling, HTTPS-only cookies, 2FA, payment reconciliation and backup on the actual host before going live. Production mode now refuses startup if HTTPS is disabled. Simulated forwarded-HTTPS and HSTS requests passed; no real DNS/certificate deployment was performed.

## Stability changes

- Public menu polls every 15–18 seconds, approval and active bill checks every 3 seconds. Menu changes therefore may take up to ~18 seconds to reach the customer; stale prices are still rejected on the server. Menu 429 responses back off using Retry-After. Network ceilings are configurable and per authenticated guest limits apply to orders/bill actions. Pending polling uses a hashed join cookie rather than a single IP quota and avoids unnecessary database writes. Join requests reuse a still-valid same-browser request; per-table pending caps remain. A malicious source can still saturate network-level limits; rate limiting is not full DDoS protection.
- Startup removes legacy raw guest/session/code/join/device credentials; guest auth accepts hashed credentials only. Old raw-token copies in pre-upgrade backups may remain; keep backups private. Raw legacy devices need staff reapproval.
- Pending staff approval survives refresh; if metadata is lost, frontend attempts recovery using HttpOnly join cookie. Existing approval TTL remains 5 minutes.
- Node 22 Scrypt fallback accepted by security test and password verification; Argon2id supported on runtimes providing native crypto implementation.
- Device approval, permanent QR, UPI manual verification, daily Bills Excel, saved sound preference, existing theme and photo management preserved. Sound still requires browser audio permission. UPI confirmation must match a unique real received payment; do not mark paid based on a popup or sound alone.

## Automatic backup and recovery

Default: startup if snapshot is due, then check hourly; snapshot at least every 24 hours **while the process runs**, retain last 14 snapshots. Adjust `BACKUP_INTERVAL_HOURS`, `BACKUP_KEEP`, `BACKUP_DIR`; default folder `backups/`, outside `data/`. Snapshot is SQLite `VACUUM INTO` (committed WAL included) with quick integrity check, seed JSON, uploaded JPEGs. Local same-disk backup is not disaster recovery. Replicate encrypted snapshots to an independent private destination, monitor `[BACKUP] FAILED` logs and test restoring regularly. Backups contain customer/order information and credentials such as VAPID keys; never publish them. Snapshot and photo copies are synchronous and can briefly block the app; measure with large datasets.

Manual backup (server stopped): `npm run backup`.

Restore (server **must be stopped**, verify snapshot and use test instance first):
```sh
npm run restore -- /absolute/path/to/backups/snapshot-... --server-stopped
```
It integrity-checks the snapshot, preserves the current data directory as `.before-restore-<timestamp>`, restores records and photos, revokes admin/guest credentials and clears push subscriptions (staff reapprove and re-enrol). A restore may omit orders/payments made after the snapshot; reconcile bank payments and invoice numbers with later records before reopening. Restore does not restore `.env`; preserve separate encrypted configuration backup. Manually reconcile invoice sequence with accountant before issuing additional invoices after restoring an older snapshot. No remote backup service is configured.

## Optional GST invoice support (limited B2C, same-state, single-rate)

Disabled by default (`GST_ENABLED=false`). Enable ONLY if a qualified adviser verifies registration, applicability and current rate for the restaurant, and confirms that your menu prices are already tax-inclusive and all relevant items are eligible for one restaurant-service rate. Example fields to set with REAL values:

```dotenv
GST_ENABLED=true
GSTIN=your_actual_GSTIN
GST_LEGAL_NAME="Registered supplier name"
GST_ADDRESS="Registered address"
GST_STATE="State name and code"
GST_SAC=996331
GST_RATE=5
```

Check SAC and rate; 5% generally applies to eligible restaurant service outside specified premises subject to conditions, 18% for applicable specified premises. The code only accepts 5 or 18, validates format, not GST registration validity. Never collect GST if not authorised. Do not enable for composition scheme, mixed-rate goods, inter-state supplies, or e-invoicing-required scenarios without an appropriate separate invoicing process. CBIC sources: https://cbic-gst.gov.in/gst-invoice-rules.html and https://cbic-gst.gov.in/hindi/gst-goods-services-rates.html .

No menu price/payment amount increase. E.g. ₹105 at inclusive 5% = ₹100 taxable + ₹2.50 CGST + ₹2.50 SGST. Rate/supplier details frozen on new bill requests; verified payments get unique financial-year serial and tax breakdown. Admin chooses eligible unregistered local consumer invoice or separately issue manual invoice. Bills >= ₹50,000 always require separate invoice (recipient details not collected). For business/GSTIN invoices, customer-requested details, credit notes, exempt/composition bills, other rates, mixed/interstate supply, e-invoicing, filing or external invoice reconciliation, use an appropriate accounting system. Signature/authorised representative field provided for print. Receipt/invoice print and tax columns in daily Excel are provided. Existing paid or already-requested pre-upgrade bills are not retroactively invoiced. GST invoice timing/numbering and compliance must be confirmed with accountant before enabling. Reserve the ABxx- sequence exclusively for this installation. Do not reset invoice counters. This is not a complete GST accounting or e-invoicing system.

## Tests and known limits

Use a stopped, separate test copy with seed `data/restaurant.json`, `data/orders.json` and optionally copied database. Tests use temporary isolated data, synthetic order fixtures, and ignore `.env`; no live database is required. The separately uploaded database was also tested on a private temporary copy.

```sh
npm run check
npm test
npm run test:security
npm run test:stability
```

Verified on Node 22.16.0 for this full release: all four commands passed; 25 simulated same-IP clients, 400 menu reads, 200 pending polls, 52 orders; per-device limit; pending refresh client startup simulation; GST calculations and manual invoice bypass; backup/restore and photo recovery; migration of a separate copy of uploaded DB preserved all 18 orders, 15 payments, 22 sessions and 107 menu items. Live UI, Excel opening in Microsoft Excel, sound playback, real mobile push, actual UPI credit, public HTTPS and sustained/high-scale load still need host/device tests. Optional web-push dependency could not be installed from the offline npm cache in this environment; real delivery and live dependency vulnerability audit not tested. Single state JSON/SQLite architecture remains; do not run multiple Node instances against this data. No staff roles, kitchen dashboard, analytics or multi-tenant SaaS were added. Use real licensed restaurant photos before launch.

QR generator is vendored from Kazuhiko Arase (MIT, see vendor/QR-LICENSE). `web-push` is optional npm dependency; see installed package license. Sample CDN food images are illustrative, not actual dishes.
