# ASIAN BISTRO V4.8.1 — Mac quick start

## 1. Purane project ko delete mat karo jab tak new version test nahi ho jata

VS Code / Terminal mein running server ko Control+C se stop karo. Agar existing project Downloads mein `asian-bistro-v4` hai, Mac Terminal mein:

```sh
cd ~/Downloads
mv asian-bistro-v4 "asian-bistro-v4-old-$(date +%Y%m%d-%H%M%S)"
```

Agar folder ka naam ya location alag hai to command accordingly change karo. Old folder private backup hai. ZIP ko Downloads mein extract karo; new folder `asian-bistro-v4` milega. Purane code se kuch merge nahi karna.

## 2. Fresh start ya old data preserve (choose one)

Fresh start: directly next step. 107 menu items, 20 tables, empty order and payment history. No test payments.

Old history preserve: BEFORE first start, old stopped project's complete `data` folder new project mein copy/merge karo (SQLite, WAL/SHM, photos, seed JSON). Agar old `.env` mein external DATA_DIR configured tha, us actual folder ko copy karo. Example:

```sh
ditto ~/Downloads/NAME-OF-OLD-BACKUP/data ~/Downloads/asian-bistro-v4/data
```

Replace `NAME-OF-OLD-BACKUP` with actual old folder name. Keep old private backup. Do not copy old `server.js`, public code, or `.env`; set fresh credentials. Old UPI settings are retained only when old database is migrated. Legacy devices need new approval.

## 3. Install

```sh
cd ~/Downloads/asian-bistro-v4
node -v
npm ci
npm run setup:secure
```

Node 22.13 or newer required; use a supported patched LTS. Internet required for optional web-push. Password at least 12 characters; enter it twice. Setup will display a private authenticator key: add a time-based account in your authenticator app, then enter the current 6-digit code. Do not share the key. Setup creates `.env` and refuses to overwrite an existing one. Password typing is hidden. Save password and key securely.

## 4. Test and run

```sh
npm run check
npm test
npm run test:security
npm run test:stability
npm start
```

Local URLs:
- Admin: http://localhost:3001/admin.html
- Customer: http://localhost:3001/
- Table 1: http://localhost:3001/?table=1

Sign in with your new password and current authenticator code. Fresh install: configure real UPI ID in Payment settings only after verification. Test a table request, order, counter payment, menu edit, date-wise Bills Excel, and saved sound preference. For a trusted private Wi-Fi mobile test, see README. Default host is loopback only.

## 5. Backup and public deployment

Automatic local backups enabled. Read README for backup/restore, secure HTTPS and deployment, mobile push, and optional limited GST invoices. Production requires configured MFA, hash, HTTPS and an exact host/origin. GST disabled by default; verify applicable rate and invoicing with your accountant first. Real bank confirmation is manual. No paid service or domain is provisioned by this package.

Do not delete your old database backup until you confirm all needed records are present. Keep at least one private independent backup. The new folder alone is sufficient to run this app after installation. Do not publish private credentials, live database or backups.
