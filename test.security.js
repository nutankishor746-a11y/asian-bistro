'use strict';
// Tests deliberately ignore operator credentials and .env. Use isolated fixtures.
for (const k of Object.keys(process.env)) if (/^(ADMIN_|GST_|RATE_|REQUIRE_|ALLOWED_|BACKUP_|SESSION_SECRET$|TRUST_PROXY$|DATA_DIR$|NODE_ENV$|HOST$|PORT$|VAPID_SUBJECT$|ENABLE_HSTS$|GUEST_|ADMIN_)/.test(k)) delete process.env[k];
process.env.AB_SKIP_ENV_FILE='true';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const { spawn, spawnSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { hashPassword } = require('./lib/auth');

const ADMIN_PASS = 'VeryStrongTestPassphrase!2026';
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP'; // standard Base32 test secret
const SESSION_SECRET = crypto.randomBytes(32).toString('hex');

function makeTempData() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bistro-v4-sec-'));
    for (const f of ['restaurant.json', 'orders.json']) {
        fs.copyFileSync(path.join(__dirname, f === 'orders.json' ? 'test-fixtures' : 'data', f), path.join(dir, f));
    }
    return dir;
}

function generateTotp(secretBase32, nowMs = Date.now()) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = secretBase32.toUpperCase().replace(/[\s=-]+/g, '');
    let bits = 0;
    let value = 0;
    const bytes = [];
    for (const ch of clean) {
        value = (value << 5) | alphabet.indexOf(ch);
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }
    const step = Math.floor(nowMs / 30000);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const hmac = crypto.createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code = ((hmac[offset] & 0x7f) << 24)
        | ((hmac[offset + 1] & 0xff) << 16)
        | ((hmac[offset + 2] & 0xff) << 8)
        | (hmac[offset + 3] & 0xff);
    return String(code % 1000000).padStart(6, '0');
}

let tableKeys = {};
class Client {
    constructor(baseUrl) {
        this.baseUrl = baseUrl;
        this.cookies = new Map();
        this.rawSetCookies = [];
        this.csrf = '';
    }

    captureCookies(headers) {
        const list = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
        this.rawSetCookies = list;
        for (const sc of list) {
            const first = sc.split(';')[0];
            const eq = first.indexOf('=');
            if (eq <= 0) continue;
            const name = first.slice(0, eq).trim();
            const val = first.slice(eq + 1).trim();
            if (!val || /Max-Age=0/i.test(sc)) this.cookies.delete(name);
            else this.cookies.set(name, val);
        }
    }

    cookieHeader() {
        return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }

    async req(url, { method = 'GET', body = undefined, headers = {}, omitCsrf = false } = {}) {
        if (['/api/join','/api/orders'].includes(url) && body && typeof body==='object' && tableKeys[body.table] && !Object.hasOwn(body,'qrKey')) body={...body,qrKey:tableKeys[body.table]};
        const h = { ...headers };
        if (body !== undefined && !h['Content-Type']) h['Content-Type'] = 'application/json';
        if (!h['Content-Type'] && method !== 'GET') h['Content-Type'] = 'application/json';
        const c = this.cookieHeader();
        if (c && !h.Cookie) h.Cookie = c;
        if (method !== 'GET' && this.csrf && !omitCsrf && !h['X-CSRF-Token']) {
            h['X-CSRF-Token'] = this.csrf;
        }
        const rawBody = body === undefined
            ? (method !== 'GET' ? '{}' : undefined)
            : (typeof body === 'string' ? body : JSON.stringify(body));

        const r = await fetch(this.baseUrl + url, { method, headers: h, body: rawBody });
        this.captureCookies(r.headers);
        const text = await r.text();
        const ct = r.headers.get('content-type') || '';
        const data = ct.includes('json') ? JSON.parse(text) : text;
        if (data && typeof data === 'object' && typeof data.csrfToken === 'string') {
            this.csrf = data.csrfToken;
        }
        return { status: r.status, headers: r.headers, data, raw: text };
    }
}

async function startServer(port, dir, extraEnv = {}) {
    const base = `http://127.0.0.1:${port}`;
    const child = spawn(process.execPath, ['server.js'], {
        cwd: __dirname,
        env: {
            ...process.env,
            NODE_ENV: 'development',
            HOST: '127.0.0.1',
            BACKUP_ENABLED: 'false',
            PORT: String(port),
            DATA_DIR: dir,
            ADMIN_PASSWORD_HASH: hashPassword(ADMIN_PASS),
            SESSION_SECRET,
            TRUST_PROXY: '1',
            ALLOWED_ORIGINS: base,
            ENABLE_HSTS: 'true',
            ...extraEnv
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', d => { stderr += d.toString(); });
    for (let i = 0; i < 80; i++) {
        if (child.exitCode !== null) throw new Error(`Server exited early (${child.exitCode}): ${stderr}`);
        try {
            const r = await fetch(`${base}/api/health`);
            if (r.ok) return { child, base };
        } catch {}
        await new Promise(r => setTimeout(r, 80));
    }
    throw new Error('Server startup timed out: ' + stderr);
}

async function stopServer(child) {
    if (!child || child.exitCode !== null) return;
    await new Promise(resolve => {
        child.once('exit', resolve);
        child.kill();
    });
}

(async () => {
    const dirs = [];
    const servers = [];
    try {
        // 1. Startup validation checks (refuse missing/weak secrets)
        const dir1 = makeTempData();
        dirs.push(dir1);

        const noCreds = spawnSync(process.execPath, ['server.js'], {
            cwd: __dirname,
            env: { PATH: process.env.PATH, AB_SKIP_ENV_FILE: 'true', DATA_DIR: dir1, PORT: '19235' },
            encoding: 'utf8'
        });
        assert.notEqual(noCreds.status, 0, 'Must refuse to start without admin credentials');
        assert(noCreds.stderr.includes('Missing admin credentials'));

        for (const weak of ['kishor123', 'local-demo-change-me', '123456789012', 'aaaaaaaaaaaa']) {
            const res = spawnSync(process.execPath, ['server.js'], {
                cwd: __dirname,
                env: { PATH: process.env.PATH, AB_SKIP_ENV_FILE: 'true', DATA_DIR: dir1, PORT: '19235', ADMIN_PASSWORD: weak },
                encoding: 'utf8'
            });
            assert.notEqual(res.status, 0, `Must reject weak password: ${weak}`);
        }

        const noProdSecret = spawnSync(process.execPath, ['server.js'], {
            cwd: __dirname,
            env: { PATH: process.env.PATH, AB_SKIP_ENV_FILE: 'true', NODE_ENV: 'production',
            BACKUP_ENABLED: 'false', DATA_DIR: dir1, PORT: '19235', ADMIN_PASSWORD_HASH: hashPassword(ADMIN_PASS) },
            encoding: 'utf8'
        });
        assert.notEqual(noProdSecret.status, 0, 'Must require SESSION_SECRET in production');

        // 2. Start hardened server with simulated proxy headers (with TOTP MFA enabled)
        const dir2 = makeTempData();
        dirs.push(dir2);
        const s1 = await startServer(19232, dir2, {
            ADMIN_TOTP_SECRET: TOTP_SECRET,
            RATE_LOGIN_MAX: '4'
        });
        servers.push(s1.child);

        const admin = new Client(s1.base);
        const guest = new Client(s1.base);
        const guestOther = new Client(s1.base);

        // Security headers on HTML, API, SVG
        const htmlRes = await admin.req('/');
        assert.equal(htmlRes.status, 200);
        assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
        assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
        assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');
        assert(htmlRes.headers.get('content-security-policy').includes("script-src 'self'"));
        assert(!htmlRes.headers.get('content-security-policy').includes("'unsafe-inline'"));
        assert.equal(htmlRes.headers.get('strict-transport-security'), null, 'No HSTS on plain HTTP');

        const httpsProxyRes = await admin.req('/api/health', {
            headers: { 'X-Forwarded-Proto': 'https' }
        });
        assert.equal(httpsProxyRes.status, 200);
        assert.equal(httpsProxyRes.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
        assert.equal(httpsProxyRes.data.push, undefined, 'Public health endpoint should not disclose push config');

        // Exposed files & path traversal blocked
        for (const badPath of ['/.DS_Store', '/.env', '/.env.example', '/server.js', '/package.json', '/data/v4.sqlite', '/api/qr?text=evil']) {
            const r = await admin.req(badPath);
            assert.equal(r.status, 404, `Expected 404 for ${badPath}, got ${r.status}`);
        }
        for (const traversal of ['/..%2fserver.js', '/%2e%2e/server.js', '/api/photo/../../server.js', '/test\\path']) {
            const r = await admin.req(traversal);
            assert([400, 404].includes(r.status), `Expected 400/404 for ${traversal}, got ${r.status}`);
        }

        // MFA enforcement + replay prevention + HttpOnly/Strict/Secure cookies
        const step1 = await admin.req('/api/admin/login', {
            method: 'POST',
            body: { password: ADMIN_PASS }
        });
        assert.equal(step1.status, 401);
        assert.equal(step1.data.mfaRequired, true);

        const badTotp = await admin.req('/api/admin/login', {
            method: 'POST',
            body: { password: ADMIN_PASS, totp: '000000' }
        });
        assert.equal(badTotp.status, 401);

        const validCode = generateTotp(TOTP_SECRET);
        const loginOk = await admin.req('/api/admin/login', {
            method: 'POST',
            headers: { 'X-Forwarded-Proto': 'https' },
            body: { password: ADMIN_PASS, totp: validCode }
        });
        assert.equal(loginOk.status, 200);
        assert.equal(loginOk.data.token, undefined, 'Session token must not be returned in JSON body');
        const setCookieStr = admin.rawSetCookies.join('; ');
        assert(setCookieStr.includes('HttpOnly'));
        assert(setCookieStr.includes('SameSite=Strict'));
        assert(setCookieStr.includes('Secure'));
        const firstSessionCookie = admin.cookies.get('ab_admin_session');
        assert(firstSessionCookie);

        // Session regeneration: logging in again invalidates previous cookie
        // Wait until next TOTP step or test replay rejection first
        const replayTotp = await admin.req('/api/admin/login', {
            method: 'POST',
            body: { password: ADMIN_PASS, totp: validCode }
        });
        assert.equal(replayTotp.status, 401, 'Reused TOTP code must be rejected');

        // CSRF enforcement on admin mutations
        const noCsrf = await admin.req('/api/admin/session', {
            method: 'POST',
            body: { table: '1' },
            omitCsrf: true
        });
        assert.equal(noCsrf.status, 403);

        const badCsrf = await admin.req('/api/admin/session', {
            method: 'POST',
            body: { table: '1' },
            headers: { 'X-CSRF-Token': 'forged-token' }
        });
        assert.equal(badCsrf.status, 403);

        // Content-Type & Origin / CORS enforcement
        const textPlain = await admin.req('/api/admin/session', {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain' },
            body: '{"table":"1"}'
        });
        assert.equal(textPlain.status, 415);

        const evilOrigin = await admin.req('/api/admin/session', {
            method: 'POST',
            headers: { Origin: 'https://evil.example' },
            body: { table: '1' }
        });
        assert.equal(evilOrigin.status, 403);

        const evilCorsPreflight = await admin.req('/api/menu', {
            method: 'OPTIONS',
            headers: { Origin: 'https://evil.example' }
        });
        assert.equal(evilCorsPreflight.status, 403);
        assert.notEqual(evilCorsPreflight.headers.get('access-control-allow-origin'), '*');

        // Prototype pollution, unexpected fields, type confusion, and body limits
        const protoPayload = await admin.req('/api/admin/session', {
            method: 'POST',
            body: '{"table":"1","__proto__":{"polluted":true}}'
        });
        assert.equal(protoPayload.status, 400);

        const unexpectedField = await admin.req('/api/admin/session', {
            method: 'POST',
            body: { table: '1', admin: true }
        });
        assert.equal(unexpectedField.status, 400);

        const oversizedBody = await admin.req('/api/admin/session', {
            method: 'POST',
            body: { table: 'a'.repeat(20000) }
        });
        assert.equal(oversizedBody.status, 413);

        // Upload & SSRF / malicious URL defenses on dish & push
        const menuRes = await admin.req('/api/menu');
        const dish = menuRes.data.items[0];
        const fakeJpeg = await admin.req('/api/admin/dish', {
            method: 'PUT',
            body: {
                item: {
                    id: dish.id,
                    name: dish.name,
                    category: dish.category,
                    price: dish.price,
                    available: true,
                    image: 'data:image/jpeg;base64,' + Buffer.from('<svg onload=alert(1)>').toString('base64'),
                    demo: false
                }
            }
        });
        assert.equal(fakeJpeg.status, 400);

        const ssrfImg = await admin.req('/api/admin/dish', {
            method: 'PUT',
            body: {
                item: {
                    id: dish.id,
                    name: dish.name,
                    category: dish.category,
                    price: dish.price,
                    available: true,
                    image: 'https://127.0.0.1/secret.jpg',
                    demo: false
                }
            }
        });
        assert.equal(ssrfImg.status, 400);

        const ssrfPush = await admin.req('/api/admin/push', {
            method: 'POST',
            body: {
                subscription: {
                    endpoint: 'https://169.254.169.254/latest/meta-data/',
                    keys: { p256dh: 'AAAAAAAAAAAAAAAAAAAAAA', auth: 'BBBBBBBBBBBBBBBB' }
                }
            }
        });
        assert.equal(ssrfPush.status, 400);

        // Location verification, retired approval API, and guest security.
        tableKeys=(await admin.req('/api/admin/table-keys')).data.keys;
        const configured=await admin.req('/api/admin/geofence',{method:'PUT',body:{latitude:23.25,longitude:77.4,radius:50,maxAccuracy:25}});assert.equal(configured.status,200);
        const jr=await guest.req('/api/join/request',{method:'POST',body:{table:'1'}});assert.equal(jr.status,410);
        const redeem1=await guest.req('/api/join',{method:'POST',body:{table:'1',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}}});assert.equal(redeem1.status,200);
        assert.equal((await guest.req('/api/join/status',{method:'POST',body:{table:'1'}})).status,410);

        // Price manipulation rejected
        const tamperedPrice = await guest.req('/api/orders', {
            method: 'POST',
            body: { table: '1', location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}, requestId: 'sec-price-tamper-1', items: [{ id: dish.id, price: 0.01, qty: 1 }] }
        });
        assert.equal(tamperedPrice.status, 400);

        // Type confusion on cart items rejected cleanly with 400 (never 500)
        const typeConfusion = await guest.req('/api/orders', {
            method: 'POST',
            body: { table: '1', location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}, requestId: 'sec-type-conf-1', items: [null] }
        });
        assert.equal(typeConfusion.status, 400);

        // Customer CSRF protection
        const guestNoCsrf = await guest.req('/api/orders', {
            method: 'POST',
            omitCsrf: true,
            body: { table: '1', location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}, requestId: 'sec-nocsrf-1', items: [{ id: dish.id, price: dish.price, qty: 1 }] }
        });
        assert.equal(guestNoCsrf.status, 403);

        // Cross-table IDOR blocked
        await guestOther.req('/api/join', { method: 'POST', body: { table: 'Takeaway',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()} } });
        const crossTableBill = await guest.req('/api/bill?table=Takeaway');
        assert.equal(crossTableBill.status, 401);
        const crossTableOrder = await guest.req('/api/orders', {
            method: 'POST',
            body: { table: 'Takeaway', requestId: 'sec-idor-1', items: [{ id: dish.id, price: dish.price, qty: 1 }] }
        });
        assert.equal(crossTableOrder.status, 401);

        // Place valid order, complete, pay, verify closed-session immutability & expiry
        const ord = await guest.req('/api/orders', {
            method: 'POST',
            body: { table: '1', location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}, requestId: 'sec-valid-ord-1', customer: '=HYPERLINK("http://evil","x")', notes: 'normal', items: [{ id: dish.id, price: dish.price, qty: 1 }] }
        });
        assert.equal(ord.status, 201);
        await admin.req(`/api/admin/orders/${ord.data.id}`, { method: 'PATCH', body: { status: 'Completed' } });
        const billReq = await guest.req('/api/bill/request', { method: 'POST', body: { table: '1', method: 'Counter' } });
        assert.equal(billReq.status, 200);
        await admin.req('/api/admin/payment', { method: 'POST', body: { id: billReq.data.payment.id, action: 'confirm' } });

        // Closed order cannot be mutated
        const mutateClosedOrder = await admin.req(`/api/admin/orders/${ord.data.id}`, {
            method: 'PATCH',
            body: { status: 'New' }
        });
        assert.equal(mutateClosedOrder.status, 409);

        // Close empty Takeaway -> immediately returns 410 on /api/bill
        const tk = new Client(s1.base);
        await tk.req('/api/join', { method: 'POST', body: { table: 'Takeaway',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()} } });
        const tkBill = await tk.req('/api/bill?table=Takeaway');
        await admin.req('/api/admin/session/close', { method: 'POST', body: { id: tkBill.data.id } });
        const tkAfterClose = await tk.req('/api/bill?table=Takeaway');
        assert.equal(tkAfterClose.status, 410);

        // Logout invalidates admin session cookie immediately
        const logoutRes = await admin.req('/api/admin/logout', { method: 'POST', body: {} });
        assert.equal(logoutRes.status, 200);
        const afterLogout = await admin.req('/api/admin/state', {
            headers: { Cookie: `ab_admin_session=${firstSessionCookie}` }
        });
        assert.equal(afterLogout.status, 401);

        // Brute-force lockout on login
        const attacker = new Client(s1.base);
        let got429 = false;
        for (let i = 0; i < 10; i++) {
            const attempt = await attacker.req('/api/admin/login', {
                method: 'POST',
                headers: { 'X-Forwarded-For': '198.51.100.99' },
                body: { password: 'wrong-password-guess-' + i }
            });
            if (attempt.status === 429) {
                got429 = true;
                assert(attempt.headers.get('retry-after'));
                break;
            }
        }
        assert(got429, 'Brute force login attempts must trigger 429 rate limit');

        // Verify security audit logging in SQLite without leaking raw secrets
        const inspectDb = new DatabaseSync(path.join(dir2, 'v4.sqlite'), { readOnly: true });
        const secEvents = inspectDb.prepare('SELECT severity, event, details FROM security_events').all();
        assert(secEvents.some(e => e.event === 'ADMIN_LOGIN_SUCCESS'));
        assert(secEvents.some(e => e.event === 'ADMIN_LOGIN_FAILED'));
        assert(secEvents.some(e => e.event === 'CSRF_FAILURE'));
        assert(secEvents.some(e => e.event === 'ADMIN_PAYMENT_CONFIRMED'));
        const serializedEvents = JSON.stringify(secEvents);
        assert(!serializedEvents.includes(ADMIN_PASS), 'Logs must never contain plaintext admin password');
        assert(!serializedEvents.includes(firstSessionCookie), 'Logs must never contain raw session token');

        // Frontend static security assertions
        const appJs = fs.readFileSync(path.join(__dirname, 'public', 'app.js'), 'utf8');
        const adminJs = fs.readFileSync(path.join(__dirname, 'public', 'admin.js'), 'utf8');
        assert(!appJs.includes('localStorage.setItem'), 'Customer JS must not store auth tokens in localStorage');
        assert(!adminJs.includes('localStorage.setItem(\'ab4-admin'), 'Admin JS must not store admin token in localStorage');
        assert(!appJs.includes('onerror='), 'Customer JS must not use inline onerror handlers');
        assert(!adminJs.includes('onerror='), 'Admin JS must not use inline onerror handlers');
        assert(!appJs.includes('document.write'), 'Customer JS must not use document.write');
        assert(!adminJs.includes('document.write'), 'Admin JS must not use document.write');
        assert(!appJs.includes('cssText'), 'Customer JS must avoid cssText for strict CSP');
        assert(!adminJs.includes('cssText'), 'Admin JS must avoid cssText for strict CSP');
        assert(adminJs.includes('safeCell'), 'Admin Excel export must include formula injection protection');

        // 3. Test session regeneration, valid JPEG upload, SSE events, ALLOWED_HOSTS, and real DB migration compatibility
        const dir3 = makeTempData();
        dirs.push(dir3);
        // Create a synthetic old database; never read live production data.
        const fixture = require('./lib/db').openDatabase(dir3);
        fixture.updateState(s => {
            s.sessions.push({id:'old-session',table:'1',status:'Closed',token:'a'.repeat(36),code:'123456',devices:[{token:'b'.repeat(36)}]});
            s.payments.push({id:'BILL-TEST',sessionId:'old-session',table:'1',status:'Paid',total:100});
            s.audit.push({action:'test'});
        });
        fixture.db.close();

        const hashOut = spawnSync(process.execPath, ['scripts/hash-password.js'], {
            cwd: __dirname,
            input: ADMIN_PASS + '\n',
            encoding: 'utf8'
        });
        assert.equal(hashOut.status, 0);
        const generatedMatch = /ADMIN_PASSWORD_HASH='([^']+)'/.exec(hashOut.stdout);
        assert(generatedMatch && /^\$(argon2id|scrypt)\$/.test(generatedMatch[1]));
        assert(require('./lib/auth').verifyPassword(ADMIN_PASS, generatedMatch[1]));

        const s2 = await startServer(19233, dir3, {
            ADMIN_PASSWORD_HASH: generatedMatch[1],
            ALLOWED_HOSTS: '127.0.0.1:19233'
        });
        servers.push(s2.child);

        // Untrusted Host header rejected (use node:http since fetch ignores manual Host header)
        const badHostStatus = await new Promise((resolve, reject) => {
            const req = http.request({
                hostname: '127.0.0.1',
                port: 19233,
                path: '/api/health',
                method: 'GET',
                headers: { Host: 'evil.example' }
            }, res => {
                res.resume();
                resolve(res.statusCode);
            });
            req.on('error', reject);
            req.end();
        });
        assert.equal(badHostStatus, 403);

        // Existing production data compatibility preserved
        const admin2 = new Client(s2.base);
        await admin2.req('/api/admin/login', { method: 'POST', body: { password: ADMIN_PASS } });
        const cookieA = admin2.cookies.get('ab_admin_session');
        assert(cookieA);

        const state2 = await admin2.req('/api/admin/state');
        assert.equal(state2.status, 200);
        assert.equal(state2.data.menu.length, 107);
        assert.equal(state2.data.orders.length, 1);
        assert.equal(state2.data.sessions.length, 1);
        assert.equal(state2.data.payments.length, 1);
        assert.equal(state2.data.audit.length, 1);

        // Session regeneration: re-login while holding cookieA revokes cookieA
        await admin2.req('/api/admin/login', { method: 'POST', body: { password: ADMIN_PASS } });
        const cookieB = admin2.cookies.get('ab_admin_session');
        assert(cookieB && cookieB !== cookieA);
        const staleCheck = await fetch(`${s2.base}/api/admin/state`, { headers: { Cookie: `ab_admin_session=${cookieA}` } });
        assert.equal(staleCheck.status, 401);

        // Valid JPEG dish upload & photo retrieval
        const testDish = state2.data.menu[0];
        const fakeValidJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0xff, 0xd9]);
        const upRes = await admin2.req('/api/admin/dish', {
            method: 'PUT',
            body: {
                item: {
                    id: testDish.id,
                    name: testDish.name,
                    category: testDish.category,
                    price: testDish.price,
                    available: testDish.available,
                    image: 'data:image/jpeg;base64,' + fakeValidJpeg.toString('base64'),
                    demo: false
                }
            }
        });
        assert.equal(upRes.status, 200);
        assert(/^\/api\/photo\/[a-f0-9]{36}\.jpg$/.test(upRes.data.image));
        const photoRes = await fetch(`${s2.base}${upRes.data.image}`);
        assert.equal(photoRes.status, 200);
        assert.equal(photoRes.headers.get('content-type'), 'image/jpeg');

        // Admin SSE connection receives heartbeat / connected comment and closes cleanly
        const sseCtrl = new AbortController();
        const sseRes = await fetch(`${s2.base}/api/admin/events`, {
            headers: { Cookie: `ab_admin_session=${cookieB}` },
            signal: sseCtrl.signal
        });
        assert.equal(sseRes.status, 200);
        assert(sseRes.headers.get('content-type').includes('text/event-stream'));
        const reader = sseRes.body.getReader();
        const firstChunk = await reader.read();
        const chunkText = new TextDecoder().decode(firstChunk.value);
        assert(chunkText.includes(': connected'));
        sseCtrl.abort();

        const vm = require('node:vm');
        const exportCode = adminJs.slice(adminJs.indexOf('const safeCell ='), adminJs.indexOf('async function downloadDay('));
        const exportSandbox = {
            state: { restaurant: { name: 'ASIAN BISTRO' }, orders: [], payments: [] },
            report: () => ({
                orders: [{
                    id: 'AB-TEST1',
                    createdAt: Date.now(),
                    table: '1',
                    customer: '=HYPERLINK("http://evil.example","Click")',
                    status: 'Completed',
                    total: 199,
                    notes: '+1+1\r\n@SUM(1,2)',
                    items: [{ name: '-MaliciousDish', category: 'Soup', qty: 1, price: 199 }]
                }],
                payments: [],
                paid: [],
                sales: 0,
                orderValue: 199,
                upi: 0,
                counter: 0
            }),
            dt: () => '2026-12-06',
            tableName: t => 'Table ' + t,
            Blob: class FakeBlob { constructor(parts) { this.parts = parts; } }
        };
        vm.runInNewContext(exportCode + '; this.sheetXML = sheetXML; this.safeCell = safeCell;', exportSandbox);
        const xmlOut = exportSandbox.sheetXML([['Customer', 'Notes'], ['=CMD()', '+evil']], [20, 20], [], false);
        assert(xmlOut.includes('&apos;=CMD()'));
        assert(xmlOut.includes('&apos;+evil'));
        assert(!xmlOut.includes('>=CMD()'));

        console.log('PASS: security regression suite (startup policy, Argon2id/Scrypt+TOTP MFA, HttpOnly/SameSite/Secure cookies, session regeneration, CSRF, CORS, Content-Type, prototype pollution, SSRF/upload checks, price tampering, cross-table IDOR, closed session isolation, brute-force 429, security logging, CSP/XSS hygiene, SSE, Excel formula injection defense, real DB compatibility)');
    } finally {
        await Promise.all(servers.map(stopServer));
        for (const d of dirs) {
            fs.rmSync(d, { recursive: true, force: true });
        }
    }
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
