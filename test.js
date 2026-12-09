'use strict';
// Tests deliberately ignore operator credentials and .env. Use isolated fixtures.
for (const k of Object.keys(process.env)) if (/^(ADMIN_|GST_|RATE_|REQUIRE_|ALLOWED_|BACKUP_|SESSION_SECRET$|TRUST_PROXY$|DATA_DIR$|NODE_ENV$|HOST$|PORT$|VAPID_SUBJECT$|ENABLE_HSTS$|GUEST_|ADMIN_)/.test(k)) delete process.env[k];
process.env.AB_SKIP_ENV_FILE='true';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bistro-v4-func-'));
for (const f of ['restaurant.json', 'orders.json']) {
    fs.copyFileSync(path.join(__dirname, f === 'orders.json' ? 'test-fixtures' : 'data', f), path.join(dir, f));
}

const port = 19231;
const base = `http://127.0.0.1:${port}`;
const pass = 'Test-Strong-Passphrase-2026!';
let server;

let tableKeys = {};
class Client {
    constructor() {
        this.cookies = new Map();
        this.csrf = '';
    }

    applySetCookies(headers) {
        const setCookies = typeof headers.getSetCookie === 'function'
            ? headers.getSetCookie()
            : (headers.get('set-cookie') ? [headers.get('set-cookie')] : []);
        for (const sc of setCookies) {
            const first = sc.split(';')[0];
            const eq = first.indexOf('=');
            if (eq <= 0) continue;
            const name = first.slice(0, eq).trim();
            const val = first.slice(eq + 1).trim();
            if (!val || /Max-Age=0/i.test(sc)) {
                this.cookies.delete(name);
            } else {
                this.cookies.set(name, val);
            }
        }
    }

    cookieHeader() {
        return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    }

    async call(url, method = 'GET', data, expected = 200, extraHeaders = {}) {
        if (['/api/join','/api/orders'].includes(url) && data && tableKeys[data.table] && !Object.hasOwn(data,'qrKey')) data={...data,qrKey:tableKeys[data.table]};
        const headers = {
            'Content-Type': 'application/json',
            ...extraHeaders
        };
        const cookieStr = this.cookieHeader();
        if (cookieStr) headers.Cookie = cookieStr;
        if (method !== 'GET' && this.csrf && !('X-CSRF-Token' in extraHeaders)) {
            headers['X-CSRF-Token'] = this.csrf;
        }
        const r = await fetch(base + url, {
            method,
            headers,
            ...(method !== 'GET' ? { body: JSON.stringify(data || {}) } : {})
        });
        this.applySetCookies(r.headers);
        const raw = await r.text();
        assert.equal(r.status, expected, `${method} ${url}: ${raw}`);
        const ct = r.headers.get('content-type') || '';
        const parsed = ct.includes('json') ? JSON.parse(raw) : raw;
        if (parsed && typeof parsed === 'object' && typeof parsed.csrfToken === 'string') {
            this.csrf = parsed.csrfToken;
        }
        return { status: r.status, headers: r.headers, body: parsed };
    }
}

async function start() {
    server = spawn(process.execPath, ['server.js'], {
        cwd: __dirname,
        env: {
            ...process.env,
            NODE_ENV: 'development',
            SESSION_SECRET: 'test-only-stable-session-secret-2026',
            BACKUP_ENABLED: 'false',
            PORT: String(port),
            DATA_DIR: dir,
            ADMIN_PASSWORD: pass
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    let stderr = '';
    server.stderr.on('data', d => { stderr += d.toString(); });
    for (let i = 0; i < 80; i++) {
        try {
            const r = await fetch(`${base}/api/health`);
            if (r.ok) return;
        } catch {}
        await new Promise(r => setTimeout(r, 100));
    }
    throw new Error('Server unavailable: ' + stderr);
}

async function stop() {
    if (!server || server.exitCode !== null) return;
    await new Promise(resolve => {
        server.once('exit', resolve);
        server.kill();
    });
}

(async () => {
    try {
        await start();
        const anon = new Client();
        const admin = new Client();
        const guest = new Client();

        const menu = (await anon.call('/api/menu')).body;
        assert(menu.items.length > 80);
        const dish = menu.items[0];

        await anon.call('/api/admin/state', 'GET', null, 401);
        await admin.call('/api/admin/login', 'POST', { password: pass });
        tableKeys=(await admin.call('/api/admin/table-keys')).body.keys;
        assert(admin.cookies.has('ab_admin_session'));
        assert(admin.csrf.length >= 32);

        const before = (await admin.call('/api/admin/state')).body;
        assert(before.orders.some(o => o.legacy));

        await admin.call('/api/admin/dish', 'PUT', {
            item: { id: dish.id, name: dish.name, category: dish.category, price: dish.price, available: false, image: dish.image, demo: dish.demo }
        });

        await admin.call('/api/admin/payment-settings', 'PUT', {
            password: 'wrong-password-attempt',
            upi: 'x@y',
            payee: 'Test',
            upiEnabled: true,
            counterEnabled: true
        }, 403);

        await admin.call('/api/admin/payment-settings', 'PUT', {
            password: pass,
            upi: 'test@upi',
            payee: 'Test',
            upiEnabled: true,
            counterEnabled: true
        });

        const s1 = (await admin.call('/api/admin/session', 'POST', { table: '1' }, 201)).body;
        assert(s1.id);

        // Location verification replaces manual join approval.
        await guest.call('/api/join', 'POST', { table: '1' }, 403);
        await admin.call('/api/admin/geofence','PUT',{latitude:23.25,longitude:77.4,radius:50,maxAccuracy:25});
        await guest.call('/api/join/request','POST',{table:'1'},410);
        const approved=(await guest.call('/api/join','POST',{table:'1',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}})).body;
        assert.equal(approved.bill.id,s1.id);
        assert(guest.cookies.has('ab_guest_t1'));

        const order = { table: '1', location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}, requestId: 'test-order-1', items: [{ id: dish.id, qty: 2, price: dish.price }] };
        await guest.call('/api/orders', 'POST', order, 400);

        await admin.call('/api/admin/dish', 'PUT', {
            item: { id: dish.id, name: dish.name, category: dish.category, price: dish.price, available: true, image: dish.image, demo: dish.demo }
        });

        const o = (await guest.call('/api/orders', 'POST', order, 201)).body;
        assert.equal(o.total, dish.price * 2);
        assert.equal((await guest.call('/api/orders', 'POST', order, 200)).body.id, o.id);

        const o2 = (await guest.call('/api/orders', 'POST', { ...order, requestId: 'test-order-2' }, 201)).body;
        await guest.call('/api/bill/request', 'POST', { table: '1', method: 'UPI' }, 400);

        for (const ord of [o, o2]) {
            await admin.call('/api/admin/orders/' + ord.id, 'PATCH', { status: 'Completed' });
        }

        const bill = (await guest.call('/api/bill/request', 'POST', { table: '1', method: 'UPI' })).body;
        assert.equal(bill.total, dish.price * 4);
        assert.equal(bill.payment.upi, 'test@upi');

        // Authenticated customer QR endpoint generates SVG from server-side frozen payment
        const billQr = (await guest.call('/api/bill/qr?table=1')).body;
        assert(billQr.includes('<svg'));

        // Changing payment settings preserves pending bill's original UPI ID
        await admin.call('/api/admin/payment-settings', 'PUT', {
            password: pass,
            upi: 'new@upi',
            payee: 'New',
            upiEnabled: true,
            counterEnabled: true
        });
        assert.equal((await guest.call('/api/bill?table=1')).body.payment.upi, 'test@upi');
        assert.equal(bill.payment.status, 'Awaiting payment');
        assert.equal(bill.payment.reference, '');

        // Unauthenticated confirmation rejected; admin confirmation succeeds
        await anon.call('/api/admin/payment', 'POST', { id: bill.payment.id, action: 'confirm' }, 401);
        await admin.call('/api/admin/payment', 'POST', { id: bill.payment.id, action: 'confirm' });

        const paid = (await guest.call('/api/bill?table=1')).body;
        assert.equal(paid.status, 'Closed');
        assert.equal(paid.payment.status, 'Paid');
        assert.equal(paid.payment.verifiedBy, 'admin');
        assert(paid.payment.paidAt);

        // Duplicate payment confirm and post-close order rejected
        await admin.call('/api/admin/payment', 'POST', { id: bill.payment.id, action: 'confirm' }, 400);
        await guest.call('/api/orders', 'POST', { ...order, requestId: 'late-order-1' }, 400);

        // Fresh session on Table 1 isolates old guest and starts at 0
        const guest2 = new Client();
        await guest2.call('/api/join','POST',{table:'1',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()}});
        assert.equal((await guest2.call('/api/bill?table=1')).body.total, 0);

        const a = (await guest2.call('/api/orders', 'POST', { ...order, requestId: 'counter-order-1' }, 201)).body;
        await admin.call('/api/admin/orders/' + a.id, 'PATCH', { status: 'Completed' });

        let c = (await guest2.call('/api/bill/request', 'POST', { table: '1', method: 'Counter' })).body;
        await admin.call('/api/admin/payment', 'POST', { id: c.payment.id, action: 'reject' });
        assert.equal((await guest2.call('/api/bill?table=1')).body.status, 'Open');

        c = (await guest2.call('/api/bill/request', 'POST', { table: '1', method: 'Counter' })).body;
        await admin.call('/api/admin/payment', 'POST', { id: c.payment.id, action: 'confirm' });

        // Admin table QR generation
        const adminQr = (await admin.call('/api/admin/qr?text=' + encodeURIComponent('https://example.com/?table=1'))).body;
        assert(adminQr.includes('<svg'));

        // Takeaway flow + leave session
        const takeaway = new Client();
        await takeaway.call('/api/join', 'POST', { table: 'Takeaway',location:{latitude:23.25,longitude:77.4,accuracy:5,timestamp:Date.now()} });
        assert(takeaway.cookies.has('ab_guest_Takeaway'));
        await takeaway.call('/api/session/leave', 'POST', { table: 'Takeaway' });
        assert(!takeaway.cookies.has('ab_guest_Takeaway'));
        await takeaway.call('/api/bill?table=Takeaway', 'GET', null, 401);

        // Persistence across server restart (both DB state AND SQLite-backed admin session)
        await stop();
        await start();
        assert.equal((await guest2.call('/api/bill?table=1')).body.payment.status, 'Paid');
        assert((await admin.call('/api/admin/state')).body.payments.length >= 2);

        console.log('PASS: functional regression suite (migration, cookie+CSRF auth, location verification, table isolation, idempotency, locked billing, UPI & counter verification, QR generation, leave session, restart persistence)');
    } finally {
        await stop();
        fs.rmSync(dir, { recursive: true, force: true });
    }
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
