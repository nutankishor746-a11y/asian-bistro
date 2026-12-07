'use strict';

const http = require('node:http');
const zlib = require('node:zlib');
const fs = require('node:fs');
const path = require('node:path');
const QR = require('./vendor/QRCode');
const { loadConfig } = require('./lib/config');
const {
    sha256,
    randomToken,
    timingSafeEqualStr,
    verifyPassword,
    verifyTotp,
    parseCookies,
    buildCookie,
    clearCookie
} = require('./lib/auth');
const {
    ORDER_STATUSES,
    fail,
    assertAllowedKeys,
    cleanText,
    requireString,
    optionalString,
    amount,
    validateHttpsImageUrl,
    validateDishUpload,
    validateQrUrl,
    validatePushSubscription,
    parseJsonBody
} = require('./lib/validate');
const {
    getClientIp,
    isHttps,
    validateHostAndOrigin,
    applyCors,
    buildHeaders,
    RateLimiter,
    verifyCsrfHeader,
    ipDigest
} = require('./lib/security');
const { openDatabase } = require('./lib/db');
const { snapshot } = require('./lib/backup');
const { issueInvoice } = require('./lib/gst');

const config = loadConfig(__dirname);
const db = openDatabase(config.dataDir);
// Revoke admin sessions when configured credentials change, not on every restart.
if (db.readState().credentialEpoch !== config.credentialEpoch) {
    db.db.exec('DELETE FROM admin_sessions');
    db.updateState(s => { s.credentialEpoch = config.credentialEpoch; });
}
const limiter = new RateLimiter();
const usedTotpSteps = new Map();
const sseClients = new Set();

const JOIN_TTL_MS = 5 * 60 * 1000;
const MAX_SSE_CLIENTS = 25;
const MAX_ORDERS_PER_SESSION = 50;
const MAX_OPEN_TAKEAWAYS = 100;
const MAX_PUSH_SUBSCRIPTIONS = 50;
function runBackup() {
    if (!config.backupEnabled) return;
    try {
        const dest = snapshot(db.db, config.dataDir, config.backupDir, config.backupKeep, false, config.backupHours * 3600000);
        if (dest) console.log('[BACKUP] Snapshot created');
    } catch (err) { console.error('[BACKUP] FAILED', err.message); }
}
function guestLimit(kind, guest, max, windowMs) {
    limiter.consume(`${kind}:${guest.tokenHash}`, max, windowMs);
}

const STATIC_ALLOWLIST = {
    '/': { file: 'index.html', kind: 'html', contentType: 'text/html; charset=utf-8' },
    '/index.html': { file: 'index.html', kind: 'html', contentType: 'text/html; charset=utf-8' },
    '/admin.html': { file: 'admin.html', kind: 'html', contentType: 'text/html; charset=utf-8' },
    '/styles.css': { file: 'styles.css', kind: 'static', contentType: 'text/css; charset=utf-8' },
    '/admin.css': { file: 'admin.css', kind: 'static', contentType: 'text/css; charset=utf-8' },
    '/app.js': { file: 'app.js', kind: 'static', contentType: 'application/javascript; charset=utf-8' },
    '/admin.js': { file: 'admin.js', kind: 'static', contentType: 'application/javascript; charset=utf-8' },
    '/sw.js': { file: 'sw.js', kind: 'static', contentType: 'application/javascript; charset=utf-8' },
    '/icon.svg': { file: 'icon.svg', kind: 'svg', contentType: 'image/svg+xml; charset=utf-8' },
    '/admin.webmanifest': { file: 'admin.webmanifest', kind: 'static', contentType: 'application/manifest+json; charset=utf-8' }
};

let push = null;
try {
    push = require('web-push');
} catch {}

if (push) {
    const vapid = db.updateState(s => {
        if (!s.vapid) s.vapid = push.generateVAPIDKeys();
        return s.vapid;
    });
    push.setVapidDetails(config.vapidSubject, vapid.publicKey, vapid.privateKey);
    if (config.isProd && !config.vapidSubjectConfigured) {
        console.warn('[SECURITY] VAPID_SUBJECT is not configured in production; using default placeholder');
    }
}

setInterval(() => {
    const nowMs = Date.now();
    limiter.sweep(nowMs);
    db.pruneExpiredAdminSessions(nowMs);
    for (const [k, exp] of usedTotpSteps) {
        if (exp < nowMs) usedTotpSteps.delete(k);
    }
}, 60000).unref();

// Only explicitly public, non-secret responses are compressed. Private bills,
// admin responses, auth and SSE never use compression or shared caching.
function encodingFor(req) {
    const accepted = new Map();
    for (const part of String(req.headers['accept-encoding'] || '').split(',')) {
        const [name, ...params] = part.trim().toLowerCase().split(';');
        const q = params.find(x => x.trim().startsWith('q='));
        const value = q ? Number(q.trim().slice(2)) : 1;
        accepted.set(name, Number.isFinite(value) && value >= 0 && value <= 1 ? value : 0);
    }
    const quality = name => accepted.get(name) ?? accepted.get('*') ?? 0;
    return quality('br') > 0 && quality('br') >= quality('gzip') ? 'br' : quality('gzip') > 0 ? 'gzip' : '';
}
function matchesTag(req, tag) {
    return String(req.headers['if-none-match'] || '').split(',').some(x => x.trim().replace(/^W\//, '') === tag.replace(/^W\//, '') || x.trim() === '*');
}
function send(req, res, status, payload, opts = {}) {
    const headers = buildHeaders(req, config, opts);
    if (opts.cookies && opts.cookies.length) {
        headers['Set-Cookie'] = opts.cookies;
    }
    if (opts.retryAfter) {
        headers['Retry-After'] = String(opts.retryAfter);
    }
    const isJson = (opts.contentType || 'application/json').startsWith('application/json');
    let body = isJson ? JSON.stringify(payload) : payload;
    if (opts.cache && status === 200 && req.method === 'GET') {
        // Weak validators work for identity and compressed representations.
        const etag = 'W/"' + require('node:crypto').createHash('sha256').update(body).digest('hex') + '"';
        headers.ETag = etag;
        if (opts.cache === 'menu') headers['Cache-Control'] = 'public, no-cache';
        if (opts.cache === 'photo') headers['Cache-Control'] = 'public, max-age=86400';
        if (opts.compress) headers.Vary = 'Origin, Accept-Encoding';
        else if (opts.cache === 'photo') headers.Vary = 'Origin';
        // Private validators never use wildcard to skip a response; auth has
        // already been checked and the tag includes the current bill/token.
        if ((opts.cache !== 'private' || !String(req.headers['if-none-match'] || '').includes('*')) && matchesTag(req, etag)) {
            res.writeHead(304, headers); return res.end();
        }
        if (opts.compress && Buffer.byteLength(body) >= 1024) {
            const enc = encodingFor(req);
            if (enc) {
                const compress = enc === 'br' ? zlib.brotliCompress : zlib.gzip;
                const options = enc === 'br' ? { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } } : { level: 6 };
                return compress(body, options, (err, compressed) => {
                    if (res.destroyed) return;
                    if (!err && compressed.length < Buffer.byteLength(body)) {
                        headers['Content-Encoding'] = enc; body = compressed;
                    }
                    res.writeHead(status, headers); res.end(body);
                });
            }
        }
    }
    res.writeHead(status, headers);
    res.end(body);
}

const adminSnapshots = new Map();
let adminSnapshotBytes = 0;
const rowDeltaKeys = new Set(['orders', 'payments', 'sessions', 'menu', 'joinRequests']);
function adminSnapshot(data, previous) {
    const json = JSON.stringify(data);
    const revision = sha256(json);
    const prior = adminSnapshots.get(previous)?.data;
    if (!adminSnapshots.has(revision) && Buffer.byteLength(json) <= 8 * 1024 * 1024) {
        const bytes = Buffer.byteLength(json);
        adminSnapshots.set(revision, { data, bytes }); adminSnapshotBytes += bytes;
        while (adminSnapshots.size > 8 || adminSnapshotBytes > 16 * 1024 * 1024) {
            const key = adminSnapshots.keys().next().value;
            adminSnapshotBytes -= adminSnapshots.get(key).bytes; adminSnapshots.delete(key);
        }
    }
    if (previous === revision) return { revision, changes: {}, rows: {} };
    if (!prior) return { revision, full: data };
    const changes = {}, rows = {};
    for (const [key, value] of Object.entries(data)) {
        if (JSON.stringify(value) === JSON.stringify(prior[key])) continue;
        if (rowDeltaKeys.has(key) && Array.isArray(value) && Array.isArray(prior[key]) &&
            [...value, ...prior[key]].every(v => v && typeof v.id === 'string') &&
            new Set(value.map(v=>v.id)).size === value.length && new Set(prior[key].map(v=>v.id)).size === prior[key].length) {
            const old = new Map(prior[key].map(v => [v.id, JSON.stringify(v)]));
            const ids = new Set(value.map(v => v.id));
            const upsert = value.filter(v => old.get(v.id) !== JSON.stringify(v));
            const remove = prior[key].filter(v => !ids.has(v.id)).map(v => v.id);
            const order = value.map(v => v.id);
            // Preserve exact original order, even if a record moves.
            const removed = new Set(remove);
            const defaultOrder = prior[key].filter(v => !removed.has(v.id)).map(v => v.id).concat(upsert.filter(v => !old.has(v.id)).map(v => v.id));
            const patch = { upsert, remove, ...(JSON.stringify(defaultOrder) === JSON.stringify(order) ? {} : { order }) };
            if (JSON.stringify(patch).length < JSON.stringify(value).length) { rows[key] = patch; continue; }
        }
        changes[key] = value;
    }
    return { revision, changes, rows };
}

function tableKey(table) {
    return table === 'Takeaway' ? 'Takeaway' : `t${table}`;
}

function guestCookieName(table) {
    return `ab_guest_${tableKey(table)}`;
}

function joinCookieName(table) {
    return `ab_join_${tableKey(table)}`;
}

function cookieOpts(req, sameSite, maxAge) {
    return {
        path: '/',
        httpOnly: true,
        sameSite,
        secure: isHttps(req, config),
        maxAge
    };
}

function isAdminTokenAlive(tokenHash) {
    const row = db.db.prepare('SELECT expires_at, idle_expires_at FROM admin_sessions WHERE token_hash = ?').get(tokenHash);
    if (!row) return false;
    const nowMs = Date.now();
    return row.expires_at > nowMs && row.idle_expires_at > nowMs;
}

function closeSseForTokenHash(tokenHash) {
    for (const c of sseClients) {
        if (c.tokenHash === tokenHash) {
            try { c.res.end(); } catch {}
            sseClients.delete(c);
        }
    }
}

function closeOtherSseClients(keepTokenHash) {
    for (const c of sseClients) {
        if (c.tokenHash !== keepTokenHash) {
            try { c.res.end(); } catch {}
            sseClients.delete(c);
        }
    }
}

function emit(type, msg) {
    for (const c of sseClients) {
        if (isAdminTokenAlive(c.tokenHash)) {
            try {
                c.res.write(`data: ${JSON.stringify({ type, msg })}\n\n`);
            } catch {
                sseClients.delete(c);
            }
        } else {
            try { c.res.end(); } catch {}
            sseClients.delete(c);
        }
    }
    if (push && ['order', 'join'].includes(type)) {
        const subs = db.readState().subscriptions || [];
        for (const sub of subs) {
            push.sendNotification(
                sub,
                JSON.stringify({
                    title: type === 'join' ? 'Table join request' : 'New restaurant order',
                    body: msg
                }),
                { TTL: 120, timeout: 5000 }
            ).catch(err => {
                if ([404, 410].includes(err.statusCode)) {
                    db.updateState(s => {
                        s.subscriptions = (s.subscriptions || []).filter(x => x.endpoint !== sub.endpoint);
                    });
                }
            });
        }
    }
}

function joins(s) {
    return (s.joins ??= []);
}

function validTable(s, table) {
    return /^[1-9]\d*$/.test(table) && Number(table) <= s.restaurant.tableCount;
}

function activeTable(s, table) {
    return s.sessions.find(x => x.table === table && x.status !== 'Closed');
}

function pending(s, j, nowMs = Date.now()) {
    return j.status === 'Pending'
        && j.expiresAt > nowMs
        && validTable(s, j.table)
        && ((activeTable(s, j.table)?.id || null) === j.sessionId);
}

function newTable(s, table, nowMs = Date.now()) {
    const x = { id: randomToken(18), table, status: 'Open', createdAt: nowMs };
    s.sessions.push(x);
    for (const j of joins(s)) {
        if (j.table === table && j.status === 'Pending' && j.sessionId === null) {
            j.sessionId = x.id;
        }
    }
    return x;
}

function clearPending(s, x) {
    for (const j of joins(s)) {
        if (j.sessionId === x.id && j.status === 'Pending') {
            j.status = 'Expired';
        }
    }
}

function renderQrSvg(text) {
    if (typeof text !== 'string' || !text || text.length > 450 || /[^\x20-\x7E]/.test(text)) {
        fail('Invalid QR data', 400);
    }
    const q = new QR(-1, 1);
    q.addData(text);
    q.make();
    const n = q.getModuleCount();
    let d = '';
    for (let y = 0; y < n; y++) {
        for (let x = 0; x < n; x++) {
            if (q.isDark(y, x)) d += `M${x + 4} ${y + 4}h1v1h-1z`;
        }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n + 8} ${n + 8}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path d="${d}"/></svg>`;
}

function view(s, x) {
    const orders = s.orders.filter(o => o.sessionId === x.id);
    const latestPay = s.payments.filter(p => p.sessionId === x.id).at(-1) || null;
    return {
        id: x.id,
        table: x.table,
        status: x.status,
        orders: orders.map(({ id, status, items, total, createdAt }) => ({ id, status, items, total, createdAt })),
        total: amount(orders.filter(o => o.status !== 'Cancelled').reduce((a, o) => a + o.total, 0)),
        payment: latestPay,
        restaurant: s.restaurant.name,
        settings: {
            upiEnabled: s.settings.upiEnabled,
            counterEnabled: s.settings.counterEnabled,
            gstInclusive: Boolean(config.gst)
        }
    };
}

function resolveRequestedTable(s, req, urlObj, bodyObj) {
    let t = bodyObj && typeof bodyObj.table === 'string'
        ? bodyObj.table
        : (typeof req.headers['x-table'] === 'string' ? req.headers['x-table'] : urlObj.searchParams.get('table'));
    if (!t) t = 'Takeaway';
    t = t.trim();
    if (t !== 'Takeaway' && !validTable(s, t)) {
        fail('Invalid table', 400);
    }
    return t;
}

function findMatchingGuestDevice(x, tokenHash) {
    if (x.table === 'Takeaway') {
        if (x.tokenHash && timingSafeEqualStr(x.tokenHash, tokenHash)) {
            return { type: 'takeaway', record: x };
        }
    }
    if (Array.isArray(x.devices)) {
        for (const d of x.devices) {
            if (d.tokenHash && timingSafeEqualStr(d.tokenHash, tokenHash)) {
                return { type: 'device', record: d };
            }
        }
    }
    return null;
}

function authenticateGuest(s, req, table, cookies) {
    const cName = guestCookieName(table);
    const rawToken = cookies[cName];
    if (typeof rawToken !== 'string' || !/^[a-f0-9]{36}$/.test(rawToken)) {
        fail('Join a dining session first', 401);
    }
    const tokenHash = sha256(rawToken);
    let sessionObj = null;
    let match = null;
    for (const x of s.sessions) {
        if (x.table !== table) continue;
        const found = findMatchingGuestDevice(x, tokenHash);
        if (found) {
            sessionObj = x;
            match = found;
            break;
        }
    }
    if (!sessionObj || !match) {
        fail('Request staff approval to join your table', 401);
    }

    const nowMs = Date.now();
    if (sessionObj.status === 'Closed') {
        const hasNewerOnTable = sessionObj.table !== 'Takeaway'
            && s.sessions.slice(s.sessions.indexOf(sessionObj) + 1).some(y => y.table === sessionObj.table);
        const latestPay = s.payments.filter(p => p.sessionId === sessionObj.id).at(-1);
        const withinReceiptWindow = latestPay?.status === 'Paid'
            && sessionObj.closedAt
            && (nowMs - sessionObj.closedAt <= config.guestReceiptTtlMs);
        if (hasNewerOnTable || !withinReceiptWindow) {
            fail('This dining session has ended. Request approval for your new session.', 410, { clearCookie: cName });
        }
    } else if (sessionObj.table === 'Takeaway' && (nowMs - sessionObj.createdAt > config.guestSessionTtlMs)) {
        const hasOrders = s.orders.some(o => o.sessionId === sessionObj.id);
        if (!hasOrders) {
            fail('Takeaway session expired. Start a new order.', 410, { clearCookie: cName });
        }
    }

    return { session: sessionObj, match, cookieName: cName, tokenHash };
}

function requireAdmin(req, cookies, ipHash, isMutation, pathname) {
    const rawToken = cookies.ab_admin_session;
    const sess = db.getAdminSession(rawToken);
    if (!sess) {
        if (rawToken || isMutation || pathname !== '/api/admin/state') {
            db.logSecurityEvent('WARN', 'ADMIN_UNAUTHORIZED', ipHash, { method: req.method, path: String(pathname || '').slice(0, 120) });
        }
        fail('Please sign in again', 401, { clearCookie: 'ab_admin_session' });
    }
    if (isMutation) {
        try {
            verifyCsrfHeader(req, sess.csrf_token);
        } catch (err) {
            db.logSecurityEvent('WARN', 'CSRF_FAILURE', ipHash, { method: req.method, path: String(pathname || '').slice(0, 120) });
            throw err;
        }
    }
    db.refreshAdminSession(sess.token_hash, config.adminIdleTtlMs);
    return sess;
}

const server = http.createServer(async (req, res) => {
    const ip = getClientIp(req, config);
    const ipHash = ipDigest(ip, config.sessionSecret);
    let cookies = Object.create(null);

    try {
        const rawUrl = req.url || '/';
        const rawPath = rawUrl.split('?')[0];
        if (/[\x00-\x1F]/.test(rawUrl) || /(\.\.|%2e%2e|%2f|%5c|\\)/i.test(rawPath)) {
            fail('Invalid request path', 400);
        }
        const m = req.method || 'GET';
        if (!['GET', 'POST', 'PUT', 'PATCH', 'OPTIONS'].includes(m)) {
            fail('Method not allowed', 405);
        }

        const { originHeader } = validateHostAndOrigin(req, config, m);
        if (config.requireHttps && !isHttps(req, config) && rawPath !== '/api/health') fail('HTTPS required', 403);
        const corsApplied = applyCors(req, res, config, originHeader);
        if (m === 'OPTIONS') {
            if (originHeader && !corsApplied) fail('CORS origin not allowed', 403);
            res.writeHead(204, buildHeaders(req, config, { contentType: 'text/plain; charset=utf-8' }));
            return res.end();
        }

        const u = new URL(rawUrl, 'http://localhost');
        const p = u.pathname;
        cookies = parseCookies(req);
        if (p.startsWith('/api/') && p !== '/api/health') limiter.consume(`network:${ip}`, config.rateLimits.networkMax, 60000);

        // Public health check
        if (p === '/api/health') {
            if (m !== 'GET') fail('Method not allowed', 405);
            return send(req, res, 200, { ok: true });
        }

        // Public menu
        if (p === '/api/menu') {
            if (m !== 'GET') fail('Method not allowed', 405);
            limiter.consume(`menu:${ip}`, config.rateLimits.publicApiMax, 60000);
            const s = db.readState();
            return send(req, res, 200, { restaurant: s.restaurant, items: s.menu, gstInclusive: Boolean(config.gst) }, { cache: 'menu', compress: true });
        }

        // Public dish photos (strict UUID filename allowlist)
        if (p.startsWith('/api/photo/')) {
            if (m !== 'GET') fail('Method not allowed', 405);
            limiter.consume(`photo:${ip}`, config.rateLimits.publicApiMax, 60000);
            const name = p.slice('/api/photo/'.length);
            if (!/^[a-f0-9]{36}\.(?:jpg|webp)$/.test(name)) fail('Not found', 404);
            const file = path.resolve(db.photosDir, name);
            if (!file.startsWith(db.photosDir + path.sep) || !fs.existsSync(file)) fail('Not found', 404);
            const st = fs.lstatSync(file);
            if (!st.isFile() || st.isSymbolicLink()) fail('Not found', 404);
            return send(req, res, 200, fs.readFileSync(file), { kind: 'image', contentType: name.endsWith('.webp') ? 'image/webp' : 'image/jpeg', cache: 'photo' });
        }

        // Parse JSON body for state-changing API routes (tight per-route limits)
        const isMutation = ['POST', 'PUT', 'PATCH'].includes(m);
        const maxBodyBytes = (p === '/api/admin/dish' && m === 'PUT') ? 2 * 1024 * 1024 : 16384;
        const b = isMutation ? await parseJsonBody(req, maxBodyBytes) : {};

        // Admin login
        if (p === '/api/admin/login') {
            if (m !== 'POST') fail('Method not allowed', 405);
            limiter.consume(`login:${ip}`, config.rateLimits.loginIpMax * 2, config.rateLimits.loginIpWindowMs);
            limiter.assertAuthAllowed(ip, config);
            assertAllowedKeys(b, ['password', 'totp'], 'login');
            if (typeof b.password !== 'string' || b.password.length === 0 || b.password.length > 256) {
                fail('Password is required', 400);
            }
            if (!verifyPassword(b.password, config.adminPasswordHash)) {
                limiter.recordAuthFailure(ip, config);
                db.logSecurityEvent('WARN', 'ADMIN_LOGIN_FAILED', ipHash, { reason: 'invalid_password' });
                fail('Incorrect password', 401);
            }
            if (config.adminTotpSecret) {
                if (b.totp === undefined || b.totp === '') {
                    fail('Enter your 6-digit authenticator code', 401, { mfaRequired: true });
                }
                if (typeof b.totp !== 'string' || !verifyTotp(config.adminTotpSecret, b.totp.trim(), usedTotpSteps)) {
                    limiter.recordAuthFailure(ip, config);
                    db.logSecurityEvent('WARN', 'ADMIN_MFA_FAILED', ipHash, { reason: 'invalid_totp' });
                    fail('Invalid or expired authenticator code', 401, { mfaRequired: true });
                }
            }
            limiter.recordAuthSuccess(ip);
            if (cookies.ab_admin_session) {
                const oldHash = db.revokeAdminSession(cookies.ab_admin_session);
                if (oldHash) closeSseForTokenHash(oldHash);
            }
            const sess = db.createAdminSession({
                ipHash,
                userAgent: req.headers['user-agent'],
                ttlMs: config.adminSessionTtlMs,
                idleTtlMs: config.adminIdleTtlMs
            });
            db.logSecurityEvent('INFO', 'ADMIN_LOGIN_SUCCESS', ipHash);
            const setCookie = buildCookie(
                'ab_admin_session',
                sess.token,
                cookieOpts(req, 'Strict', Math.floor(config.adminSessionTtlMs / 1000))
            );
            return send(req, res, 200, { ok: true, csrfToken: sess.csrfToken }, { cookies: [setCookie] });
        }

        // Admin protected namespace
        if (p === '/api/admin' || p.startsWith('/api/admin/')) {
            const adminSess = requireAdmin(req, cookies, ipHash, isMutation, p);
            limiter.consume(`admin:${ip}`, config.rateLimits.adminActionMax, 60000);

            if (p === '/api/admin/logout') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['endpoint'], 'logout');
                const endpoint = optionalString(b.endpoint, 'endpoint', { max: 1000 });
                if (endpoint) {
                    db.updateState(s => {
                        s.subscriptions = (s.subscriptions || []).filter(x => x.endpoint !== endpoint);
                    });
                }
                const oldHash = db.revokeAdminSession(cookies.ab_admin_session);
                if (oldHash) closeSseForTokenHash(oldHash);
                db.logSecurityEvent('INFO', 'ADMIN_LOGOUT', ipHash);
                return send(req, res, 200, { ok: true }, {
                    cookies: [clearCookie('ab_admin_session', cookieOpts(req, 'Strict', 0))]
                });
            }

            if (p === '/api/admin/state') {
                if (m !== 'GET') fail('Method not allowed', 405);
                const s = db.readState();
                const data = {
                    restaurant: s.restaurant,
                    menu: s.menu,
                    orders: s.orders,
                    sessions: s.sessions.map(({ token, tokenHash, csrfToken, code, devices, ...x }) => ({
                        ...x,
                        deviceCount: devices?.length || 0,
                        bill: view(s, x)
                    })),
                    joinRequests: joins(s)
                        .filter(j => pending(s, j))
                        .map(({ id, table, device, createdAt, sessionId }) => ({ id, table, device, createdAt, sessionId })),
                    payments: s.payments,
                    settings: s.settings,
                    audit: s.audit,
                    pushKey: push && s.vapid ? s.vapid.publicKey : null,
                    mfaEnabled: Boolean(config.adminTotpSecret)
                };
                if (u.searchParams.get('delta') === '1') {
                    const previous = u.searchParams.get('since') || '';
                    if (previous && !/^[a-f0-9]{64}$/.test(previous)) fail('Invalid revision');
                    return send(req, res, 200, { ...adminSnapshot(data, previous), csrfToken: adminSess.csrf_token });
                }
                return send(req, res, 200, { ...data, csrfToken: adminSess.csrf_token });
            }

            if (p === '/api/admin/report-day') {
                if (m !== 'GET') fail('Method not allowed', 405);
                const date = u.searchParams.get('date') || '';
                if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) fail('Invalid report date');
                const s = db.readState();
                const day = n => Number.isFinite(Number(n)) && n && Math.abs(Number(n)) < 8e15 ? new Date(Number(n) + 19800000).toISOString().slice(0, 10) : '';
                return send(req, res, 200, { restaurant: s.restaurant,
                    orders: s.orders.filter(o => day(o.createdAt) === date),
                    payments: s.payments.filter(p => day(p.status === 'Paid' && p.paidAt ? p.paidAt : p.createdAt) === date) });
            }
            if (p === '/api/admin/events') {
                if (m !== 'GET') fail('Method not allowed', 405);
                const ipSseCount = [...sseClients].filter(c => c.ipHash === ipHash).length;
                if (sseClients.size >= MAX_SSE_CLIENTS || ipSseCount >= 5) {
                    fail('Too many active admin streams', 429, { retryAfter: 10 });
                }
                res.writeHead(200, buildHeaders(req, config, { kind: 'sse', contentType: 'text/event-stream; charset=utf-8' }));
                res.write(': connected\n\n');
                const client = { res, tokenHash: adminSess.token_hash, ipHash };
                sseClients.add(client);
                const timer = setInterval(() => {
                    if (!isAdminTokenAlive(client.tokenHash)) {
                        try { res.end(); } catch {}
                        sseClients.delete(client);
                        clearInterval(timer);
                    } else {
                        try { res.write(': heartbeat\n\n'); } catch {}
                    }
                }, 15000);
                req.on('close', () => {
                    sseClients.delete(client);
                    clearInterval(timer);
                });
                return;
            }

            if (p === '/api/admin/qr') {
                if (m !== 'GET') fail('Method not allowed', 405);
                const targetUrl = validateQrUrl(u.searchParams.get('text') || '');
                return send(req, res, 200, renderQrSvg(targetUrl), { kind: 'svg', contentType: 'image/svg+xml; charset=utf-8' });
            }

            if (p === '/api/admin/push') {
                if (m !== 'POST') fail('Method not allowed', 405);
                if (!push) fail('Install web-push first', 400);
                assertAllowedKeys(b, ['subscription'], 'push');
                const sub = validatePushSubscription(b.subscription);
                db.updateState(s => {
                    s.subscriptions = (s.subscriptions || []).filter(x => x.endpoint !== sub.endpoint);
                    if (s.subscriptions.length >= MAX_PUSH_SUBSCRIPTIONS) {
                        s.subscriptions = s.subscriptions.slice(-(MAX_PUSH_SUBSCRIPTIONS - 1));
                    }
                    s.subscriptions.push(sub);
                });
                db.logSecurityEvent('INFO', 'ADMIN_PUSH_SUBSCRIBE', ipHash);
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/push/remove') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['endpoint'], 'push remove');
                const endpoint = optionalString(b.endpoint, 'endpoint', { max: 1000 });
                db.updateState(s => {
                    s.subscriptions = (s.subscriptions || []).filter(x => x.endpoint !== endpoint);
                });
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/dish') {
                if (m !== 'PUT') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['item'], 'dish payload');
                const i = b.item;
                assertAllowedKeys(i, ['id', 'name', 'category', 'price', 'available', 'image', 'demo'], 'dish item');
                const id = requireString(i.id, 'dish id', { min: 1, max: 80, pattern: /^[a-zA-Z0-9-]{1,80}$/ });
                const name = requireString(i.name, 'dish name', { min: 1, max: 160 });
                const category = requireString(i.category, 'dish category', { min: 1, max: 80 });
                if (typeof i.price !== 'number' || !Number.isFinite(i.price) || i.price < 0 || i.price > 100000) {
                    fail('Invalid dish price');
                }
                if (typeof i.available !== 'boolean') {
                    fail('Invalid dish availability');
                }
                const rawImg = optionalString(i.image, 'image', { max: 1400000 });
                let image = '';
                if (rawImg) {
                    if (rawImg.startsWith('data:')) {
                        const { bytes, extension } = validateDishUpload(rawImg);
                        const fileName = `${randomToken(18)}.${extension}`;
                        const outPath = path.join(db.photosDir, fileName);
                        fs.writeFileSync(outPath, bytes, { mode: 0o600 });
                        image = `/api/photo/${fileName}`;
                    } else if (/^\/api\/photo\/[a-f0-9]{36}\.(?:jpg|webp)$/.test(rawImg)) {
                        const photoFile = path.resolve(db.photosDir, path.basename(rawImg));
                        if (!photoFile.startsWith(db.photosDir + path.sep) || !fs.existsSync(photoFile)) {
                            fail('Referenced dish photo not found');
                        }
                        image = rawImg;
                    } else {
                        image = validateHttpsImageUrl(rawImg);
                    }
                }
                const dish = {
                    id,
                    name,
                    category,
                    price: amount(i.price),
                    available: i.available,
                    image,
                    demo: Boolean(i.demo)
                };
                db.updateState(s => {
                    const idx = s.menu.findIndex(d => d.id === id);
                    if (idx < 0) {
                        if (s.menu.length >= 500) fail('Menu full', 400);
                        s.menu.push(dish);
                    } else {
                        s.menu[idx] = dish;
                    }
                });
                db.logSecurityEvent('INFO', 'ADMIN_DISH_UPSERT', ipHash, { dishId: id, price: dish.price, available: dish.available });
                emit('menu', 'Menu updated');
                return send(req, res, 200, dish);
            }

            if (p === '/api/admin/dish/delete') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['id'], 'dish delete');
                const id = requireString(b.id, 'dish id', { min: 1, max: 80, pattern: /^[a-zA-Z0-9-]{1,80}$/ });
                db.updateState(s => {
                    const idx = s.menu.findIndex(i => i.id === id);
                    if (idx < 0) fail('Dish not found', 404);
                    s.menu.splice(idx, 1);
                });
                db.logSecurityEvent('INFO', 'ADMIN_DISH_DELETE', ipHash, { dishId: id });
                emit('menu', 'Menu updated');
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/settings') {
                if (m !== 'PUT') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['name', 'tagline', 'phone', 'tableCount'], 'restaurant settings');
                const name = requireString(b.name, 'restaurant name', { min: 1, max: 100 });
                const tagline = optionalString(b.tagline, 'tagline', { max: 160 });
                const phone = optionalString(b.phone, 'phone', { max: 30 });
                const count = typeof b.tableCount === 'number' ? b.tableCount : Number(b.tableCount);
                if (!Number.isInteger(count) || count < 1 || count > 200) fail('Invalid table count');
                db.updateState(s => {
                    if (s.sessions.some(x => x.status !== 'Closed' && x.table !== 'Takeaway' && Number(x.table) > count)) {
                        fail('Close affected tables first', 409);
                    }
                    s.restaurant = { name, tagline, phone, tableCount: count };
                });
                db.logSecurityEvent('INFO', 'ADMIN_SETTINGS_UPDATE', ipHash, { tableCount: count });
                emit('update', 'Restaurant settings updated');
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/payment-settings') {
                if (m !== 'PUT') fail('Method not allowed', 405);
                limiter.consume(`pay-settings:${ip}`, config.rateLimits.paymentSettingsMax, 900000);
                limiter.assertAuthAllowed(ip, config);
                assertAllowedKeys(b, ['payee', 'upi', 'upiEnabled', 'counterEnabled', 'password'], 'payment settings');
                if (typeof b.password !== 'string' || b.password.length === 0 || b.password.length > 256) {
                    fail('Admin password confirmation required', 403);
                }
                if (!verifyPassword(b.password, config.adminPasswordHash)) {
                    limiter.recordAuthFailure(ip, config);
                    db.logSecurityEvent('WARN', 'PAYMENT_SETTINGS_AUTH_FAILED', ipHash);
                    fail('Incorrect password', 403);
                }
                limiter.recordAuthSuccess(ip);
                const upi = optionalString(b.upi, 'UPI ID', { max: 100 });
                const payee = optionalString(b.payee, 'payee name', { max: 100 });
                if (typeof b.upiEnabled !== 'boolean' || typeof b.counterEnabled !== 'boolean') {
                    fail('Invalid payment toggle flags');
                }
                if ((upi && !/^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,32}$/.test(upi)) || (b.upiEnabled && (!upi || !payee))) {
                    fail('Enter valid UPI ID and payee');
                }
                if (!b.upiEnabled && !b.counterEnabled) {
                    fail('Keep at least one payment method enabled');
                }
                db.updateState(s => {
                    s.audit.push({ at: Date.now(), from: s.settings.upi, to: upi, action: 'Payment settings changed' });
                    s.settings = { upi, payee, upiEnabled: b.upiEnabled, counterEnabled: b.counterEnabled };
                });
                db.revokeOtherAdminSessions(adminSess.token_hash);
                closeOtherSseClients(adminSess.token_hash);
                db.logSecurityEvent('HIGH', 'PAYMENT_SETTINGS_UPDATED', ipHash, { upiEnabled: b.upiEnabled, counterEnabled: b.counterEnabled });
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/session') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['table'], 'open session');
                const table = requireString(b.table, 'table', { min: 1, max: 10 });
                const created = db.updateState(s => {
                    if (!validTable(s, table)) fail('Invalid table');
                    if (activeTable(s, table)) fail('Table already open', 409);
                    return newTable(s, table);
                });
                db.logSecurityEvent('INFO', 'ADMIN_SESSION_OPEN', ipHash, { table, sessionId: created.id });
                emit('update', 'Table opened');
                return send(req, res, 201, { id: created.id });
            }

            if (p === '/api/admin/join') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['id', 'action'], 'join decision');
                const id = requireString(b.id, 'join request id', { min: 1, max: 80, pattern: /^[a-f0-9]{36}$/ });
                const action = requireString(b.action, 'action', { min: 1, max: 20 });
                if (!['approve', 'reject'].includes(action)) fail('Invalid action');

                const result = db.updateState(s => {
                    const j = joins(s).find(x => x.id === id);
                    if (!j || !pending(s, j)) fail('Request expired or already handled', 409);
                    if (action === 'reject') {
                        j.status = 'Rejected';
                    } else {
                        const x = activeTable(s, j.table) || newTable(s, j.table);
                        if ((x.devices?.length || 0) >= 30) fail('Device limit reached', 409);
                        const deviceId = randomToken(18);
                        j.sessionId = x.id;
                        j.deviceId = deviceId;
                        (x.devices ??= []).push({ id: deviceId, tokenHash: null, csrfToken: null, approvedAt: Date.now() });
                        j.status = 'Approved';
                        j.expiresAt = Date.now() + JOIN_TTL_MS;
                    }
                    return { status: j.status, table: j.table };
                });
                db.logSecurityEvent('INFO', 'ADMIN_JOIN_DECISION', ipHash, { joinId: id, table: result.table, status: result.status });
                emit('update', `Join request ${result.status}`);
                return send(req, res, 200, { ok: true });
            }

            if (p.startsWith('/api/admin/orders/')) {
                if (m !== 'PATCH') fail('Method not allowed', 405);
                const orderId = p.slice('/api/admin/orders/'.length);
                if (!/^[A-Za-z0-9-]{4,80}$/.test(orderId)) fail('Invalid order ID');
                assertAllowedKeys(b, ['status'], 'order status update');
                const nextStatus = requireString(b.status, 'status', { min: 1, max: 30 });
                if (!ORDER_STATUSES.includes(nextStatus)) fail('Invalid order status');

                const updated = db.updateState(s => {
                    const o = s.orders.find(x => x.id === orderId);
                    if (!o) fail('Order not found', 404);
                    if (o.legacy) fail('Historical orders cannot be modified', 409);
                    const x = s.sessions.find(sess => sess.id === o.sessionId);
                    if (x && x.status === 'Closed') fail('Cannot modify orders in a closed session', 409);
                    if (x && x.status !== 'Open' && (o.status === 'Cancelled' || nextStatus === 'Cancelled')) {
                        fail('Unlock bill before changing cancellation', 409);
                    }
                    o.status = nextStatus;
                    return o;
                });
                db.logSecurityEvent('INFO', 'ADMIN_ORDER_STATUS', ipHash, { orderId, status: nextStatus });
                emit('update', 'Order status updated');
                return send(req, res, 200, updated);
            }

            if (p === '/api/admin/payment') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['id', 'action', 'manualInvoice'], 'payment decision');
                if (b.manualInvoice !== undefined && typeof b.manualInvoice !== 'boolean') fail('Invalid invoice option');
                const payId = requireString(b.id, 'payment id', { min: 1, max: 80, pattern: /^BILL-[A-F0-9]{12}$/ });
                const action = requireString(b.action, 'action', { min: 1, max: 20 });
                if (!['confirm', 'reject'].includes(action)) fail('Invalid action');

                const result = db.updateState(s => {
                    const pay = s.payments.find(x => x.id === payId);
                    const x = s.sessions.find(sess => sess.id === pay?.sessionId);
                    const latestPay = x ? s.payments.filter(p2 => p2.sessionId === x.id).at(-1) : null;
                    if (!pay || !x || latestPay?.id !== pay.id || x.status !== 'Billing' || !['Awaiting payment', 'Pending verification'].includes(pay.status)) {
                        fail('No active bill');
                    }
                    if (action === 'confirm') {
                        pay.verifiedBy = 'admin';
                        pay.status = 'Paid';
                        pay.paidAt = Date.now();
                        if (pay.gst) {
                            if (b.manualInvoice || pay.total >= 50000) pay.invoiceManualRequired = true;
                            else issueInvoice(s, pay);
                        }
                        x.status = 'Closed';
                        x.closedAt = Date.now();
                        clearPending(s, x);
                    } else {
                        pay.status = 'Rejected';
                        pay.rejectedAt = Date.now();
                        x.status = 'Open';
                    }
                    return { status: pay.status, total: pay.total, table: pay.table, method: pay.method };
                });
                db.logSecurityEvent('HIGH', action === 'confirm' ? 'ADMIN_PAYMENT_CONFIRMED' : 'ADMIN_PAYMENT_REJECTED', ipHash, {
                    paymentId: payId,
                    table: result.table,
                    method: result.method,
                    total: result.total
                });
                emit('payment', `Payment ${result.status}`);
                return send(req, res, 200, { ok: true });
            }

            if (p === '/api/admin/session/close') {
                if (m !== 'POST') fail('Method not allowed', 405);
                assertAllowedKeys(b, ['id'], 'close session');
                const sessId = requireString(b.id, 'session id', { min: 1, max: 80, pattern: /^[a-f0-9]{36}$/ });
                const closed = db.updateState(s => {
                    const x = s.sessions.find(sess => sess.id === sessId);
                    if (!x || x.status !== 'Open' || s.orders.some(o => o.sessionId === x.id && o.status !== 'Cancelled')) {
                        fail('Only empty or cancelled sessions can close without payment');
                    }
                    x.status = 'Closed';
                    x.closedAt = Date.now();
                    clearPending(s, x);
                    return { table: x.table };
                });
                db.logSecurityEvent('INFO', 'ADMIN_SESSION_CLOSE', ipHash, { sessionId: sessId, table: closed.table });
                emit('update', 'Table closed');
                return send(req, res, 200, { ok: true });
            }

            fail('Not found', 404);
        }

        // Customer Join & Takeaway
        if (p === '/api/join') {
            if (m !== 'POST') fail('Method not allowed', 405);
            limiter.consume(`join:${ip}`, config.rateLimits.joinMax, 600000);
            assertAllowedKeys(b, ['table'], 'join');
            const table = requireString(b.table, 'table', { min: 1, max: 20 });
            if (table !== 'Takeaway') {
                fail('Request device approval to join this table', 403);
            }
            const nowMs = Date.now();
            const token = randomToken(18);
            const tokenHash = sha256(token);
            const csrfToken = randomToken(18);
            const billView = db.updateState(s => {
                // Expire stale empty Takeaway sessions automatically
                for (const x of s.sessions) {
                    if (x.table === 'Takeaway' && x.status === 'Open' && (nowMs - x.createdAt > config.guestSessionTtlMs)) {
                        if (!s.orders.some(o => o.sessionId === x.id)) {
                            x.status = 'Closed';
                            x.closedAt = nowMs;
                        }
                    }
                }
                const openTakeaways = s.sessions.filter(x => x.table === 'Takeaway' && x.status !== 'Closed').length;
                if (openTakeaways >= MAX_OPEN_TAKEAWAYS) {
                    fail('Too many open takeaway sessions. Ask staff.', 429, { retryAfter: 60 });
                }
                const x = { id: randomToken(18), tokenHash, csrfToken, table: 'Takeaway', status: 'Open', createdAt: nowMs };
                s.sessions.push(x);
                return view(s, x);
            });
            const setCookie = buildCookie(
                guestCookieName('Takeaway'),
                token,
                cookieOpts(req, 'Lax', Math.floor(config.guestSessionTtlMs / 1000))
            );
            return send(req, res, 200, { ok: true, csrfToken, bill: billView }, { cookies: [setCookie] });
        }

        if (p === '/api/join/request') {
            if (m !== 'POST') fail('Method not allowed', 405);
            limiter.consume(`join-req:${ip}`, config.rateLimits.networkJoinMax, 600000);
            assertAllowedKeys(b, ['table'], 'join request');
            const table = requireString(b.table, 'table', { min: 1, max: 10 });
            const existing = cookies[joinCookieName(table)];
            if (typeof existing === 'string' && /^[a-f0-9]{36}\.[a-f0-9]{36}$/.test(existing)) {
                const [oldId, oldSecret] = existing.split('.');
                const state = db.readState();
                const old = joins(state).find(j => j.id === oldId && j.table === table && j.secretHash && timingSafeEqualStr(j.secretHash, sha256(oldSecret)));
                if (old && old.expiresAt > Date.now() && (pending(state, old) || old.status === 'Approved')) return send(req, res, 201, { id: old.id, expiresAt: old.expiresAt });
            }
            const id = randomToken(18);
            const secret = randomToken(18);
            const secretHash = sha256(secret);
            const nowMs = Date.now();
            const expiresAt = nowMs + JOIN_TTL_MS;

            db.updateState(s => {
                if (!validTable(s, table)) fail('Invalid table');
                const list = joins(s);
                s.joins = list.filter(j => j.expiresAt > nowMs);
                if (s.joins.filter(j => j.table === table && pending(s, j, nowMs)).length >= 15) {
                    fail('Too many pending requests for this table. Ask staff.', 429, { retryAfter: 30 });
                }
                s.joins.push({
                    id,
                    secretHash,
                    table,
                    device: cleanText(req.headers['user-agent'], 180) || 'Unknown browser',
                    sessionId: activeTable(s, table)?.id || null,
                    status: 'Pending',
                    createdAt: nowMs,
                    expiresAt
                });
            });
            emit('join', `Device approval requested · Table ${table}`);
            const setJoinCookie = buildCookie(
                joinCookieName(table),
                `${id}.${secret}`,
                cookieOpts(req, 'Lax', Math.floor(JOIN_TTL_MS / 1000))
            );
            return send(req, res, 201, { id, expiresAt }, { cookies: [setJoinCookie] });
        }

        if (p === '/api/join/status' || p === '/api/join/cancel') {
            if (m !== 'POST') fail('Method not allowed', 405);
            assertAllowedKeys(b, ['table'], 'join status');
            const table = requireString(b.table, 'table', { min: 1, max: 10 });
            const cJoinName = joinCookieName(table);
            const rawJoinCookie = cookies[cJoinName];
            if (typeof rawJoinCookie !== 'string') {
                fail('Join request expired. Try again.', 410, { clearCookie: cJoinName });
            }
            const [joinId, joinSecret] = rawJoinCookie.split('.');
            if (!/^[a-f0-9]{36}$/.test(joinId || '') || !/^[a-f0-9]{36}$/.test(joinSecret || '')) {
                fail('Join request expired. Try again.', 410, { clearCookie: cJoinName });
            }
            const joinSecretHash = sha256(joinSecret);
            limiter.consume(`join-status:${joinSecretHash}`, config.rateLimits.joinStatusMax, 600000);
            const isCancel = p.endsWith('/cancel');
            const nowMs = Date.now();
            // A pending status poll is read-only, avoiding SQLite WAL writes.
            if (!isCancel) {
                const state = db.readState();
                const j = joins(state).find(x => x.id === joinId && x.table === table && x.secretHash && timingSafeEqualStr(x.secretHash, joinSecretHash));
                if (j && pending(state, j, nowMs)) return send(req, res, 200, { status: 'Pending' });
            }

            const out = db.updateState(s => {
                if (!validTable(s, table)) fail('Invalid table');
                const j = joins(s).find(x => x.id === joinId && x.table === table && x.secretHash && timingSafeEqualStr(x.secretHash, joinSecretHash));
                if (!j) {
                    fail('Join request expired. Try again.', 410, { clearCookie: cJoinName });
                }
                if (isCancel) {
                    if (j.status === 'Pending') j.status = 'Cancelled';
                    return { status: j.status, clearJoin: true };
                }
                if (j.expiresAt <= nowMs) {
                    return { status: 'Expired', clearJoin: true };
                }
                if (j.status === 'Pending') {
                    const stillPending = pending(s, j, nowMs);
                    return { status: stillPending ? 'Pending' : 'Expired', clearJoin: !stillPending };
                }
                if (j.status === 'Approved') {
                    const x = activeTable(s, j.table);
                    const device = x?.devices?.find(d => d.id === j.deviceId && d.tokenHash === null);
                    if (!x || x.id !== j.sessionId || !device) {
                        return { status: 'Expired', clearJoin: true };
                    }
                    const deviceToken = randomToken(18);
                    const csrfToken = randomToken(18);
                    device.tokenHash = sha256(deviceToken);
                    device.csrfToken = csrfToken;
                    j.status = 'Redeemed';
                    j.redeemedAt = nowMs;
                    return {
                        status: 'Approved',
                        clearJoin: true,
                        deviceToken,
                        csrfToken,
                        bill: view(s, x)
                    };
                }
                return { status: j.status, clearJoin: j.status !== 'Pending' };
            });

            const outCookies = [];
            if (out.clearJoin) {
                outCookies.push(clearCookie(cJoinName, cookieOpts(req, 'Lax', 0)));
            }
            if (isCancel && out.status === 'Cancelled') {
                emit('update', 'Join request cancelled');
            }
            if (out.status === 'Approved') {
                outCookies.push(
                    buildCookie(
                        guestCookieName(table),
                        out.deviceToken,
                        cookieOpts(req, 'Lax', Math.floor(config.guestSessionTtlMs / 1000))
                    )
                );
                return send(req, res, 200, { status: 'Approved', csrfToken: out.csrfToken, bill: out.bill }, { cookies: outCookies });
            }
            return send(req, res, 200, { status: out.status }, { cookies: outCookies });
        }

        // Authenticated Customer Routes
        if (p === '/api/bill') {
            if (m !== 'GET') fail('Method not allowed', 405);
            const s = db.readState();
            const table = resolveRequestedTable(s, req, u, null);
            const authGuest = authenticateGuest(s, req, table, cookies);
            guestLimit("bill-read", authGuest, config.rateLimits.billReadMax, 60000);
            return send(req, res, 200, { ...view(s, authGuest.session), csrfToken: authGuest.match.record.csrfToken || '' }, { cache: 'private' });
        }

        if (p === '/api/bill/qr') {
            if (m !== 'GET') fail('Method not allowed', 405);
            const s = db.readState();
            const table = resolveRequestedTable(s, req, u, null);
            const authGuest = authenticateGuest(s, req, table, cookies);
            const v = view(s, authGuest.session);
            const pay = v.payment;
            if (authGuest.session.status !== 'Billing' || !pay || pay.status !== 'Awaiting payment' || pay.method !== 'UPI' || !pay.upi) {
                fail('No active UPI bill', 404);
            }
            const upiUri = 'upi://pay?' + new URLSearchParams({
                pa: pay.upi,
                pn: pay.payee,
                am: Number(pay.total).toFixed(2),
                cu: 'INR',
                tn: pay.id,
                tr: pay.id
            }).toString();
            return send(req, res, 200, renderQrSvg(upiUri), { kind: 'svg', contentType: 'image/svg+xml; charset=utf-8' });
        }

        if (p === '/api/session/leave') {
            if (m !== 'POST') fail('Method not allowed', 405);
            assertAllowedKeys(b, ['table'], 'leave session');
            const outCookie = db.updateState(s => {
                const table = resolveRequestedTable(s, req, u, b);
                const authGuest = authenticateGuest(s, req, table, cookies);
                verifyCsrfHeader(req, authGuest.match.record.csrfToken);
                const x = authGuest.session;
                if (x.table === 'Takeaway') {
                    x.tokenHash = null;
                    delete x.token;
                    x.csrfToken = null;
                    if (x.status === 'Open' && !s.orders.some(o => o.sessionId === x.id)) {
                        x.status = 'Closed';
                        x.closedAt = Date.now();
                    }
                } else if (Array.isArray(x.devices)) {
                    x.devices = x.devices.filter(d => d !== authGuest.match.record);
                }
                return authGuest.cookieName;
            });
            emit('update', 'Guest session left');
            return send(req, res, 200, { ok: true }, {
                cookies: [clearCookie(outCookie, cookieOpts(req, 'Lax', 0))]
            });
        }

        if (p === '/api/orders') {
            if (m !== 'POST') fail('Method not allowed', 405);
            assertAllowedKeys(b, ['table', 'requestId', 'customer', 'notes', 'items'], 'order');
            const requestId = requireString(b.requestId, 'requestId', { min: 8, max: 80, pattern: /^[A-Za-z0-9_-]{8,80}$/ });
            const customer = optionalString(b.customer, 'customer name', { max: 80 });
            const notes = optionalString(b.notes, 'special instructions', { max: 500, allowNewlines: true });
            if (!Array.isArray(b.items) || b.items.length === 0 || b.items.length > 100) {
                fail('Invalid cart');
            }

            const result = db.updateState(s => {
                const table = resolveRequestedTable(s, req, u, b);
                const authGuest = authenticateGuest(s, req, table, cookies);
                verifyCsrfHeader(req, authGuest.match.record.csrfToken);
                guestLimit("order", authGuest, config.rateLimits.orderMax, 60000);
                const x = authGuest.session;
                if (x.status !== 'Open') fail('Bill is locked. Ask staff.');
                const previous = s.orders.find(o => o.sessionId === x.id && o.requestId === requestId);
                if (previous) return { created: false, order: previous, table: x.table };
                const sessionOrderCount = s.orders.filter(o => o.sessionId === x.id).length;
                if (sessionOrderCount >= MAX_ORDERS_PER_SESSION) {
                    fail('Order limit reached for this session. Ask staff.', 429, { retryAfter: 60 });
                }

                const seen = new Set();
                const items = b.items.map(rawItem => {
                    assertAllowedKeys(rawItem, ['id', 'price', 'qty'], 'cart item');
                    const itemId = requireString(rawItem.id, 'dish id', { min: 1, max: 80, pattern: /^[a-zA-Z0-9-]{1,80}$/ });
                    if (typeof rawItem.price !== 'number' || !Number.isFinite(rawItem.price)) fail('Invalid item price');
                    if (!Number.isInteger(rawItem.qty) || rawItem.qty < 1 || rawItem.qty > 30) fail('Invalid quantity');
                    if (seen.has(itemId)) fail('Duplicate item in cart');
                    seen.add(itemId);
                    const d = s.menu.find(dish => dish.id === itemId);
                    if (!d || !d.available || amount(d.price) !== amount(rawItem.price)) {
                        fail('Menu changed; refresh and review your cart');
                    }
                    return { id: d.id, name: d.name, category: d.category, price: d.price, qty: rawItem.qty };
                });

                const o = {
                    id: `AB-${randomToken(6).toUpperCase()}`,
                    sessionId: x.id,
                    requestId,
                    table: x.table,
                    customer,
                    notes,
                    items,
                    total: amount(items.reduce((acc, item) => acc + item.price * item.qty, 0)),
                    status: 'New',
                    createdAt: Date.now()
                };
                s.orders.push(o);
                return { created: true, order: o, table: x.table };
            });

            if (result.created) {
                emit('order', `${result.table === 'Takeaway' ? 'Takeaway' : `Table ${result.table}`} · ₹${result.order.total}`);
                return send(req, res, 201, result.order);
            }
            return send(req, res, 200, result.order);
        }

        if (p === '/api/bill/request') {
            if (m !== 'POST') fail('Method not allowed', 405);
            assertAllowedKeys(b, ['table', 'method'], 'bill request');
            const method = requireString(b.method, 'payment method', { min: 1, max: 20 });
            if (!['UPI', 'Counter'].includes(method)) fail('Payment method unavailable');

            const out = db.updateState(s => {
                const table = resolveRequestedTable(s, req, u, b);
                const authGuest = authenticateGuest(s, req, table, cookies);
                verifyCsrfHeader(req, authGuest.match.record.csrfToken);
                guestLimit("bill-req", authGuest, config.rateLimits.billActionMax, 600000);
                const x = authGuest.session;
                if (x.status !== 'Open') fail('Bill already requested', 409);
                const v = view(s, x);
                if (v.total <= 0) fail('No payable orders');
                if (v.orders.some(o => !['Completed', 'Cancelled'].includes(o.status))) {
                    fail('Please wait until staff completes all orders');
                }
                if ((method === 'UPI' && !s.settings.upiEnabled) || (method === 'Counter' && !s.settings.counterEnabled)) {
                    fail('Payment method unavailable');
                }
                const pay = {
                    id: `BILL-${randomToken(6).toUpperCase()}`,
                    sessionId: x.id,
                    table: x.table,
                    total: v.total,
                    method,
                    upi: method === 'UPI' ? s.settings.upi : '',
                    payee: s.settings.payee,
                    status: method === 'UPI' ? 'Awaiting payment' : 'Pending verification',
                    createdAt: Date.now(),
                    reference: '',
                    items: v.orders.filter(o => o.status !== 'Cancelled').flatMap(o => o.items),
                    restaurant: s.restaurant.name,
                    ...(config.gst ? { gst: { ...config.gst } } : {})
                };
                x.status = 'Billing';
                s.payments.push(pay);
                return { bill: view(s, x), pay, table: x.table };
            });

            emit('payment', `Bill requested · ${out.table === 'Takeaway' ? 'Takeaway' : `Table ${out.table}`} · ₹${out.pay.total} · ${out.pay.method} · Not yet verified`);
            return send(req, res, 200, out.bill);
        }

        if (p === '/api/bill/submit') {
            if (m !== 'POST') fail('Method not allowed', 405);
            assertAllowedKeys(b, ['table', 'reference'], 'payment reference');
            const ref = requireString(b.reference, 'reference', { min: 6, max: 40, pattern: /^[A-Za-z0-9-]{6,40}$/ });

            const out = db.updateState(s => {
                const table = resolveRequestedTable(s, req, u, b);
                const authGuest = authenticateGuest(s, req, table, cookies);
                verifyCsrfHeader(req, authGuest.match.record.csrfToken);
                guestLimit("bill-sub", authGuest, config.rateLimits.billActionMax, 600000);
                const x = authGuest.session;
                const pay = s.payments.filter(p2 => p2.sessionId === x.id).at(-1);
                if (x.status !== 'Billing' || pay?.status !== 'Awaiting payment') {
                    fail('No pending UPI bill');
                }
                const normalizedRef = ref.toUpperCase();
                if (s.payments.some(p2 => p2.id !== pay.id && p2.reference && p2.reference.toUpperCase() === normalizedRef && ['Paid', 'Pending verification'].includes(p2.status))) {
                    fail('Reference already submitted');
                }
                pay.reference = ref;
                pay.status = 'Pending verification';
                return { bill: view(s, x), table: x.table };
            });
            emit('payment', `Payment submitted · ${out.table}`);
            return send(req, res, 200, out.bill);
        }

        if (p.startsWith('/api/')) {
            fail('Not found', 404);
        }

        // Static allowlist serving (never serves dotfiles, backups, DBs, or directory listings)
        const entry = STATIC_ALLOWLIST[p];
        if (!entry) fail('Not found', 404);
        if (m !== 'GET') fail('Method not allowed', 405);

        const file = path.resolve(config.publicDir, entry.file);
        if (!file.startsWith(config.publicDir + path.sep) || !fs.existsSync(file)) fail('Not found', 404);
        const st = fs.lstatSync(file);
        if (!st.isFile() || st.isSymbolicLink()) fail('Not found', 404);

        return send(req, res, 200, fs.readFileSync(file), {
            kind: entry.kind,
            contentType: entry.contentType,
            ...(entry.kind === 'static' ? { cache: 'static', compress: true } : {})
        });
    } catch (err) {
        if (!res.headersSent) {
            const status = err.status || 500;
            const payload = { error: err.status ? err.message : 'Server error', ...(err.extra?.mfaRequired ? { mfaRequired: true } : {}) };
            const clearCookies = [];
            if (err.extra?.clearCookie) {
                const sameSite = err.extra.clearCookie === 'ab_admin_session' ? 'Strict' : 'Lax';
                clearCookies.push(clearCookie(err.extra.clearCookie, cookieOpts(req, sameSite, 0)));
            }
            send(req, res, status, payload, {
                cookies: clearCookies,
                retryAfter: err.extra?.retryAfter
            });
        } else {
            try { res.end(); } catch {}
        }
        if (!err.status) {
            console.error('[SERVER_ERROR]', err.message);
        }
    }
});

server.requestTimeout = 30000;
server.headersTimeout = 15000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 64;

server.listen(config.port, config.host, () => {
    runBackup();
    if (config.backupEnabled) setInterval(runBackup, 3600000).unref();
    console.log(`ASIAN BISTRO running at http://${config.host}:${config.port} (${config.nodeEnv}) | Push: ${Boolean(push)} | MFA: ${Boolean(config.adminTotpSecret)}`);
});
