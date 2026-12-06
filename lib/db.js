'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { randomToken, sha256 } = require('./auth');

const CATEGORY_PHOTOS = {
    'Soup': '1618841557871-b4664fbf0cb3',
    'Salad': '1561466273-c13f88329aa0',
    'Starters': '1761315413537-b7bf6248050e',
    'Edamame & Asparagus': '1561466273-c13f88329aa0',
    'Dimsum': '1670300522639-ce378e5d23a1',
    'Sushi': '1761315413537-b7bf6248050e',
    'Bao': '1670300522639-ce378e5d23a1',
    'Rice': '1697685153869-9f6b363e8902',
    'Noodles': '1618841557871-b4664fbf0cb3',
    'Main Course': '1697685153869-9f6b363e8902',
    'Dessert': '1766413580427-88906bbd722d',
    'Beverages': '1777259277658-8b89aec4f004',
    'Quenchers': '1777259277658-8b89aec4f004',
    "Chef's Special": '1697685153869-9f6b363e8902'
};

const unsplashUrl = id => `https://images.unsplash.com/photo-${id}?auto=format&fit=crop&w=480&q=75`;

function openDatabase(dataDir) {
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dataDir, 0o700); } catch {}
    const photosDir = path.join(dataDir, 'photos');
    fs.mkdirSync(photosDir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(photosDir, 0o700); } catch {}

    const dbPath = path.join(dataDir, 'v4.sqlite');
    const db = new DatabaseSync(dbPath);
    try { fs.chmodSync(dbPath, 0o600); } catch {}

    db.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA secure_delete = ON;
        CREATE TABLE IF NOT EXISTS state (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            body TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            csrf_token TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            idle_expires_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            ip_hash TEXT NOT NULL,
            user_agent TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at INTEGER NOT NULL,
            severity TEXT NOT NULL,
            event TEXT NOT NULL,
            ip_hash TEXT NOT NULL,
            details TEXT NOT NULL
        );
    `);

    const exists = db.prepare('SELECT id FROM state WHERE id = 1').get();
    if (!exists) {
        const r = JSON.parse(fs.readFileSync(path.join(dataDir, 'restaurant.json'), 'utf8'));
        const old = JSON.parse(fs.readFileSync(path.join(dataDir, 'orders.json'), 'utf8'));
        const initial = {
            restaurant: {
                name: r.restaurantName,
                tagline: r.tagline,
                phone: r.phone,
                tableCount: r.tableCount
            },
            menu: r.menu.flatMap(c => c.items.map(name => ({
                id: randomToken(18),
                name,
                category: c.category,
                price: c.price,
                available: true,
                image: unsplashUrl(CATEGORY_PHOTOS[c.category] || CATEGORY_PHOTOS.Starters),
                demo: true
            }))),
            orders: old.map(o => ({ ...o, legacy: true })),
            sessions: [],
            payments: [],
            settings: {
                upi: '',
                payee: r.restaurantName,
                upiEnabled: false,
                counterEnabled: true
            },
            audit: [],
            subscriptions: [],
            vapid: null,
            joins: []
        };
        db.prepare('INSERT INTO state (id, body) VALUES (1, ?)').run(JSON.stringify(initial));
    }

    const selectState = db.prepare('SELECT body FROM state WHERE id = 1');
    const upsertState = db.prepare('INSERT INTO state (id, body) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body');

    function readState() {
        return JSON.parse(selectState.get().body);
    }

    function updateState(mutator) {
        db.exec('BEGIN IMMEDIATE');
        try {
            const state = JSON.parse(selectState.get().body);
            const result = mutator(state);
            upsertState.run(JSON.stringify(state));
            db.exec('COMMIT');
            return result;
        } catch (err) {
            try { db.exec('ROLLBACK'); } catch {}
            throw err;
        }
    }

    // One-time credential cleanup, safe to re-run; do not change orders or payments.
    const previousState = readState();
    const legacy = previousState.sessions.some(x => Object.hasOwn(x, 'token') || Object.hasOwn(x, 'code') || (x.devices || []).some(d => Object.hasOwn(d, 'token'))) || (previousState.joins || []).some(j => Object.hasOwn(j, 'secret') || Object.hasOwn(j, 'deviceToken'));
    if (legacy) updateState(s => {
        for (const x of s.sessions) {
            delete x.token; delete x.code;
            for (const d of (x.devices || [])) delete d.token;
        }
        for (const j of (s.joins || [])) {
            if (Object.hasOwn(j, 'secret')) { delete j.secret; if (!j.secretHash) j.status = 'Expired'; }
            delete j.deviceToken;
        }
    });

    if (legacy) { try { db.exec("PRAGMA wal_checkpoint(TRUNCATE)"); } catch {} }

    const insertAdminSess = db.prepare(`
        INSERT INTO admin_sessions (token_hash, csrf_token, created_at, last_seen_at, idle_expires_at, expires_at, ip_hash, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const selectAdminSess = db.prepare('SELECT * FROM admin_sessions WHERE token_hash = ?');
    const touchAdminSess = db.prepare('UPDATE admin_sessions SET last_seen_at = ?, idle_expires_at = ? WHERE token_hash = ?');
    const deleteAdminSess = db.prepare('DELETE FROM admin_sessions WHERE token_hash = ?');
    const deleteOtherAdminSess = db.prepare('DELETE FROM admin_sessions WHERE token_hash != ?');
    const pruneAdminSess = db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ? OR idle_expires_at <= ?');
    const capAdminSess = db.prepare(`
        DELETE FROM admin_sessions WHERE token_hash NOT IN (
            SELECT token_hash FROM admin_sessions ORDER BY last_seen_at DESC LIMIT 10
        )
    `);

    function createAdminSession({ ipHash, userAgent, ttlMs, idleTtlMs, nowMs = Date.now() }) {
        pruneAdminSess.run(nowMs, nowMs);
        const token = randomToken(32);
        const tokenHash = sha256(token);
        const csrfToken = randomToken(24);
        insertAdminSess.run(
            tokenHash,
            csrfToken,
            nowMs,
            nowMs,
            nowMs + idleTtlMs,
            nowMs + ttlMs,
            ipHash,
            String(userAgent || '').slice(0, 120)
        );
        capAdminSess.run();
        return { token, tokenHash, csrfToken };
    }

    function getAdminSession(rawToken, nowMs = Date.now()) {
        if (typeof rawToken !== 'string' || !/^[a-f0-9]{64}$/.test(rawToken)) return null;
        const tokenHash = sha256(rawToken);
        const row = selectAdminSess.get(tokenHash);
        if (!row) return null;
        if (row.expires_at <= nowMs || row.idle_expires_at <= nowMs) {
            deleteAdminSess.run(tokenHash);
            return null;
        }
        return row;
    }

    function refreshAdminSession(tokenHash, idleTtlMs, nowMs = Date.now()) {
        touchAdminSess.run(nowMs, nowMs + idleTtlMs, tokenHash);
    }

    function revokeAdminSession(rawToken) {
        if (typeof rawToken !== 'string' || !/^[a-f0-9]{64}$/.test(rawToken)) return null;
        const tokenHash = sha256(rawToken);
        deleteAdminSess.run(tokenHash);
        return tokenHash;
    }

    function revokeOtherAdminSessions(keepTokenHash) {
        deleteOtherAdminSess.run(keepTokenHash);
    }

    function pruneExpiredAdminSessions(nowMs = Date.now()) {
        pruneAdminSess.run(nowMs, nowMs);
    }

    const insertSecEvent = db.prepare('INSERT INTO security_events (at, severity, event, ip_hash, details) VALUES (?, ?, ?, ?, ?)');
    const pruneSecEvents = db.prepare('DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 5000)');

    function logSecurityEvent(severity, event, ipHash, details = {}) {
        const at = Date.now();
        const safeDetails = JSON.stringify(details).slice(0, 1000);
        try {
            insertSecEvent.run(at, severity, event, ipHash || 'system', safeDetails);
            pruneSecEvents.run();
        } catch {}
        const line = JSON.stringify({ at: new Date(at).toISOString(), severity, event, ipHash: ipHash || 'system', ...details });
        if (severity === 'CRITICAL' || severity === 'HIGH' || severity === 'WARN') {
            console.warn('[SECURITY]', line);
        } else {
            console.info('[SECURITY]', line);
        }
    }

    return {
        db,
        dbPath,
        photosDir,
        readState,
        updateState,
        createAdminSession,
        getAdminSession,
        refreshAdminSession,
        revokeAdminSession,
        revokeOtherAdminSessions,
        pruneExpiredAdminSessions,
        logSecurityEvent
    };
}

module.exports = { openDatabase };
