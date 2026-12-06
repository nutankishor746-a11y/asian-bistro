'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { gstConfig } = require('./gst');
const { validatePasswordStrength, hashPassword, decodeBase32 } = require('./auth');

function loadEnvFile(rootDir) {
    const envPath = path.join(rootDir, '.env');
    if (!fs.existsSync(envPath)) return;
    if (typeof process.loadEnvFile === 'function') {
        process.loadEnvFile(envPath);
        return;
    }
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq <= 0) continue;
        const key = trimmed.slice(0, eq).trim();
        if (!/^[A-Z0-9_]+$/.test(key) || Object.prototype.hasOwnProperty.call(process.env, key)) continue;
        let val = trimmed.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
        }
        process.env[key] = val;
    }
}

function parseBool(val, defaultValue = false) {
    if (val === undefined || val === '') return defaultValue;
    const s = String(val).trim().toLowerCase();
    if (['1', 'true', 'yes', 'on'].includes(s)) return true;
    if (['0', 'false', 'no', 'off'].includes(s)) return false;
    throw new Error(`Invalid boolean value: ${val}`);
}

function parsePosInt(val, defaultValue, min = 1, max = Number.MAX_SAFE_INTEGER, name = 'value') {
    if (val === undefined || val === '') return defaultValue;
    const n = Number(val);
    if (!Number.isInteger(n) || n < min || n > max) {
        throw new Error(`${name} must be an integer between ${min} and ${max}`);
    }
    return n;
}

function parseOrigins(raw) {
    if (!raw || !raw.trim()) return [];
    const out = [];
    for (const entry of raw.split(',')) {
        const trimmed = entry.trim();
        if (!trimmed) continue;
        if (trimmed === '*') throw new Error('Wildcard "*" is not allowed in ALLOWED_ORIGINS');
        let u;
        try {
            u = new URL(trimmed);
        } catch {
            throw new Error(`Invalid origin in ALLOWED_ORIGINS: ${trimmed}`);
        }
        if (!['http:', 'https:'].includes(u.protocol) || u.pathname !== '/' || u.search || u.hash) {
            throw new Error(`Origin in ALLOWED_ORIGINS must be protocol+host(+port) only: ${trimmed}`);
        }
        out.push(u.origin);
    }
    return out;
}

function parseHosts(raw) {
    if (!raw || !raw.trim()) return [];
    return raw.split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
}

function parseTrustProxy(raw) {
    if (raw === undefined || raw === '') return 0;
    const s = String(raw).trim().toLowerCase();
    if (['false', '0', 'no', 'off'].includes(s)) return 0;
    if (['true', 'yes', 'on'].includes(s)) return 1;
    const hops = Number(s);
    if (!Number.isInteger(hops) || hops < 0 || hops > 10) {
        throw new Error('TRUST_PROXY must be false, true, or an integer 0..10');
    }
    return hops;
}

function loadConfig(rootDir) {
    if (process.env.AB_SKIP_ENV_FILE !== 'true') loadEnvFile(rootDir);

    const nodeEnv = (process.env.NODE_ENV || 'development').trim().toLowerCase();
    const isProd = nodeEnv === 'production';
    const host = (process.env.HOST || '127.0.0.1').trim();
    const port = parsePosInt(process.env.PORT, 3001, 1, 65535, 'PORT');
    const dataDir = path.resolve(rootDir, process.env.DATA_DIR || path.join(rootDir, 'data'));
    const publicDir = path.join(rootDir, 'public');

    const envHash = (process.env.ADMIN_PASSWORD_HASH || '').trim();
    const envPassword = process.env.ADMIN_PASSWORD || 'nutankishor123';
    let adminPasswordHash = '';

    if (envHash) {
        if (!/^\$(argon2id|scrypt)\$/.test(envHash)) {
            throw new Error('ADMIN_PASSWORD_HASH must be an Argon2id ($argon2id$...) or Scrypt ($scrypt$...) hash');
        }
        adminPasswordHash = envHash;
    } else if (envPassword) {
        validatePasswordStrength(envPassword);
        adminPasswordHash = hashPassword(envPassword);
    } else {
        throw new Error(
            'Missing admin credentials: set ADMIN_PASSWORD_HASH (recommended) or ADMIN_PASSWORD (12+ characters) in environment or .env. ' +
            'Run "npm run hash-password" to generate a secure Argon2id hash.'
        );
    }

    let sessionSecret = (process.env.SESSION_SECRET || '').trim();
    if (isProd && sessionSecret.length < 32) {
        throw new Error('SESSION_SECRET must be set to at least 32 characters in production');
    }
    if (!sessionSecret) {
        sessionSecret = crypto.randomBytes(32).toString('hex');
    }

    const adminTotpSecret = (process.env.ADMIN_TOTP_SECRET || '').trim();
    if (adminTotpSecret) {
        const decoded = decodeBase32(adminTotpSecret);
        if (decoded.length < 10) {
            throw new Error('ADMIN_TOTP_SECRET must decode to at least 80 bits');
        }
    }

    if (parseBool(process.env.REQUIRE_MFA, false) && !adminTotpSecret) throw Error("Production setup requires ADMIN_TOTP_SECRET");
    const requireHttps = parseBool(process.env.REQUIRE_HTTPS, isProd);
    if (isProd && !requireHttps) throw Error("Production requires HTTPS");
    if (isProd && requireHttps) {
        if (!envHash || !adminTotpSecret) throw Error("HTTPS production requires ADMIN_PASSWORD_HASH and ADMIN_TOTP_SECRET");
        if (host !== "127.0.0.1" && host !== "::1") throw Error("Bind Node to loopback behind trusted HTTPS reverse proxy");
        if (parseTrustProxy(process.env.TRUST_PROXY) !== 1 || !parseHosts(process.env.ALLOWED_HOSTS).length || !parseOrigins(process.env.ALLOWED_ORIGINS).length) throw Error("Set TRUST_PROXY=1, exact ALLOWED_HOSTS and HTTPS ALLOWED_ORIGINS");
        if (parseOrigins(process.env.ALLOWED_ORIGINS).some(x => !x.startsWith("https://"))) throw Error("Production origins must use HTTPS");
    }
    const credentialEpoch = crypto.createHash("sha256").update(JSON.stringify([envHash || crypto.createHmac("sha256", sessionSecret).update(envPassword).digest("hex"), adminTotpSecret])).digest("hex");

    const vapidSubject = (process.env.VAPID_SUBJECT || '').trim();
    if (vapidSubject) {
        let vu;
        try {
            vu = new URL(vapidSubject);
        } catch {
            throw new Error('VAPID_SUBJECT must be a valid mailto: or https: URL');
        }
        if (!['mailto:', 'https:'].includes(vu.protocol)) {
            throw new Error('VAPID_SUBJECT must start with mailto: or https:');
        }
    }

    return {
        credentialEpoch,
        gst: gstConfig(process.env),
        nodeEnv,
        isProd,
        host,
        port,
        dataDir,
        publicDir,
        adminPasswordHash,
        sessionSecret,
        adminTotpSecret,
        trustProxyHops: parseTrustProxy(process.env.TRUST_PROXY),
        allowedOrigins: parseOrigins(process.env.ALLOWED_ORIGINS),
        allowedHosts: parseHosts(process.env.ALLOWED_HOSTS),
        enableHsts: parseBool(process.env.ENABLE_HSTS, isProd),
        vapidSubject: vapidSubject || 'mailto:admin@example.com',
        vapidSubjectConfigured: Boolean(vapidSubject),
        adminSessionTtlMs: parsePosInt(process.env.ADMIN_SESSION_TTL_HOURS, 12, 1, 72, 'ADMIN_SESSION_TTL_HOURS') * 3600000,
        adminIdleTtlMs: parsePosInt(process.env.ADMIN_IDLE_TIMEOUT_MINUTES, 120, 5, 1440, 'ADMIN_IDLE_TIMEOUT_MINUTES') * 60000,
        guestReceiptTtlMs: parsePosInt(process.env.GUEST_RECEIPT_TTL_MINUTES, 15, 1, 120, 'GUEST_RECEIPT_TTL_MINUTES') * 60000,
        guestSessionTtlMs: parsePosInt(process.env.GUEST_SESSION_TTL_HOURS, 24, 1, 72, 'GUEST_SESSION_TTL_HOURS') * 3600000,
        requireHttps,
        backupEnabled: parseBool(process.env.BACKUP_ENABLED, true),
        backupDir: path.resolve(rootDir, process.env.BACKUP_DIR || path.join(rootDir, 'backups')),
        backupHours: parsePosInt(process.env.BACKUP_INTERVAL_HOURS, 24, 1, 168, 'BACKUP_INTERVAL_HOURS'),
        backupKeep: parsePosInt(process.env.BACKUP_KEEP, 14, 2, 365, 'BACKUP_KEEP'),
        rateLimits: {
            networkMax: parsePosInt(process.env.RATE_NETWORK_MAX, 6000, 100, 50000, 'RATE_NETWORK_MAX'),
            networkJoinMax: parsePosInt(process.env.RATE_NETWORK_JOIN_MAX, 300, 10, 5000, 'RATE_NETWORK_JOIN_MAX'),
            billReadMax: parsePosInt(process.env.RATE_BILL_READ_MAX, 60, 10, 600, 'RATE_BILL_READ_MAX'),
            loginIpMax: parsePosInt(process.env.RATE_LOGIN_MAX, 5, 1, 100, 'RATE_LOGIN_MAX'),
            loginIpWindowMs: parsePosInt(process.env.RATE_LOGIN_WINDOW_MS, 900000, 1000, 86400000, 'RATE_LOGIN_WINDOW_MS'),
            loginGlobalMax: parsePosInt(process.env.RATE_GLOBAL_LOGIN_MAX, 25, 3, 500, 'RATE_GLOBAL_LOGIN_MAX'),
            loginGlobalWindowMs: parsePosInt(process.env.RATE_GLOBAL_LOGIN_WINDOW_MS, 900000, 1000, 86400000, 'RATE_GLOBAL_LOGIN_WINDOW_MS'),
            paymentSettingsMax: parsePosInt(process.env.RATE_PAYMENT_SETTINGS_MAX, 5, 1, 100, 'RATE_PAYMENT_SETTINGS_MAX'),
            joinMax: parsePosInt(process.env.RATE_JOIN_MAX, 15, 1, 500, 'RATE_JOIN_MAX'),
            joinRequestMax: parsePosInt(process.env.RATE_JOIN_REQUEST_MAX, 10, 1, 500, 'RATE_JOIN_REQUEST_MAX'),
            joinStatusMax: parsePosInt(process.env.RATE_JOIN_STATUS_MAX, 180, 10, 2000, 'RATE_JOIN_STATUS_MAX'),
            orderMax: parsePosInt(process.env.RATE_ORDER_MAX, 30, 1, 500, 'RATE_ORDER_MAX'),
            billActionMax: parsePosInt(process.env.RATE_BILL_MAX, 20, 1, 500, 'RATE_BILL_MAX'),
            adminActionMax: parsePosInt(process.env.RATE_ADMIN_MAX, 240, 10, 5000, 'RATE_ADMIN_MAX'),
            publicApiMax: parsePosInt(process.env.RATE_PUBLIC_MAX, 2400, 10, 50000, 'RATE_PUBLIC_MAX')
        }
    };
}

module.exports = { loadConfig };
