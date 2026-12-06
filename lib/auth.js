'use strict';

const crypto = require('node:crypto');

const WEAK_PASSWORDS = new Set([
    'password',
    'password123',
    'password1234',
    'admin',
    'admin123',
    'admin123456',
    'administrator',
    '123456',
    '12345678',
    '123456789012',
    'qwerty123456',
    'letmein12345',
    'welcome12345',
    'kishor123',
    'local-demo-change-me',
    'changeme1234',
    'asianbistro',
    'asianbistro123'
]);

function sha256(value) {
    return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function randomToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString('hex');
}

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a, 'utf8');
    const bufB = Buffer.from(b, 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function validatePasswordStrength(password) {
    if (typeof password !== 'string') {
        throw new Error('Admin password must be a string');
    }
    if (password.length < 12 || password.length > 256) {
        throw new Error('Admin password must be 12 to 256 characters long');
    }
    const normalized = password.trim().toLowerCase();
    if (WEAK_PASSWORDS.has(normalized)) {
        throw new Error('Admin password is in the weak/demo password blocklist; choose a unique strong password');
    }
    if (/^(.)\1+$/.test(password)) {
        throw new Error('Admin password must not consist of a single repeated character');
    }
    const uniqueChars = new Set(password).size;
    let classes = 0;
    if (/[a-z]/.test(password)) classes++;
    if (/[A-Z]/.test(password)) classes++;
    if (/[0-9]/.test(password)) classes++;
    if (/[^a-zA-Z0-9]/.test(password)) classes++;
    if (classes < 2 && !(password.length >= 16 && uniqueChars >= 6)) {
        throw new Error('Admin password must mix at least 2 character types (letters, numbers, symbols) or be a 16+ char passphrase');
    }
}

function hashPassword(plain) {
    const salt = crypto.randomBytes(16);
    if (typeof crypto.argon2Sync === 'function') {
        const memory = 65536;
        const passes = 3;
        const parallelism = 1;
        const tagLength = 32;
        const hash = crypto.argon2Sync('argon2id', {
            message: Buffer.from(plain, 'utf8'),
            nonce: salt,
            parallelism,
            tagLength,
            memory,
            passes
        });
        return `$argon2id$v=19$m=${memory},t=${passes},p=${parallelism}$${salt.toString('base64')}$${hash.toString('base64')}`;
    }
    const N = 32768;
    const r = 8;
    const p = 1;
    const key = crypto.scryptSync(plain, salt, 32, { N, r, p, maxmem: 64 * 1024 * 1024 });
    return `$scrypt$N=${N},r=${r},p=${p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

function verifyPassword(plain, storedHash) {
    if (typeof plain !== 'string' || typeof storedHash !== 'string' || plain.length === 0 || plain.length > 256) {
        return false;
    }
    try {
        const parts = storedHash.split('$');
        if (parts[1] === 'argon2id' && parts.length === 6 && typeof crypto.argon2Sync === 'function') {
            if (parts[2] !== 'v=19') return false;
            const params = Object.fromEntries(parts[3].split(',').map(kv => kv.split('=')));
            const memory = Number(params.m);
            const passes = Number(params.t);
            const parallelism = Number(params.p);
            if (!Number.isInteger(memory) || !Number.isInteger(passes) || !Number.isInteger(parallelism)) return false;
            if (memory < 8192 || memory > 262144 || passes < 1 || passes > 16 || parallelism < 1 || parallelism > 8) return false;
            const salt = Buffer.from(parts[4], 'base64');
            const expected = Buffer.from(parts[5], 'base64');
            if (salt.length < 8 || expected.length < 16 || expected.length > 64) return false;
            const actual = crypto.argon2Sync('argon2id', {
                message: Buffer.from(plain, 'utf8'),
                nonce: salt,
                parallelism,
                tagLength: expected.length,
                memory,
                passes
            });
            return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
        }
        if (parts[1] === 'scrypt' && parts.length === 5) {
            const params = Object.fromEntries(parts[2].split(',').map(kv => kv.split('=')));
            const N = Number(params.N);
            const r = Number(params.r);
            const p = Number(params.p);
            if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
            if (N < 16384 || N > 131072 || r < 1 || r > 16 || p < 1 || p > 8) return false;
            const salt = Buffer.from(parts[3], 'base64');
            const expected = Buffer.from(parts[4], 'base64');
            if (salt.length < 8 || expected.length < 16 || expected.length > 64) return false;
            const actual = crypto.scryptSync(plain, salt, expected.length, { N, r, p, maxmem: 128 * 1024 * 1024 });
            return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
        }
        return false;
    } catch {
        return false;
    }
}

function decodeBase32(input) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = String(input || '').toUpperCase().replace(/[\s=-]+/g, '');
    if (!clean || !/^[A-Z2-7]+$/.test(clean)) {
        throw new Error('Invalid Base32 TOTP secret');
    }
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
    return Buffer.from(bytes);
}

function generateTotpAtStep(secretBuf, step) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const hmac = crypto.createHmac('sha1', secretBuf).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binCode = ((hmac[offset] & 0x7f) << 24)
        | ((hmac[offset + 1] & 0xff) << 16)
        | ((hmac[offset + 2] & 0xff) << 8)
        | (hmac[offset + 3] & 0xff);
    return String(binCode % 1000000).padStart(6, '0');
}

function verifyTotp(secretBase32, code, usedSteps, nowMs = Date.now()) {
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return false;
    const secretBuf = decodeBase32(secretBase32);
    const currentStep = Math.floor(nowMs / 30000);
    for (const [k, exp] of usedSteps) {
        if (exp < nowMs) usedSteps.delete(k);
    }
    for (const delta of [-1, 0, 1]) {
        const step = currentStep + delta;
        if (step < 0) continue;
        const candidate = generateTotpAtStep(secretBuf, step);
        if (timingSafeEqualStr(code, candidate)) {
            const stepKey = String(step);
            if (usedSteps.has(stepKey)) return false;
            usedSteps.set(stepKey, nowMs + 120000);
            return true;
        }
    }
    return false;
}

function parseCookies(req) {
    const raw = req.headers.cookie;
    const out = Object.create(null);
    if (!raw || typeof raw !== 'string') return out;
    for (const part of raw.split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const name = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        if (!name || name === '__proto__' || name === 'constructor' || name === 'prototype') continue;
        try {
            out[name] = decodeURIComponent(val);
        } catch {
            out[name] = val;
        }
    }
    return out;
}

function buildCookie(name, value, options = {}) {
    const parts = [`${name}=${encodeURIComponent(value)}`];
    parts.push(`Path=${options.path || '/'}`);
    if (options.httpOnly !== false) parts.push('HttpOnly');
    if (options.sameSite) parts.push(`SameSite=${options.sameSite}`);
    if (options.secure) parts.push('Secure');
    if (typeof options.maxAge === 'number') parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
    return parts.join('; ');
}

function clearCookie(name, options = {}) {
    return buildCookie(name, '', { ...options, maxAge: 0 });
}

module.exports = {
    sha256,
    randomToken,
    timingSafeEqualStr,
    validatePasswordStrength,
    hashPassword,
    verifyPassword,
    decodeBase32,
    verifyTotp,
    parseCookies,
    buildCookie,
    clearCookie
};
