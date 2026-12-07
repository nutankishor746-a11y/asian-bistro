'use strict';

const ALLOWED_PUSH_HOSTS = [
    'fcm.googleapis.com',
    'updates.push.services.mozilla.com',
    'web.push.apple.com',
    'wns.windows.com',
    'notify.windows.com'
];

const ORDER_STATUSES = ['New', 'Accepted', 'Preparing', 'Ready', 'Completed', 'Cancelled'];

function fail(msg, status = 400, extra = undefined) {
    const err = new Error(msg);
    err.status = status;
    if (extra) err.extra = extra;
    throw err;
}

function isPlainObject(val) {
    return val !== null && typeof val === 'object' && !Array.isArray(val) && Object.getPrototypeOf(val) === Object.prototype;
}

function hasForbiddenKeys(val, depth = 0) {
    if (depth > 12) fail('Request structure too deeply nested', 400);
    if (Array.isArray(val)) {
        for (const item of val) {
            if (hasForbiddenKeys(item, depth + 1)) return true;
        }
        return false;
    }
    if (val !== null && typeof val === 'object') {
        for (const key of Object.getOwnPropertyNames(val)) {
            if (key === '__proto__' || key === 'constructor' || key === 'prototype') return true;
            if (hasForbiddenKeys(val[key], depth + 1)) return true;
        }
    }
    return false;
}

function assertAllowedKeys(obj, allowed, context = 'request') {
    if (!isPlainObject(obj)) fail(`Invalid ${context} payload`);
    const allowedSet = new Set(allowed);
    for (const key of Object.keys(obj)) {
        if (!allowedSet.has(key)) {
            fail(`Unexpected field "${key}" in ${context}`, 400);
        }
    }
}

function cleanText(val, maxLen = 100, allowNewlines = false) {
    let s = String(val ?? '');
    s = allowNewlines
        ? s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
        : s.replace(/[\u0000-\u001F\u007F]/g, ' ');
    return s.trim().slice(0, maxLen);
}

function requireString(val, field, opts = {}) {
    if (typeof val !== 'string') fail(`${field} must be a string`);
    const cleaned = cleanText(val, opts.max ?? 200, Boolean(opts.allowNewlines));
    if (opts.min !== undefined && cleaned.length < opts.min) {
        fail(`${field} is required`);
    }
    if (opts.pattern && !opts.pattern.test(cleaned)) {
        fail(`Invalid ${field}`);
    }
    return cleaned;
}

function optionalString(val, field, opts = {}) {
    if (val === undefined || val === null) return '';
    return requireString(val, field, { ...opts, min: undefined });
}

function amount(n) {
    return Math.round(Number(n) * 100) / 100;
}

function isPrivateOrLocalHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
    if (h === '::1' || h === '::' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
    const mapped = h.startsWith('::ffff:') ? h.slice(7) : h;
    const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(mapped);
    if (ipv4) {
        const [, a, b] = ipv4.map(Number);
        if (a === 0 || a === 10 || a === 127) return true;
        if (a === 169 && b === 254) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 100 && b >= 64 && b <= 127) return true;
    }
    return false;
}

function validateHttpsImageUrl(raw) {
    if (typeof raw !== 'string' || raw.length > 1000 || /[\s<>"']/.test(raw)) {
        fail('Invalid image URL');
    }
    let u;
    try {
        u = new URL(raw);
    } catch {
        fail('Invalid image URL');
    }
    if (u.protocol !== 'https:' || u.username || u.password || isPrivateOrLocalHost(u.hostname)) {
        fail('Image URL must be a public HTTPS URL');
    }
    return u.href;
}

function validateJpegUpload(raw) {
    if (typeof raw !== 'string') fail('Invalid image data');
    if (raw.length > 1400000) fail('Uploaded image is too large');
    const match = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(raw);
    if (!match) fail('Upload JPEG using the admin editor');
    const bytes = Buffer.from(match[1], 'base64');
    if (bytes.length < 16 || bytes.length > 1000000) fail('Invalid image size');
    if (bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) {
        fail('Invalid JPEG image');
    }
    return bytes;
}

function validateDishUpload(raw) {
    if (typeof raw !== 'string' || raw.length > 1400000) fail('Invalid image data');
    if (raw.startsWith('data:image/jpeg;')) return { bytes: validateJpegUpload(raw), extension: 'jpg' };
    const match = /^data:image\/webp;base64,([A-Za-z0-9+/=]+)$/.exec(raw);
    if (!match) fail('Upload JPEG or WebP using the admin editor');
    const bytes = Buffer.from(match[1], 'base64');
    if (bytes.length < 20 || bytes.length > 1000000 || bytes.toString('ascii', 0, 4) !== 'RIFF' ||
        bytes.toString('ascii', 8, 12) !== 'WEBP' || bytes.readUInt32LE(4) + 8 !== bytes.length) fail('Invalid WebP image');
    let pos = 12, image = false;
    while (pos + 8 <= bytes.length) {
        const type = bytes.toString('ascii', pos, pos + 4);
        const len = bytes.readUInt32LE(pos + 4);
        if (pos + 8 + len + (len % 2) > bytes.length) fail('Invalid WebP chunk');
        if (type === 'VP8 ' || type === 'VP8L') image = len > 0;
        if (type === 'ANIM' || type === 'ANMF') fail('Animated WebP not supported');
        pos += 8 + len + (len % 2);
    }
    if (!image || pos !== bytes.length) fail('Invalid WebP image');
    return { bytes, extension: 'webp' };
}

function validateQrUrl(raw) {
    if (typeof raw !== 'string' || !raw || raw.length > 450) fail('Invalid QR URL');
    let u;
    try {
        u = new URL(raw);
    } catch {
        fail('Invalid QR URL');
    }
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) {
        fail('QR URL must use http or https without embedded credentials');
    }
    return u.href;
}

function validatePushSubscription(sub) {
    assertAllowedKeys(sub, ['endpoint', 'expirationTime', 'keys'], 'push subscription');
    if (typeof sub.endpoint !== 'string' || sub.endpoint.length > 1000) fail('Invalid subscription endpoint');
    let ep;
    try {
        ep = new URL(sub.endpoint);
    } catch {
        fail('Invalid subscription endpoint');
    }
    const allowedHost = ALLOWED_PUSH_HOSTS.some(h => ep.hostname === h || ep.hostname.endsWith('.' + h));
    if (ep.protocol !== 'https:' || ep.port !== '' || ep.username || ep.password || !allowedHost) {
        fail('Unsupported push endpoint');
    }
    assertAllowedKeys(sub.keys, ['p256dh', 'auth'], 'push subscription keys');
    const p256dh = requireString(sub.keys.p256dh, 'p256dh', { min: 16, max: 200, pattern: /^[A-Za-z0-9_-]+={0,2}$/ });
    const auth = requireString(sub.keys.auth, 'auth', { min: 12, max: 120, pattern: /^[A-Za-z0-9_-]+={0,2}$/ });
    return {
        endpoint: ep.href,
        expirationTime: typeof sub.expirationTime === 'number' && Number.isFinite(sub.expirationTime) ? sub.expirationTime : null,
        keys: { p256dh, auth }
    };
}

async function parseJsonBody(req, maxBytes = 16384) {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    if (!contentType.startsWith('application/json')) {
        fail('Content-Type must be application/json', 415);
    }
    const contentLength = req.headers['content-length'];
    if (contentLength !== undefined) {
        const declared = Number(contentLength);
        if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
            fail('Request too large', 413);
        }
    }
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
        total += chunk.length;
        if (total > maxBytes) fail('Request too large', 413);
        chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString('utf8');
    if (!raw.trim()) return {};
    let parsed;
    try {
        parsed = JSON.parse(raw);
    } catch {
        fail('Invalid JSON', 400);
    }
    if (!isPlainObject(parsed)) {
        fail('JSON body must be an object', 400);
    }
    if (hasForbiddenKeys(parsed)) {
        fail('Disallowed key in JSON body', 400);
    }
    return parsed;
}

module.exports = {
    ORDER_STATUSES,
    fail,
    isPlainObject,
    assertAllowedKeys,
    cleanText,
    requireString,
    optionalString,
    amount,
    validateHttpsImageUrl,
    validateJpegUpload,
    validateDishUpload,
    validateQrUrl,
    validatePushSubscription,
    parseJsonBody
};
