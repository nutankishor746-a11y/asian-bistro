'use strict';

const { sha256, timingSafeEqualStr } = require('./auth');
const { fail } = require('./validate');

function normalizeIp(raw) {
    if (!raw || typeof raw !== 'string') return 'unknown';
    let ip = raw.trim();
    if (ip.startsWith('::ffff:')) ip = ip.slice(7);
    return ip.slice(0, 64) || 'unknown';
}

function getClientIp(req, config) {
    const remote = normalizeIp(req.socket?.remoteAddress);
    if (!config.trustProxyHops) return remote;
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff !== 'string' || !xff.trim()) return remote;
    const hops = xff.split(',').map(s => normalizeIp(s)).filter(Boolean);
    if (!hops.length) return remote;
    const idx = Math.max(0, hops.length - config.trustProxyHops);
    return hops[idx] || remote;
}

function isHttps(req, config) {
    if (req.socket?.encrypted) return true;
    if (config.trustProxyHops > 0) {
        const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
        if (proto === 'https') return true;
    }
    return false;
}

function validateHostAndOrigin(req, config, method) {
    const hostHeader = String(req.headers.host || '').trim().toLowerCase();
    if (!hostHeader || hostHeader.length > 255 || /[\s/\\@<>'"]/.test(hostHeader)) {
        fail('Invalid Host header', 400);
    }
    if (config.allowedHosts.length > 0 && !config.allowedHosts.includes(hostHeader)) {
        fail('Untrusted Host header', 403);
    }

    const expectedProto = isHttps(req, config) ? 'https' : 'http';
    const expectedOrigin = `${expectedProto}://${hostHeader}`;
    const originHeader = req.headers.origin;

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        if (typeof originHeader === 'string' && originHeader.length > 0) {
            if (originHeader !== expectedOrigin && !config.allowedOrigins.includes(originHeader)) {
                fail('Cross-origin request denied', 403);
            }
        }
        const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
        if (fetchSite === 'cross-site' && (!originHeader || !config.allowedOrigins.includes(originHeader))) {
            fail('Cross-site request denied', 403);
        }
    }

    return { expectedOrigin, originHeader };
}

function applyCors(req, res, config, originHeader) {
    if (!originHeader || !config.allowedOrigins.includes(originHeader)) {
        return false;
    }
    res.setHeader('Access-Control-Allow-Origin', originHeader);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token, X-Table');
    res.setHeader('Access-Control-Max-Age', '600');
    return true;
}

function buildHeaders(req, config, opts = {}) {
    const https = isHttps(req, config);
    const kind = opts.kind || 'api'; // 'html' | 'static' | 'svg' | 'api' | 'sse' | 'image'
    const headers = {
        'Content-Type': opts.contentType || 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(self), payment=(), usb=(), browsing-topics=()',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cross-Origin-Resource-Policy': 'same-origin',
        'X-DNS-Prefetch-Control': 'off'
    };

    if (kind === 'html') {
        const upgrade = https ? ' upgrade-insecure-requests;' : '';
        headers['Content-Security-Policy'] =
            "default-src 'none'; " +
            "script-src 'self'; " +
            "style-src 'self' https://fonts.googleapis.com; " +
            "font-src 'self' https://fonts.gstatic.com; " +
            "img-src 'self' data: https:; " +
            "connect-src 'self'; " +
            "manifest-src 'self'; " +
            "worker-src 'self'; " +
            "form-action 'self'; " +
            "base-uri 'self'; " +
            "frame-ancestors 'none'; " +
            `object-src 'none';${upgrade}`;
        headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
        headers['Pragma'] = 'no-cache';
    } else if (kind === 'svg') {
        headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
        headers['Cache-Control'] = 'no-store, private';
    } else if (kind === 'static') {
        headers['Content-Security-Policy'] = "default-src 'none'";
        headers['Cache-Control'] = 'no-cache';
    } else if (kind === 'image') {
        headers['Content-Security-Policy'] = "default-src 'none'";
        headers['Cache-Control'] = 'public, max-age=3600';
    } else if (kind === 'sse') {
        headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'";
        headers['Cache-Control'] = 'no-cache, no-store, must-revalidate';
        headers['Connection'] = 'keep-alive';
        headers['X-Accel-Buffering'] = 'no';
    } else {
        headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'";
        headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
        headers['Pragma'] = 'no-cache';
    }

    if (https && config.enableHsts) {
        headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
    }
    return headers;
}

class RateLimiter {
    constructor(maxEntries = 50000) {
        this.buckets = new Map();
        this.maxEntries = maxEntries;
        this.authLockout = {
            globalFails: 0,
            globalWindowEnd: 0,
            ipFails: new Map()
        };
    }

    sweep(nowMs = Date.now()) {
        for (const [k, v] of this.buckets) {
            if (v.end < nowMs) this.buckets.delete(k);
        }
        for (const [ip, rec] of this.authLockout.ipFails) {
            if (rec.windowEnd < nowMs && rec.lockedUntil < nowMs) {
                this.authLockout.ipFails.delete(ip);
            }
        }
    }

    consume(key, max, windowMs, nowMs = Date.now()) {
        let entry = this.buckets.get(key);
        if (!entry || entry.end < nowMs) {
            if (!entry && this.buckets.size >= this.maxEntries) {
                const oldestKey = this.buckets.keys().next().value;
                if (oldestKey !== undefined) this.buckets.delete(oldestKey);
            }
            entry = { count: 0, end: nowMs + windowMs };
        }
        entry.count++;
        this.buckets.set(key, entry);
        if (entry.count > max) {
            const retryAfter = Math.max(1, Math.ceil((entry.end - nowMs) / 1000));
            fail('Too many requests. Try again later.', 429, { retryAfter });
        }
    }

    assertAuthAllowed(ip, config, nowMs = Date.now()) {
        const g = this.authLockout;
        if (g.globalWindowEnd > nowMs && g.globalFails >= config.rateLimits.loginGlobalMax) {
            const retryAfter = Math.max(1, Math.ceil((g.globalWindowEnd - nowMs) / 1000));
            fail('Too many failed authentication attempts. Try again later.', 429, { retryAfter });
        }
        const rec = g.ipFails.get(ip);
        if (rec && rec.lockedUntil > nowMs) {
            const retryAfter = Math.max(1, Math.ceil((rec.lockedUntil - nowMs) / 1000));
            fail('Too many failed attempts from this network. Try again later.', 429, { retryAfter });
        }
    }

    recordAuthFailure(ip, config, nowMs = Date.now()) {
        const g = this.authLockout;
        if (g.globalWindowEnd < nowMs) {
            g.globalFails = 0;
            g.globalWindowEnd = nowMs + config.rateLimits.loginGlobalWindowMs;
        }
        g.globalFails++;

        let rec = g.ipFails.get(ip);
        if (!rec || rec.windowEnd < nowMs) {
            if (!rec && g.ipFails.size >= 10000) {
                const oldest = g.ipFails.keys().next().value;
                if (oldest !== undefined) g.ipFails.delete(oldest);
            }
            rec = { count: 0, windowEnd: nowMs + config.rateLimits.loginIpWindowMs, lockedUntil: 0 };
        }
        rec.count++;
        if (rec.count >= config.rateLimits.loginIpMax) {
            const exponent = Math.min(5, rec.count - config.rateLimits.loginIpMax);
            const lockoutMs = Math.min(config.rateLimits.loginIpWindowMs, 30000 * (2 ** exponent));
            rec.lockedUntil = Math.max(rec.lockedUntil, nowMs + lockoutMs);
        }
        g.ipFails.set(ip, rec);
    }

    recordAuthSuccess(ip) {
        this.authLockout.ipFails.delete(ip);
    }
}

function verifyCsrfHeader(req, expectedCsrf) {
    const sent = req.headers['x-csrf-token'];
    if (typeof sent !== 'string' || !expectedCsrf || !timingSafeEqualStr(sent, expectedCsrf)) {
        fail('Invalid or missing CSRF token. Refresh the page and try again.', 403);
    }
}

function ipDigest(ip, secret) {
    return sha256(`${secret}:${ip}`).slice(0, 16);
}

module.exports = {
    getClientIp,
    isHttps,
    validateHostAndOrigin,
    applyCors,
    buildHeaders,
    RateLimiter,
    verifyCsrfHeader,
    ipDigest
};
