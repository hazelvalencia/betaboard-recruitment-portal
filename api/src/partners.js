'use strict';
const crypto = require('node:crypto');
const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const reply = (status, jsonBody) => ({ status, headers, jsonBody });
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const normalizeEmail = s => String(s || '').trim().toLowerCase();
function partnerFor(request) {
    const token = request.headers.get('x-betaboard-partner') || '';
    if (!/^[a-f0-9]{64}$/.test(token)) return null;
    const partners = JSON.parse(process.env.RECRUITMENT_PARTNERS_JSON || '[]');
    if (!Array.isArray(partners)) throw new Error('Invalid partner configuration');
    const digest = Buffer.from(hash(token), 'hex');
    const p = partners.find(row => typeof row?.tokenHash === 'string' && /^[a-f0-9]{64}$/.test(row.tokenHash) && crypto.timingSafeEqual(digest, Buffer.from(row.tokenHash, 'hex')));
    if (!p || !/^[A-Za-z0-9_-]{1,80}$/.test(p.id || '') || typeof p.agencyName !== 'string' || !p.agencyName.trim() || p.agencyName.length > 200 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizeEmail(p.email)) || !Number.isFinite(Date.parse(p.expiresAt)) || Date.parse(p.expiresAt) <= Date.now() || p.disabled === true) return null;
    return { id: p.id, agencyName: p.agencyName.trim(), email: normalizeEmail(p.email) };
}
// Pilot-only, per-process throttling. Not a distributed production abuse control.
const counters = new Map();
function allow(partnerId, kind, limit, durationMs) {
    const now = Date.now();
    for (const [key,v] of counters) if (v.until <= now) counters.delete(key);
    const key = partnerId + ':' + kind;
    const v = counters.get(key) || { count: 0, until: now + durationMs };
    if (v.count >= limit) return false;
    v.count++;
    counters.set(key, v);
    return true;
}
module.exports = { partnerFor, reply, hash, normalizeEmail, allow };
