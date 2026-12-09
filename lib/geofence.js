'use strict';
const { createHmac, randomInt, timingSafeEqual } = require('node:crypto');
const { fail, assertAllowedKeys } = require('./validate');
const { randomToken } = require('./auth');
const PIN_TTL = 5 * 60 * 1000;
function number(x, min, max, label) {
    if (typeof x !== 'number' || !Number.isFinite(x) || x < min || x > max) fail('Invalid ' + label);
    return x;
}
function settings(b) {
    assertAllowedKeys(b, ['latitude','longitude','radius','maxAccuracy','mode'], 'location settings');
    const mode = b.mode ?? 'balanced';
    if (!['strict','balanced'].includes(mode)) fail('Invalid GPS mode');
    return { mode, latitude: number(b.latitude,-85,85,'latitude'), longitude: number(b.longitude,-180,180,'longitude'),
        radius: number(b.radius,10,150,'radius'), maxAccuracy: number(b.maxAccuracy,5,100,'GPS accuracy'), revision: randomToken(18) };
}
function distance(a,b) {
    const rad = Math.PI/180, dLat=(b.latitude-a.latitude)*rad, dLon=(b.longitude-a.longitude)*rad;
    const h=Math.sin(dLat/2)**2 + Math.cos(a.latitude*rad)*Math.cos(b.latitude*rad)*Math.sin(dLon/2)**2;
    return 6371000*2*Math.asin(Math.sqrt(Math.min(1,Math.max(0,h))));
}
function verifyLocation(g, loc, now=Date.now()) {
    if (!g) fail('Ordering is locked until staff configure restaurant location.',403);
    if (!loc) fail('Fresh location verification or a staff access PIN is required.',403);
    assertAllowedKeys(loc,['latitude','longitude','accuracy','timestamp'],'location');
    number(loc.latitude,-90,90,'latitude'); number(loc.longitude,-180,180,'longitude');
    number(loc.accuracy,0.01,100000,'GPS accuracy'); number(loc.timestamp,now-60000,now+5000,'location timestamp');
    const d = distance(g,loc), a=loc.accuracy;
    const details = `Reported distance ${Math.round(d)} m; GPS uncertainty ${Math.ceil(a)} m; allowed radius ${g.radius} m.`;
    if (d - a > g.radius) fail('Outside permitted zone. '+details,403,{geoCode:'outside'});
    if (a > g.maxAccuracy) fail('GPS accuracy is too low. Retry near a window or ask staff. '+details,403,{geoCode:'accuracy'});
    if (d > g.radius || (g.mode === 'strict' && d+a > g.radius)) fail('Location is near the permitted zone edge. Retry or ask staff. '+details,403,{geoCode:'edge'});
    return {distance:d,accuracy:a};
}
function pinHash(secret, table, pin) {return createHmac('sha256',secret).update(JSON.stringify([table,pin])).digest('hex');}
function issuePin(s,table,sessionId,secret,now=Date.now()) {
    if (!s.geofence) fail('Configure restaurant location first.',403);
    const pin=String(randomInt(0,1000000)).padStart(6,'0');
    s.geoPins ??= {};
    s.geoPins[table]={hash:pinHash(secret,table,pin), expiresAt:now+PIN_TTL, sessionId, revision:s.geofence.revision};
    return {pin,expiresAt:now+PIN_TTL};
}
function consumePin(s,table,sessionId,pin,secret,now=Date.now()) {
    const p=s.geoPins?.[table];
    if (typeof pin!=='string'||!/^\d{6}$/.test(pin)||!p||p.expiresAt<=now||p.sessionId!==sessionId||p.revision!==s.geofence?.revision||!timingSafeEqual(Buffer.from(p.hash,'hex'),Buffer.from(pinHash(secret,table,pin),'hex'))) fail('Invalid or expired staff PIN.',403);
    delete s.geoPins[table];
}
module.exports={settings,distance,verifyLocation,issuePin,consumePin,PIN_TTL};
