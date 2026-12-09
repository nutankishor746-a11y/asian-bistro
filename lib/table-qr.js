'use strict';
const {randomToken,timingSafeEqualStr}=require('./auth');
const {fail}=require('./validate');
const validKey=k=>typeof k==='string'&&/^[a-f0-9]{48}$/.test(k);
function ensureKeys(s){
    s.tableQrKeys ??= {};
    for(const k of Object.keys(s.tableQrKeys)) if(!/^[1-9]\d*$/.test(k)||Number(k)>s.restaurant.tableCount) delete s.tableQrKeys[k];
    for(let i=1;i<=s.restaurant.tableCount;i++) if(!validKey(s.tableQrKeys[i])) s.tableQrKeys[i]=randomToken(24);
    return s.tableQrKeys;
}
function verify(s,table,key){
    if(table==='Takeaway') {if(key!==undefined&&key!=='')fail('Scan your correct table QR.',403);return;}
    const expected=s.tableQrKeys?.[table];
    if(!validKey(key)||!validKey(expected)||!timingSafeEqualStr(expected,key)) fail('Invalid table QR. Scan the original QR code at your table.',403);
}
function rotate(s,table){if(!/^[1-9]\d*$/.test(table)||Number(table)>s.restaurant.tableCount)fail('Invalid table');ensureKeys(s);return s.tableQrKeys[table]=randomToken(24);}
module.exports={ensureKeys,verify,rotate};
