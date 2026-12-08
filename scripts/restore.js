'use strict';
const fs=require('node:fs'); const path=require('node:path'); const {DatabaseSync}=require('node:sqlite');
const {loadConfig}=require('../lib/config');
const c=loadConfig(path.resolve(__dirname,'..'));
if(process.argv.length!==4 || process.argv[3]!=='--server-stopped') throw Error('Stop server; use npm run restore -- /absolute/snapshot-directory --server-stopped');
const src=path.resolve(process.argv[2]), dest=c.dataDir;
if(src===dest || src.startsWith(dest+path.sep)) throw Error('Snapshot must be outside current data directory');
if(!fs.existsSync(path.join(src,'snapshot.json')) || !fs.existsSync(path.join(src,'v4.sqlite'))) throw Error('Invalid snapshot directory');
fs.mkdirSync(path.dirname(dest),{recursive:true});
const stage=fs.mkdtempSync(path.join(path.dirname(dest),'.restore-'));
const previous=dest+'.before-restore-'+Date.now();
let moved=false;
try {
    for(const f of ['v4.sqlite','restaurant.json','orders.json']) {const from=path.join(src,f);if(fs.existsSync(from)){fs.copyFileSync(from,path.join(stage,f));fs.chmodSync(path.join(stage,f),0o600);}}
    const photos=path.join(stage,'photos');fs.mkdirSync(photos,{mode:0o700});
    if(fs.existsSync(path.join(src,'photos'))) for(const x of fs.readdirSync(path.join(src,'photos'),{withFileTypes:true})) if(x.isFile() && /^[a-f0-9]{36}\.(?:jpg|webp)$/.test(x.name)){fs.copyFileSync(path.join(src,'photos',x.name),path.join(photos,x.name));fs.chmodSync(path.join(photos,x.name),0o600);}
    const db=new DatabaseSync(path.join(stage,'v4.sqlite'));
    try {
        if(db.prepare('PRAGMA integrity_check').get().integrity_check!=='ok') throw Error('Snapshot integrity check failed');
        const state=JSON.parse(db.prepare('SELECT body FROM state WHERE id=1').get().body);
        // Restore never reactivates stale authentication credentials.
        state.joins=[]; state.subscriptions=[]; state.geoPins={};
        for(const x of state.sessions){delete x.token; delete x.tokenHash; delete x.code; delete x.csrfToken; delete x.geoGrant; x.devices=[];}
        db.exec('BEGIN IMMEDIATE');
        db.prepare('UPDATE state SET body=? WHERE id=1').run(JSON.stringify(state));
        if(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='admin_sessions'").get())db.exec('DELETE FROM admin_sessions');
        db.exec('COMMIT');
    } finally {db.close();}
    // Preserve current directory in case operator needs later transactions or reconciliation.
    if(fs.existsSync(dest)){fs.renameSync(dest,previous);moved=true;}
    fs.renameSync(stage,dest);
    console.log('Restored:',dest,'\nPrevious data preserved:',moved?previous:'none','\nReconcile payments and invoice numbers with records issued after snapshot BEFORE resuming trading.');
} catch(e){if(moved&&!fs.existsSync(dest))fs.renameSync(previous,dest);fs.rmSync(stage,{recursive:true,force:true});throw e;}
