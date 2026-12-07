'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const pattern = /^snapshot-\d{4}-\d{2}-\d{2}T[\d-]+Z$/;
function snapshot(db, dataDir, backupDir, keep = 14, force = false, intervalMs = 86400000) {
    if (path.resolve(backupDir) === path.resolve(dataDir) || path.resolve(backupDir).startsWith(path.resolve(dataDir) + path.sep)) throw Error('BACKUP_DIR must be outside DATA_DIR');
    fs.mkdirSync(backupDir, {recursive:true, mode:0o700}); fs.chmodSync(backupDir,0o700);
    const list = () => fs.readdirSync(backupDir, {withFileTypes:true}).filter(x=>x.isDirectory() && pattern.test(x.name)).map(x=>x.name).sort();
    const prev = list().at(-1);
    if (!force && prev && Date.now() - fs.statSync(path.join(backupDir,prev)).mtimeMs < intervalMs) return null;
    const dest = path.join(backupDir,'snapshot-' + new Date().toISOString().replace(/[:.]/g,'-'));
    const tmp = fs.mkdtempSync(path.join(backupDir,'.partial-'));
    try {
        db.prepare('VACUUM INTO ?').run(path.join(tmp,'v4.sqlite'));
        fs.chmodSync(path.join(tmp,'v4.sqlite'),0o600);
        const check = new DatabaseSync(path.join(tmp,'v4.sqlite'),{readOnly:true});
        try { if (check.prepare('PRAGMA quick_check').get().quick_check !== 'ok') throw Error('Backup integrity check failed'); } finally { check.close(); }
        for (const f of ['restaurant.json','orders.json']) if (fs.existsSync(path.join(dataDir,f))) { fs.copyFileSync(path.join(dataDir,f),path.join(tmp,f)); fs.chmodSync(path.join(tmp,f),0o600); }
        const photoDir = path.join(dataDir,'photos'); fs.mkdirSync(path.join(tmp,'photos'),{mode:0o700});
        if (fs.existsSync(photoDir)) for (const f of fs.readdirSync(photoDir,{withFileTypes:true})) if (f.isFile() && /^[a-f0-9]{36}\.(?:jpg|webp)$/.test(f.name)) {fs.copyFileSync(path.join(photoDir,f.name),path.join(tmp,'photos',f.name));fs.chmodSync(path.join(tmp,'photos',f.name),0o600);}
        fs.writeFileSync(path.join(tmp,'snapshot.json'),JSON.stringify({createdAt:new Date().toISOString(),format:1},null,2),{mode:0o600});
        fs.renameSync(tmp,dest);
        for (const old of list().slice(0,-keep)) fs.rmSync(path.join(backupDir,old),{recursive:true,force:true});
        return dest;
    } catch(e) {fs.rmSync(tmp,{recursive:true,force:true});throw e;}
}
module.exports={snapshot};
