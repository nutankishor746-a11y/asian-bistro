'use strict';
const path=require('node:path');
const {loadConfig}=require('../lib/config');
const {openDatabase}=require('../lib/db');
const {snapshot}=require('../lib/backup');
// Run when Node server is stopped, so photos and database are captured together.
const c=loadConfig(path.resolve(__dirname,'..'));
const store=openDatabase(c.dataDir);
try { console.log(snapshot(store.db,c.dataDir,c.backupDir,c.backupKeep,true)); } finally {store.db.close();}
