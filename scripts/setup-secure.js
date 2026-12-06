'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {validatePasswordStrength,hashPassword,verifyTotp}=require('../lib/auth');
const root=path.resolve(__dirname,'..'), dest=path.join(root,'.env');
function readHidden(prompt) {
    if(!process.stdin.isTTY) throw Error('Run this setup directly in a Terminal.');
    return new Promise((resolve,reject)=>{
        const stdin=process.stdin;process.stdout.write(prompt);stdin.setRawMode(true);stdin.resume();stdin.setEncoding('utf8');let value='';
        const done=()=>{stdin.setRawMode(false);stdin.pause();stdin.removeListener('data',onData);process.stdout.write('\n');};
        const onData=chunk=>{for(const ch of chunk){if(ch==='\u0003'){done();reject(Error('Cancelled'));return;}if(ch==='\r'||ch==='\n'){done();resolve(value);return;}if(ch==='\u007f'||ch==='\b')value=value.slice(0,-1);else value+=ch;}};stdin.on('data',onData);
    });
}
function generateSecret(){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',bytes=crypto.randomBytes(20);let bits=0,value=0,secret='';for(const b of bytes){value=(value<<8)|b;bits+=8;while(bits>=5){secret+=alphabet[(value>>>(bits-5))&31];bits-=5;}}if(bits)secret+=alphabet[(value<<(5-bits))&31];return secret;}
(async()=>{
    if(fs.existsSync(dest))throw Error('.env already exists. Keep it; see README to merge secure settings without losing configuration.');
    const args=process.argv.slice(2),prod=args[0]==='--production';
    if(args.length && !prod)throw Error('Usage: npm run setup:secure [-- --production your.domain]');
    const domain=prod?String(args[1]||'').toLowerCase():'';
    if(prod && (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)||domain.endsWith('.example')||domain.endsWith('.localhost')))throw Error('Enter a real DNS domain (no https://, port or path).');
    const password=await readHidden('New admin password (12+ characters): ');validatePasswordStrength(password);
    if(password!==await readHidden('Confirm password: '))throw Error('Passwords do not match');
    const totp=generateSecret();console.log('\nIn your authenticator app, add a time-based account called ASIAN BISTRO using this PRIVATE setup key:\n'+totp+'\nDo not share or screenshot the key.');
    let valid=false;for(let i=0;i<3;i++){const code=await readHidden('Enter the current six-digit authenticator code: ');if(verifyTotp(totp,code.trim(),new Map())){valid=true;break;}console.log('Code incorrect. Check device time and try again.');}if(!valid)throw Error('Authenticator not confirmed; no .env created.');
    const text=[`NODE_ENV=${prod?'production':'development'}`,'HOST=127.0.0.1','PORT=3001',`ADMIN_PASSWORD_HASH='${hashPassword(password)}'`,`SESSION_SECRET=${crypto.randomBytes(32).toString('hex')}`,`ADMIN_TOTP_SECRET=${totp}`,'REQUIRE_MFA=true',`REQUIRE_HTTPS=${prod}`,`TRUST_PROXY=${prod?'1':'0'}`,`ALLOWED_HOSTS=${domain}`,`ALLOWED_ORIGINS=${prod?'https://'+domain:''}`,'ENABLE_HSTS=true','BACKUP_ENABLED=true','BACKUP_INTERVAL_HOURS=24','BACKUP_KEEP=14','GST_ENABLED=false'].join('\n')+'\n';
    fs.writeFileSync(dest,text,{mode:0o600,flag:'wx'});
    console.log('.env created (private permissions); 2FA confirmed. '+(prod?'Configure Caddy and DNS before serving customers.':'Run npm start. For a private LAN-only mobile test, see README.'));
})().catch(e=>{console.error(e.message);process.exitCode=1;});
