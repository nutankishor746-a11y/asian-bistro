'use strict';

const readline = require('node:readline');
const crypto = require('node:crypto');
const { validatePasswordStrength, hashPassword } = require('../lib/auth');

function readHidden(prompt) {
    return new Promise(resolve => {
        const stdin = process.stdin;
        const stdout = process.stdout;
        if (!stdin.isTTY) {
            let data = '';
            stdin.setEncoding('utf8');
            stdin.on('data', chunk => { data += chunk; });
            stdin.on('end', () => resolve(data.replace(/\r?\n$/, '')));
            return;
        }
        stdout.write(prompt);
        stdin.setRawMode(true);
        stdin.resume();
        stdin.setEncoding('utf8');
        let value = '';
        const onData = ch => {
            if (ch === '\r' || ch === '\n' || ch === '\u0004') {
                stdin.setRawMode(false);
                stdin.pause();
                stdin.removeListener('data', onData);
                stdout.write('\n');
                resolve(value);
            } else if (ch === '\u0003') {
                stdin.setRawMode(false);
                stdout.write('\n');
                process.exit(1);
            } else if (ch === '\u007f' || ch === '\b') {
                value = value.slice(0, -1);
            } else {
                value += ch;
            }
        };
        stdin.on('data', onData);
    });
}

(async () => {
    const args = process.argv.slice(2);
    if (args.includes('--totp')) {
        const bytes = crypto.randomBytes(20);
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let bits = 0;
        let value = 0;
        let secret = '';
        for (const byte of bytes) {
            value = (value << 8) | byte;
            bits += 8;
            while (bits >= 5) {
                secret += alphabet[(value >>> (bits - 5)) & 31];
                bits -= 5;
            }
        }
        if (bits > 0) secret += alphabet[(value << (5 - bits)) & 31];
        console.log('Add this secret to .env and scan/enter in your authenticator app (keep private!):');
        console.log(`ADMIN_TOTP_SECRET=${secret}`);
        return;
    }

    const pw = await readHidden('Enter new admin password (12+ chars, mixed classes or passphrase): ');
    validatePasswordStrength(pw);
    if (process.stdin.isTTY) {
        const confirm = await readHidden('Confirm admin password: ');
        if (pw !== confirm) {
            throw new Error('Passwords did not match');
        }
    }
    const hash = hashPassword(pw);
    console.log('\nAdd the following line to your .env file:');
    console.log(`ADMIN_PASSWORD_HASH='${hash}'`);
})().catch(err => {
    console.error('Error:', err.message);
    process.exitCode = 1;
});
