// Download a file, following redirects, using OpenSSL-based Node https
const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');

const url = process.argv[2];
const out = process.argv[3];
if (!url || !out) { console.error('Usage: node dl.js <url> <out>'); process.exit(1); }

function fetch(u) {
    return new Promise((resolve, reject) => {
        const m = u.startsWith('https') ? https : http;
        const req = m.get(u, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
                resolve(fetch(res.headers.location));
                return;
            }
            if (res.statusCode !== 200) {
                reject(new Error('HTTP ' + res.statusCode + ' for ' + u));
                return;
            }
            resolve(res);
        });
        req.on('error', reject);
        req.setTimeout(30000, () => req.destroy(new Error('timeout')));
    });
}

(async () => {
    const res = await fetch(url);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    const f = fs.createWriteStream(out);
    res.pipe(f);
    await new Promise((res, rej) => { f.on('finish', res); f.on('error', rej); });
    console.log('OK ' + out + ' (' + fs.statSync(out).size + ' B)');
})().catch((e) => { console.error('FAIL ' + e.message); process.exit(1); });
