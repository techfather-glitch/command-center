// Local-only TLS capability probe. No production peers or vault files are used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { spawnSync } = require('node:child_process');

async function main() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-hybrid-'));
    const serverModule = process.argv[2] ? path.resolve(process.argv[2]) : path.join(__dirname, '..', 'server.js');
    const fixtureDir = process.argv[3] ? path.resolve(process.argv[3]) : dir;
    const keyPath = path.join(fixtureDir, 'key.pem'), certPath = path.join(fixtureDir, 'cert.pem');
    let peer;
    try {
        if (fixtureDir === dir) {
            const fixture = spawnSync(process.env.OPENSSL_BIN || 'openssl', [
                'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1',
                '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'
            ], { stdio: 'ignore', timeout: 10000 });
            if (fixture.status !== 0) throw new Error('Could not generate ephemeral TLS fixture. Set OPENSSL_BIN to an OpenSSL executable.');
        }
        process.env.DATA_DIR = dir;
        for (const k of ['DASHBOARD_SECRET_KEY','DASHBOARD_SECRET_KEY_FILE','DASHBOARD_PASSWORD','DASHBOARD_PASSWORD_FILE','ALLOW_INSECURE_TLS','ALLOW_INSECURE_LAN_TLS']) delete process.env[k];
        const { outboundOptions } = require(serverModule);
        const ca = fs.readFileSync(certPath);
        peer = https.createServer({
            key: fs.readFileSync(keyPath), cert: ca, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768'
        }, (_req, res) => res.end('ok'));
        peer.listen(0, '127.0.0.1');
        await once(peer, 'listening');
        const url = 'https://127.0.0.1:' + peer.address().port;
        const get = overrides => new Promise((resolve, reject) => {
            const req = https.get(url, { ...outboundOptions(url), ...overrides }, res => {
                const result = { code: res.statusCode, protocol: res.socket.getProtocol(), authorized: res.socket.authorized };
                res.resume(); res.on('end', () => resolve(result)); res.on('error', reject);
            });
            req.setTimeout(5000, () => req.destroy(new Error('TLS probe timed out')));
            req.on('error', reject);
        });
        assert.deepEqual(await get({ ca }), { code: 200, protocol: 'TLSv1.3', authorized: true });
        await assert.rejects(get({ ca, ecdhCurve: 'X25519' }), { code: 'EPROTO' });
        await assert.rejects(get({}), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
        console.log('PASS ' + process.version + ' / OpenSSL ' + process.versions.openssl + ': verified TLS 1.3 to an X25519MLKEM768-only peer. Classical-only offer and untrusted certificate rejected.');
    } finally {
        if (peer?.listening) await new Promise(resolve => peer.close(resolve));
        fs.rmSync(dir, { recursive: true, force: true });
    }
}
main().catch(err => { console.error(err.message); process.exitCode = 1; });
