const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { randomBytes } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { test, after } = require('node:test');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

const data = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-security-'));
Object.assign(process.env, { DATA_DIR: data, TRUST_PROXY: '0', DEMO: '0' });
for (const key of ['PUBLIC_URL','COOKIE_SECURE','DASHBOARD_PASSWORD','DASHBOARD_PASSWORD_FILE','DASHBOARD_SECRET_KEY','DASHBOARD_SECRET_KEY_FILE','ALLOW_INSECURE_TLS','ALLOW_INSECURE_LAN_TLS']) delete process.env[key];
const cc = require('../server');
after(() => fs.rmSync(data, { recursive: true, force: true }));
const root = path.join(__dirname, '..');
function child(code, env) {
    return spawnSync(process.execPath, ['-e', code], { cwd: root, env: { ...process.env, ...env }, timeout: 10e3, encoding: 'utf8' });
}

test('socket lookup validates and returns the same address set', async () => {
    let calls = 0;
    const lookup = (_host, opt, cb) => {
        assert.equal(opt.all, true); calls++;
        cb(null, [{ address: '10.1.2.3', family: 4 }]);
    };
    const inject = (lookup, cb) => lookup('service.invalid', { all: true }, cb);
    const addrs = await new Promise((resolve, reject) => inject(cc.guardedLookup({}, lookup),
        (error, rows) => error ? reject(error) : resolve(rows)));
    assert.equal(addrs[0].address, '10.1.2.3');
    assert.equal(calls, 1);
    await new Promise(resolve => inject(cc.guardedLookup({}, (_host, _opts, cb) =>
        cb(null, [{ address: '10.1.2.3', family: 4 }, { address: 'fe90::1', family: 6 }])),
        (err, rows) => { assert.equal(err?.code, 'CC_EGRESS_BLOCKED'); assert.equal(rows, undefined); resolve(); }));
    assert.equal(cc.ipZone('0:0:0:0:0:ffff:7f00:1'), 'loopback');
    assert.equal(cc.ipZone('fd00:ec2::254'), 'metadata');
    assert.equal(cc.ipZone('::192.0.2.1'), 'invalid');
    assert.throws(() => cc.outboundOptions('http://127.0.0.1', { allowLoopback: false }), /blocked/);
    assert.throws(() => cc.outboundOptions('http://user@example.invalid'), /credentials/);
    assert.equal(cc.outboundOptions('https://nas.local').rejectUnauthorized, true);
});

test('explicit proxy trust sets cookie flags; PUBLIC_URL fixes the CSRF origin', () => {
    const r = child("const cc=require('./server');const req={method:'POST',socket:{},headers:{host:'upstream.invalid',origin:'https://dashboard.invalid','x-forwarded-proto':'https'}};if(!cc.csrfAllowed(req)||!cc.isSecureRequest(req))process.exitCode=1;req.headers.origin='https://other.invalid';if(cc.csrfAllowed(req))process.exitCode=2", {
        TRUST_PROXY: '1', PUBLIC_URL: 'https://dashboard.invalid'
    });
    assert.equal(r.status, 0);
});

test('inline browser scripts parse and JS string contexts round-trip control characters', () => {
    const html = fs.readFileSync(path.join(root, 'app.html'),'utf8');
    for (const [, js] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) assert.doesNotThrow(() => new vm.Script(js));
    const code = html.slice(html.indexOf('function jstr(v)'), html.indexOf('function openWeb(v)'));
    const input = 'name with "quotes", apostrophe \', backslash \\, and newline\n';
    const ctx = { input, URL };
    vm.runInNewContext(code, ctx);
    assert.equal(vm.runInNewContext(vm.runInNewContext('jstr(input)', ctx)), input);
    assert.equal(vm.runInNewContext("webHref('mailto:admin@example.invalid')", ctx), '');
    assert.equal(vm.runInNewContext("webHref('https://example.invalid')", ctx), 'https://example.invalid/');
});

test('concurrent provider polls share one upstream refresh and cache it', async t => {
    let calls = 0;
    const stub = require('node:http').createServer(async (req, res) => {
        calls++;
        await delay(80);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ models: [] }));
    }).listen(0, '127.0.0.1');
    const backend = cc.server.listen(0, '127.0.0.1');
    await Promise.all([once(stub, 'listening'), once(backend, 'listening')]);
    t.after(() => {
        for (const host of [stub, backend]) { host.closeAllConnections(); host.close(); }
    });
    const origin = 'http://127.0.0.1:' + backend.address().port;
    const post = (route, data) => fetch(origin + route, {
        method: 'POST', headers: { 'content-type': 'application/json', origin }, body: JSON.stringify(data)
    });
    const integration = { endpoints: { ollama: { url: 'http://127.0.0.1:' + stub.address().port } } };
    assert.equal((await post('/api/settings', integration)).status, 200);
    assert.equal((await post('/api/widget', { type: 'ollama' })).status, 400);
    assert.equal(calls, 0);
    integration.integrations = { ollama: { enabled: true } };
    assert.equal((await post('/api/settings', integration)).status, 200);
    const renders = await Promise.all(Array.from({ length: 10 }, () => post('/api/widget', { type: 'ollama' })));
    assert.ok(renders.every(res => res.status === 200));
    assert.equal(calls, cc.INTEGRATIONS.ollama.requests.length);
    const cached = await (await post('/api/widget', { type: 'ollama' })).json();
    assert.equal(cached.cached, true);
    assert.equal(calls, cc.INTEGRATIONS.ollama.requests.length);
});
test('HTTP auth, SSE gate, session rotation and corrupt-vault fail-closed behavior', async t => {
    const server = cc.server.listen(0,'127.0.0.1');
    await once(server,'listening');
    t.after(() => { server.closeAllConnections(); server.close(); });
    const url = 'http://127.0.0.1:' + server.address().port;
    const secretA = randomBytes(24).toString('base64url');
    const secretB = randomBytes(24).toString('base64url');
    const post = (route, body, cookie, origin = url) => fetch(url+route,{
        method:'POST', headers:{'content-type':'application/json',origin,...(cookie?{cookie}:{})},
        body:JSON.stringify(body)
    });
    const cookie = response => response.headers.get('set-cookie')?.split(';')[0];
    const get = (route, value) => fetch(url+route,{headers: value ? {cookie:value} : {}});
    assert.equal((await get('/api/settings/full')).status,403);
    assert.equal((await post('/api/setup/password',{},null)).status,400);
    assert.equal((await post('/api/setup/password',{password:secretA},null,'http://localhost:9999')).status,403);
    const a = await post('/api/setup/password',{password:secretA});
    assert.equal(a.status,200);
    const first = cookie(a);
    assert.equal((await get('/api/stream')).status,401);
    assert.equal((await get('/api/settings')).status,401);
    assert.equal((await get('/api/settings',first)).status,200);
    assert.equal((await post('/api/login',{password:secretB})).status,401);
    const second = await post('/api/setup/password',{password:secretB}, first);
    assert.equal(second.status,200);
    const active = cookie(second);
    assert.equal((await get('/api/settings',first)).status,401);
    assert.equal((await get('/api/settings',active)).status,200);
    const stream = await get('/api/stream',active);
    assert.equal(stream.status,200);
    const reader=stream.body.getReader();
    assert.equal((await reader.read()).done,false);
    assert.equal((await post('/api/logout',{},active)).status,200);
    assert.equal((await get('/api/settings',active)).status,401);
    await Promise.race([(async()=>{while (!(await reader.read()).done) {} })(), delay(1000).then(()=>assert.fail('SSE did not close on logout'))]);
    const vaultFile = path.join(data,'dashboard-secrets.json');
    const disk = fs.readFileSync(vaultFile,'utf8');
    const parsed = JSON.parse(disk);
    assert.equal(parsed.alg,'aes-256-gcm');
    assert.equal(disk.includes(secretA)||disk.includes(secretB),false);
    fs.writeFileSync(vaultFile,JSON.stringify({...parsed,v:999}));
    assert.equal((await get('/api/settings')).status,503);
    assert.notEqual(child("require('./server')",{}).status,0);
    fs.writeFileSync(vaultFile,disk);
    assert.notEqual(child("require('./server')",{DASHBOARD_SECRET_KEY:randomBytes(32).toString('hex')}).status,0);
    assert.equal((await post('/api/login',{password:secretB})).status,200);
});
