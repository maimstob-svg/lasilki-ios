// Replays packets recorded from the web app into two relays and checks what the Swift receiver makes of them.
const http = require('http');
const { spawn } = require('child_process');
const { webcrypto } = require('crypto');
const ws = require('websocket-stream');
const fx = require('./fixtures.json');
const { config } = fx;

const fail = why => { console.error('FAIL:', why); process.exit(1); };
setTimeout(() => fail('timed out'), 60000);
const sleep = ms => new Promise(r => setTimeout(r, ms));

const replies = [];
function relay(port) {
  const aedes = require('aedes')();
  const server = http.createServer();
  ws.createServer({ server }, aedes.handle);
  aedes.on('publish', (p, client) => { if (client) replies.push({ topic: p.topic, payload: Buffer.from(p.payload) }); });
  return new Promise(res => server.listen(port, '127.0.0.1', () => res(aedes)));
}
async function open(raw, sealed) {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from(raw, 'base64'), 'AES-GCM', false, ['decrypt']);
  const plain = Buffer.from(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12) }, key, sealed.subarray(12)));
  return JSON.parse(plain.subarray(2, 2 + plain.readUInt16BE(0)).toString());
}

(async () => {
  const relays = [await relay(8883), await relay(8884)];
  require('fs').writeFileSync('/tmp/radio-config.json', JSON.stringify(config));
  const child = spawn(process.argv[2], ['/tmp/radio-config.json']);
  child.stderr.pipe(process.stderr);
  let out = '';
  const seen = word => new Promise(res => {
    const check = () => { const line = out.split('\n').find(l => l.startsWith(word)); if (line) res(line); else setTimeout(check, 50); };
    check();
  });
  child.stdout.on('data', d => { out += d; process.stdout.write(d); });
  child.on('exit', code => { if (code) fail('receiver crashed with ' + code); });

  await seen('READY');
  for (const p of fx.packets) {
    const packet = { topic: p.topic, payload: Buffer.from(p.payload, 'base64'), qos: 0, retain: false };
    for (const aedes of relays) aedes.publish({ ...packet }, () => {});
    await sleep(60);
  }
  await sleep(2500);
  child.stdin.write('quit\n');
  const result = JSON.parse((await seen('RESULT')).slice(7));

  if (result.samples !== fx.samples) fail(`samples ${result.samples}, expected ${fx.samples} (each packet exactly once)`);
  if (result.starts !== 3 || result.ends !== 3) fail(`talkers ${result.starts}/${result.ends}, expected 3/3`);
  if (!(result.peak > 0.05)) fail('silent audio');

  let pong = false, here = false;
  for (const r of replies) {
    for (const person of config.people) {
      if (r.topic === `${config.root}/d/${person.code}` && r.payload[0] === 1) pong ||= (await open(person.key, r.payload.subarray(66))).t === 'pong';
    }
    for (const room of config.rooms) {
      if (r.topic === room.topic && r.payload[0] === 2) here ||= (await open(room.key, r.payload.subarray(1))).t === 'here';
    }
  }
  if (!pong) fail('no readable answer to the ping');
  if (!here) fail('no presence message');
  console.log('PASS', result);
  process.exit(0);
})().catch(e => fail(e.stack));
