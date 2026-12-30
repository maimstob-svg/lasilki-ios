'use strict';
/* لاسلكي: اضغط وتكلّم. الصوت يمر عبر سيرفر MQTT ومشفّر من جهازك للطرف الثاني. */
(() => {
const DEFAULT_BROKER = 'wss://broker.emqx.io:8084/mqtt';
const BACKUP_BROKER = 'wss://broker.hivemq.com:8884/mqtt';
const TOWER_PORT = 8887;
const ROOT = 'wt1';
const RATE = 16000;            // Hz
const CHUNK = RATE / 5;        // 200ms
const MAX_TALK = 60000;
const $ = id => document.getElementById(id);
const te = new TextEncoder(), td = new TextDecoder();

/* ---------- التخزين ---------- */
const store = {
  get(k, d) { try { const v = localStorage.getItem('wt.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('wt.' + k, JSON.stringify(v)); } catch {} }
};

/* ---------- أدوات ---------- */
const b64 = u8 => btoa(String.fromCharCode(...u8));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, '0')).join('');
const randId = () => hex(crypto.getRandomValues(new Uint8Array(6)));
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const latinDigits = s => s.replace(/[٠-٩]/g, d => d.charCodeAt(0) - 0x660).replace(/[۰-۹]/g, d => d.charCodeAt(0) - 0x6F0).replace(/٫/g, '.');

const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
async function codeOf(pkRaw) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', pkRaw));
  let bits = 0, val = 0, out = '';
  for (const b of h) {
    val = ((val << 8) | b) & 0xffff; bits += 8;
    while (bits >= 5 && out.length < 12) { out += B32[(val >> (bits - 5)) & 31]; bits -= 5; }
    if (out.length === 12) break;
  }
  return out;
}
const prettyCode = c => c.match(/.{1,4}/g).join('-');
const parseCode = s => latinDigits(s).toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, '');
function normFreq(s) {
  const t = latinDigits(s).trim().replace(/\s+/g, ' ').toLowerCase();
  return /^\d+([.,]\d+)?$/.test(t) ? parseFloat(t.replace(',', '.')).toFixed(3) : t;
}

/* ---------- التشفير ---------- */
let me = null;                 // {priv, pkRaw, code}
const sharedKeys = new Map();  // code -> AES key

async function loadIdentity() {
  let saved = store.get('id');
  const alg = { name: 'ECDH', namedCurve: 'P-256' };
  if (!saved) {
    const kp = await crypto.subtle.generateKey(alg, true, ['deriveKey']);
    saved = { priv: await crypto.subtle.exportKey('jwk', kp.privateKey), pk: b64(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))) };
    store.set('id', saved);
  }
  const jwk = { ...saved.priv }; delete jwk.key_ops;
  const priv = await crypto.subtle.importKey('jwk', jwk, alg, false, ['deriveKey', 'deriveBits']);
  const pkRaw = unb64(saved.pk);
  me = { priv, pkRaw, code: await codeOf(pkRaw) };
}
async function keyFor(pkRaw) {
  const id = b64(pkRaw);
  if (!sharedKeys.has(id)) {
    const pub = await crypto.subtle.importKey('raw', pkRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    sharedKeys.set(id, await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, me.priv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']));
  }
  return sharedKeys.get(id);
}
const rawKeys = new Map();
async function rawKeyFor(pk) {
  if (!rawKeys.has(pk)) {
    const pub = await crypto.subtle.importKey('raw', unb64(pk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    rawKeys.set(pk, b64(new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, me.priv, 256))));
  }
  return rawKeys.get(pk);
}
function pack(header, audio) {
  const h = te.encode(JSON.stringify(header));
  return concat(new Uint8Array([h.length >> 8, h.length & 255]), h, audio || new Uint8Array(0));
}
function unpack(u8) {
  const n = (u8[0] << 8) | u8[1];
  return { h: JSON.parse(td.decode(u8.subarray(2, 2 + n))), audio: u8.subarray(2 + n) };
}
async function seal(key, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return concat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain)));
}
const open = async (key, data) => new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12) }, key, data.subarray(12)));
const sealDirect = async (pkRaw, header, audio) => concat(new Uint8Array([1]), me.pkRaw, await seal(await keyFor(pkRaw), pack(header, audio)));
async function openDirect(data) {
  if (data[0] !== 1 || data.length < 80) return null;
  const pkRaw = data.slice(1, 66);
  const msg = unpack(await open(await keyFor(pkRaw), data.subarray(66)));
  return { ...msg, pkRaw, code: await codeOf(pkRaw) };
}
async function deriveChannel(freq, pass) {
  const base = await crypto.subtle.importKey('raw', te.encode(freq + '\n' + pass), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode('walkie-v1-channel'), iterations: 150000 }, base, 384));
  return { freq, pass, raw: b64(bits.subarray(0, 32)), topic: `${ROOT}/c/${hex(bits.subarray(32, 48))}`, key: await crypto.subtle.importKey('raw', bits.subarray(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']) };
}

/* ---------- ضغط الصوت IMA ADPCM (نفس النتيجة على كل الأجهزة) ---------- */
const STEPS = [7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767];
const IDX = [-1,-1,-1,-1,2,4,6,8];
function step(st, nib) {
  const s = STEPS[st.i];
  let d = s >> 3;
  if (nib & 4) d += s; if (nib & 2) d += s >> 1; if (nib & 1) d += s >> 2;
  st.p = Math.max(-32768, Math.min(32767, st.p + (nib & 8 ? -d : d)));
  st.i = Math.max(0, Math.min(88, st.i + IDX[nib & 7]));
}
function encode(pcm, st) {
  const out = new Uint8Array(3 + Math.ceil(pcm.length / 2));
  out[0] = (st.p >> 8) & 255; out[1] = st.p & 255; out[2] = st.i;
  for (let n = 0; n < pcm.length; n++) {
    let diff = pcm[n] - st.p, nib = 0, s = STEPS[st.i];
    if (diff < 0) { nib = 8; diff = -diff; }
    if (diff >= s) { nib |= 4; diff -= s; }
    if (diff >= s >> 1) { nib |= 2; diff -= s >> 1; }
    if (diff >= s >> 2) nib |= 1;
    step(st, nib);
    out[3 + (n >> 1)] |= n & 1 ? nib << 4 : nib;
  }
  return out;
}
function decode(data) {
  if (data.length < 4 || data.length > 8192) return new Float32Array(0);
  const st = { p: ((data[0] << 8) | data[1]) << 16 >> 16, i: Math.min(88, data[2]) };
  const out = new Float32Array((data.length - 3) * 2);
  for (let n = 0; n < out.length; n++) {
    step(st, (data[3 + (n >> 1)] >> (n & 1 ? 4 : 0)) & 15);
    out[n] = st.p / 32768;
  }
  return out;
}

/* ---------- الصوت ---------- */
let ctx = null;
const isIOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
function audioCtx() {
  if (!ctx) ctx = new (window.AudioContext || window.webkitAudioContext)();
  if (ctx.state !== 'running') ctx.resume().catch(() => {});
  return ctx;
}
const VOLUMES = [0.25, 0.5, 0.75, 1];
let volume = Math.min(3, Math.max(0, store.get('vol', 3)));
let gear = null;               // {master, rxIn, noise, hiss}
function rig() {
  const c = audioCtx();
  if (gear) return gear;
  const master = c.createGain(); master.gain.value = VOLUMES[volume]; master.connect(c.destination);
  // صوت الراديو: نطاق ضيّق مع تشويه خفيف
  const rxIn = c.createGain();
  const filter = (type, f, q, gain) => { const n = c.createBiquadFilter(); n.type = type; n.frequency.value = f; n.Q.value = q; if (gain) n.gain.value = gain; return n; };
  const shaper = c.createWaveShaper(), curve = new Float32Array(1024);
  for (let i = 0; i < curve.length; i++) curve[i] = Math.tanh((i / 511.5 - 1) * 2.2) / Math.tanh(2.2);
  shaper.curve = curve;
  const hp = filter('highpass', 380, 0.8), lp = filter('lowpass', 2900, 0.8), mid = filter('peaking', 1500, 1, 4);
  rxIn.connect(hp); hp.connect(mid); mid.connect(lp); lp.connect(shaper); shaper.connect(master);
  const noise = c.createBuffer(1, c.sampleRate, c.sampleRate), d = noise.getChannelData(0);
  for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  return (gear = { master, rxIn, noise, hiss: null });
}
let stage = null;              // لتسجيل الأصوات للمستقبِل في الخلفية
function deck() {
  if (stage) return stage;
  const g = rig();
  return { c: ctx, bus: g.master, noise: g.noise };
}
function tone(freq, ms, when = 0, level = 0.12, type = 'sine') {
  const { c, bus } = deck(), o = c.createOscillator(), g = c.createGain(), t = c.currentTime + when, end = t + ms / 1000;
  o.type = type; o.frequency.value = freq;
  g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(level, t + 0.004);
  g.gain.setValueAtTime(level, end - 0.006); g.gain.linearRampToValueAtTime(0, end);
  o.connect(g); g.connect(bus); o.start(t); o.stop(end);
}
function burst(ms, level, when = 0, freq = 1900, q = 0.6) {
  const { c, bus, noise } = deck(), src = c.createBufferSource(), f = c.createBiquadFilter(), g = c.createGain();
  const t = c.currentTime + when, end = t + ms / 1000;
  src.buffer = noise; src.loop = true; f.type = 'bandpass'; f.frequency.value = freq; f.Q.value = q;
  g.gain.setValueAtTime(level, t); g.gain.setValueAtTime(level * 0.8, end - 0.012); g.gain.linearRampToValueAtTime(0, end);
  src.connect(f); f.connect(g); g.connect(bus); src.start(t, Math.random() * 0.5); src.stop(end);
}
const click = (when = 0) => { burst(9, 0.5, when, 3200, 1); tone(150, 24, when, 0.25, 'triangle'); };
const roger = () => store.get('roger', true);
/* أشكال الصوت */
const PACKS = {
  classic: { name: 'كلاسيك',
    keyDown() { click(); burst(70, 0.22, 0.012); tone(1750, 45, 0.09, 0.09, 'square'); },
    keyUp() { click(); burst(170, 0.32, 0.015); click(0.19); },
    rxOpen() { burst(110, 0.3); },
    rxClose(w) {
      if (roger()) { tone(1250, 70, w, 0.08, 'square'); tone(1660, 90, w + 0.08, 0.08, 'square'); }
      burst(210, 0.4, w + (roger() ? 0.19 : 0), 2100); click(w + (roger() ? 0.4 : 0.21));
    } },
  tactical: { name: 'أمني',
    keyDown() { click(); for (let i = 0; i < 3; i++) tone(1800, 28, 0.02 + i * 0.05, 0.1, 'square'); },
    keyUp() { click(); tone(900, 55, 0.03, 0.09, 'square'); burst(90, 0.25, 0.09, 2600); },
    rxOpen() { click(); burst(60, 0.22, 0.01, 2600); },
    rxClose(w) { if (roger()) tone(2100, 120, w, 0.09, 'square'); burst(120, 0.34, w + (roger() ? 0.13 : 0), 2600); click(w + (roger() ? 0.26 : 0.13)); } },
  old: { name: 'راديو قديم',
    keyDown() { click(); burst(160, 0.45, 0.012, 1200, 0.4); },
    keyUp() { click(); burst(380, 0.5, 0.015, 1200, 0.4); click(0.4); },
    rxOpen() { burst(240, 0.45, 0, 1100, 0.4); },
    rxClose(w) {
      if (roger()) tone(1000, 220, w, 0.09, 'triangle');
      burst(420, 0.5, w + (roger() ? 0.23 : 0), 1100, 0.4); click(w + (roger() ? 0.66 : 0.43));
    } },
  soft: { name: 'هادي',
    keyDown() { tone(660, 70, 0, 0.1); tone(990, 90, 0.075, 0.1); },
    keyUp() { tone(990, 70, 0, 0.09); tone(660, 90, 0.075, 0.09); },
    rxOpen() { tone(784, 90, 0, 0.08); },
    rxClose(w) { if (roger()) { tone(1047, 90, w, 0.08); tone(784, 120, w + 0.095, 0.08); } } },
  space: { name: 'فضاء',
    keyDown() { tone(2525, 250, 0, 0.09); },
    keyUp() { tone(2475, 250, 0, 0.09); burst(90, 0.2, 0.26, 2400); },
    rxOpen() { burst(80, 0.18, 0, 2400); },
    rxClose(w) { if (roger()) tone(2475, 250, w, 0.08); burst(130, 0.28, w + (roger() ? 0.26 : 0), 2400); } },
  bell: { name: 'جرس',
    keyDown() { tone(1568, 110, 0, 0.1, 'triangle'); },
    keyUp() { tone(1047, 160, 0, 0.1, 'triangle'); },
    rxOpen() { tone(1319, 100, 0, 0.09, 'triangle'); },
    rxClose(w) { if (roger()) { tone(1568, 100, w, 0.09, 'triangle'); tone(1319, 100, w + 0.11, 0.09, 'triangle'); tone(1047, 220, w + 0.22, 0.09, 'triangle'); } } },
  robot: { name: 'آلي',
    keyDown() { [600, 900, 1300, 1800].forEach((f, i) => tone(f, 30, i * 0.035, 0.08, 'square')); },
    keyUp() { [1800, 1300, 900, 600].forEach((f, i) => tone(f, 30, i * 0.035, 0.08, 'square')); },
    rxOpen() { tone(1300, 40, 0, 0.07, 'sawtooth'); tone(1900, 40, 0.05, 0.07, 'sawtooth'); },
    rxClose(w) { if (roger()) [900, 1500, 700].forEach((f, i) => tone(f, 55, w + i * 0.065, 0.08, 'square')); } },
  mine: { name: 'صوتي',
    keyDown() { click(); burst(50, 0.18, 0.012); },
    keyUp() { click(); playClip(0.02); },
    rxOpen() { burst(110, 0.3); },
    rxClose(w) { const long = roger() ? playClip(w) : 0; burst(150, 0.32, w + long, 2100); click(w + long + 0.16); } },
  none: { name: 'بدون', keyDown() {}, keyUp() {}, rxOpen() {}, rxClose() {} }
};
/* الصوت اللي سجّله المستخدم: قطع ADPCM محفوظة على الجهاز */
function clipSamples() {
  const parts = store.get('myClip', []).map(p => decode(unb64(p)));
  const out = new Float32Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
function playClip(when) {
  const samples = clipSamples();
  if (!samples.length) return 0;
  const { c, bus } = deck(), b = c.createBuffer(1, samples.length, RATE), src = c.createBufferSource();
  b.getChannelData(0).set(samples); src.buffer = b; src.connect(bus); src.start(c.currentTime + when);
  return b.duration;
}
async function recordClip() {
  if (tx) return false;
  const parts = [];
  const mine = { live: false, pcm: new Int16Array(CHUNK), n: 0, st: { p: 0, i: 0 }, send: (h, audio) => { if (h.t === 'a' && parts.length < 8) parts.push(b64(audio)); } };
  tx = mine; audioCtx();
  try { await openMic(); }
  catch { tx = null; toast('ما قدرت أفتح المايك'); return false; }
  if (tx !== mine) return false;
  mine.live = true;
  await new Promise(r => setTimeout(r, 1500));
  if (tx !== mine) return false;          // انقطع (مثلا التطبيق راح للخلفية)
  flush(); tx = null; closeMic(); renderPtt();
  if (!parts.length) return false;
  store.set('myClip', parts); store.set('clipId', Date.now());
  return true;
}
const soundPack = () => PACKS[store.get('snd', 'classic')] || PACKS.classic;
const sfx = {
  keyDown() { soundPack().keyDown(); },
  keyUp() { soundPack().keyUp(); },
  rxOpen() { soundPack().rxOpen(); },
  rxClose(when = 0) { soundPack().rxClose(when); },
  deny() { tone(420, 90, 0, 0.12, 'square'); tone(420, 90, 0.13, 0.12, 'square'); },
  ring() { tone(880, 110); tone(1175, 140, 0.13); }
};
function playSfx(name, ...args) { stats.sfx.push(name); if (stats.sfx.length > 50) stats.sfx.shift(); try { sfx[name](...args); } catch {} }
/* يسجّل صوت الاستقبال كأرقام عشان يشغّله الآيفون وهو مقفل */
async function renderSound(play, seconds) {
  const Off = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  const c = new Off(1, Math.ceil(RATE * seconds), RATE), bus = c.createGain(); bus.connect(c.destination);
  const noise = c.createBuffer(1, RATE, RATE), d = noise.getChannelData(0);
  for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  stage = { c, bus, noise };
  try { play(); } finally { stage = null; }
  const pcm = (await c.startRendering()).getChannelData(0);
  let n = pcm.length; while (n > 1 && Math.abs(pcm[n - 1]) < 1e-4) n--;
  const out = new Uint8Array(new Int16Array(Array.from(pcm.subarray(0, n), v => Math.max(-1, Math.min(1, v)) * 32767)).buffer);
  let bin = '';
  for (let i = 0; i < out.length; i += 8192) bin += String.fromCharCode(...out.subarray(i, i + 8192));
  return btoa(bin);
}
function setHiss(on) {
  if (!ctx) return;
  const g0 = rig();
  if (on && !g0.hiss && store.get('fx', true)) {
    const src = ctx.createBufferSource(), g = ctx.createGain();
    src.buffer = g0.noise; src.loop = true; g.gain.value = 0.012; src.connect(g); g.connect(g0.rxIn); src.start(); g0.hiss = src;
  } else if (!on && g0.hiss) { g0.hiss.stop(); g0.hiss = null; }
}
const talkers = new Map();     // talkKey -> {t, name, label, timer}
const stats = { rxSamples: 0, rxPeak: 0, txChunks: 0, sfx: [] };
window.__wtStats = stats;

function playChunk(key, samples) {
  const t = talkers.get(key), c = audioCtx();
  if (!t || !samples.length) return;
  const buf = c.createBuffer(1, samples.length, RATE);
  buf.getChannelData(0).set(samples);
  const src = c.createBufferSource(); src.buffer = buf; src.connect(store.get('fx', true) ? rig().rxIn : rig().master);
  if (t.t < c.currentTime + 0.02 || t.t > c.currentTime + 3) t.t = c.currentTime + 0.3;
  src.start(t.t); t.t += buf.duration;
  stats.rxSamples += samples.length;
  feed(samples, 3);
  for (const v of samples) if (Math.abs(v) > stats.rxPeak) stats.rxPeak = Math.abs(v);
}
function talkerEnd(key) {
  const t = talkers.get(key);
  if (!t) return;
  clearTimeout(t.timer); talkers.delete(key);
  if (ctx) playSfx('rxClose', Math.max(0, t.t - ctx.currentTime));
  if (!talkers.size) setHiss(false);
  renderRx();
}
function onAudio(key, label, audio) {
  let t = talkers.get(key);
  if (!t) { t = { t: 0, label }; talkers.set(key, t); renderRx(); audioCtx(); playSfx('rxOpen'); setHiss(true); if (navigator.vibrate) try { navigator.vibrate(60); } catch {} }
  clearTimeout(t.timer);
  t.timer = setTimeout(() => talkerEnd(key), 1500);
  playChunk(key, decode(audio));
}

/* ---------- الميكروفون ---------- */
let mic = null, micTimer = null, tx = null;

async function openMic() {
  clearTimeout(micTimer);
  if (mic) return mic;
  try { if (navigator.audioSession) navigator.audioSession.type = 'play-and-record'; } catch {}
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
  const c = audioCtx();
  const source = c.createMediaStreamSource(stream);
  const proc = c.createScriptProcessor(2048, 1, 1);
  const mute = c.createGain(); mute.gain.value = 0;
  source.connect(proc); proc.connect(mute); mute.connect(c.destination);
  const ratio = c.sampleRate / RATE;
  let acc = 0, count = 0, pos = 0;
  proc.onaudioprocess = e => {
    if (!tx || !tx.live) return;
    feed(e.inputBuffer.getChannelData(0), 6);
    for (const v of e.inputBuffer.getChannelData(0)) {
      acc += v; count++; pos++;
      if (pos >= ratio) {
        pos -= ratio;
        tx.pcm[tx.n++] = Math.max(-1, Math.min(1, acc / count)) * 32767;
        acc = 0; count = 0;
        if (tx.n === CHUNK) flush();
      }
    }
  };
  mic = { stream, source, proc, mute };
  return mic;
}
function closeMic() {
  if (!mic || tx) return;
  mic.proc.onaudioprocess = null;
  mic.source.disconnect(); mic.proc.disconnect(); mic.mute.disconnect();
  mic.stream.getTracks().forEach(t => t.stop());
  mic = null;
  try { if (navigator.audioSession) navigator.audioSession.type = 'auto'; } catch {}
}

function flush() {
  if (!tx || !tx.n) return;
  const audio = encode(tx.pcm.subarray(0, tx.n), tx.st);
  tx.n = 0; stats.txChunks++;
  tx.send({ t: 'a' }, audio);
}

async function startTalk() {
  if (tx || !target()) return;
  if (talkers.size) { playSfx('deny'); return; }
  const tg = target();
  audioCtx();
  let chain = Promise.resolve();
  const id = randId();
  const mine = { live: false, pcm: new Int16Array(CHUNK), n: 0, st: { p: 0, i: 0 },
    send: (h, audio) => { chain = chain.then(() => tg.send({ ...h, id, ts: Date.now() }, audio)).catch(() => {}); } };
  tx = mine;
  renderPtt();
  try { await openMic(); }
  catch (e) {
    tx = null; renderPtt();
    toast('ما قدرت أفتح المايك — اسمح للتطبيق باستخدامه من إعدادات الجهاز');
    return;
  }
  if (tx !== mine) { micTimer = setTimeout(closeMic, 1000); return; }  // رفع إصبعه قبل ما يجهز المايك
  playSfx('keyDown');
  setTimeout(() => { if (tx === mine) { mine.live = true; renderPtt(); } }, 160);
  mine.limit = setTimeout(stopTalk, MAX_TALK);
}
function stopTalk() {
  if (!tx) return;
  const was = tx;
  if (was.live) { flush(); was.send({ t: 'e' }); }
  clearTimeout(was.limit);
  tx = null;
  playSfx('keyUp');
  micTimer = setTimeout(closeMic, isIOS ? 1500 : 30000);
  renderPtt();
}

/* ---------- الاتصال ---------- */
let client = null, channel = null, joining = 0;
let contacts = store.get('contacts', []);    // {code, pk, name, ok}
let requests = [];                           // {code, pk, name}
const lastSeen = new Map();
const members = new Map();                   // عدد الموجودين على الموجة
const keyLookups = new Map();
let selected = null, selectedGroup = null, tab = 'ch';
let groups = store.get('groups', []);        // {id, key, name, count}
const groupRooms = new Map();                // id -> {topic, key, members}
const myName = () => store.get('name', '') || 'مستخدم ' + me.code.slice(0, 4);

const pub = (topic, data, opts) => { if (client && client.connected) client.publish(topic, data, opts); };
const contact = code => contacts.find(c => c.code === code);
const saveContacts = () => { store.set('contacts', contacts); syncNative(); };

async function sendDirect(c, header, audio, topic, opts) {
  pub(topic || `${ROOT}/d/${c.code}`, await sealDirect(unb64(c.pk), { ...header, name: myName() }, audio), opts);
}
async function sendChannel(ch, header, audio) {
  pub(ch.topic, concat(new Uint8Array([2]), await seal(ch.key, pack({ ...header, from: me.code, name: myName(), ts: Date.now() }, audio))));
}
function publishKey() {
  pub(`${ROOT}/k/${me.code}`, JSON.stringify({ pk: b64(me.pkRaw) }), { retain: true, qos: 1 });
}

let tower = null;              // {addresses} إذا هذا الجهاز هو البرج
let linksKey = '';
const lanUrl = v => /^wss?:\/\//.test(v) ? v : `ws://${v.includes(':') ? v : v + ':' + TOWER_PORT}/mqtt`;
function linkList() {
  const list = [];
  if (store.get('useNet', true)) list.push({ name: 'نت', url: store.get('broker', DEFAULT_BROKER) });
  if (store.get('useBackup', true)) list.push({ name: 'احتياطي', url: store.get('backup', BACKUP_BROKER) });
  if (tower) list.push({ name: 'برج', url: `ws://127.0.0.1:${TOWER_PORT}/mqtt` });
  else if (store.get('lan', '') && lanAllowed) list.push({ name: 'محلي', url: lanUrl(store.get('lan', '')) });
  return list;
}
function connect() {
  if (client) client.end();
  let queue = Promise.resolve(), mine = null;
  const links = linkList();
  linksKey = JSON.stringify(links);
  mine = client = createMesh(links, {
    onState: () => { if (mine === client) setConn(); },
    onUp: () => {
      if (mine !== client) return;
      publishKey();
      if (channel) sendChannel(channel, { t: 'who' });
      contacts.forEach(c => { sendDirect(c, { t: 'ping', ts: Date.now() }); if (!c.ok) sendRequest(c); });
      groups.forEach(openRoom);
    },
    onMessage: (topic, payload) => {
      if (mine !== client) return;
      queue = queue.then(() => handle(topic, payload)).catch(() => {});
    }
  });
  client.subscribe([`${ROOT}/d/${me.code}`, `${ROOT}/r/${me.code}/+`], { qos: 1 });
  if (channel) client.subscribe(channel.topic);
  for (const room of groupRooms.values()) client.subscribe(room.topic);
  setConn();
  syncNative();
}
const reconnectIfChanged = () => { if (JSON.stringify(linkList()) !== linksKey) connect(); else syncNative(); };

const fresh = h => Math.abs(Date.now() - h.ts) < 10 * 60 * 1000;

async function handle(topic, data) {
  const parts = topic.split('/');
  if (parts[1] === 'k') return onKey(parts[2], data);
  if (!data.length) return;
  if (parts[1] === 'c') return onRoom(channel, data);
  if (parts[1] === 'g') return onRoom(groupRooms.get(parts[2]), data);
  const m = await openDirect(data);
  if (!m || m.code === me.code) return;
  if (parts[1] === 'r') {
    const [from, gid] = parts[3].split('_');
    if (gid) { if (from === m.code && m.h.t === 'grp' && await onInvite(m)) pub(topic, '', { retain: true, qos: 1 }); return; }
    return onRequest(from, m);
  }
  const c = contact(m.code);
  if (!c || !fresh(m.h)) return;            // نسمع فقط اللي ضفناهم
  lastSeen.set(c.code, Date.now());
  if (m.h.name && m.h.name !== c.name) { c.name = String(m.h.name).slice(0, 24); saveContacts(); }
  const key = 'p:' + c.code + ':' + m.h.id;
  if (m.h.t === 'a') onAudio(key, { code: c.code, text: c.name }, m.audio);
  else if (m.h.t === 'e') setTimeout(() => talkerEnd(key), 100);
  else if (m.h.t === 'ping') sendDirect(c, { t: 'pong', ts: Date.now() });
  renderContacts();
}

async function onRoom(room, data) {
  if (!room || data[0] !== 2) return;
  const { h, audio } = unpack(await open(room.key, data.subarray(1)));
  const isChannel = room === channel;
  if ((!isChannel && groupRooms.get(room.id) !== room) || h.from === me.code || !fresh(h)) return;
  const present = isChannel ? members : room.members;
  if (h.t === 'bye') present.delete(h.from);
  else present.set(h.from, Date.now());
  const key = room.topic + ':' + h.from + ':' + h.id;
  const name = String(h.name || '').slice(0, 24);
  const where = isChannel ? 'الموجة' : (groups.find(g => g.id === room.id) || {}).name;
  if (h.t === 'a') onAudio(key, { text: `${name} — ${where}` }, audio);
  else if (h.t === 'e') talkerEnd(key);
  else if (h.t === 'who') sendChannel(room, { t: 'here' });
  if (isChannel) renderChannel(); else renderGroups();
}

/* ---------- إضافة الأشخاص ---------- */
async function onKey(code, data) {
  const done = keyLookups.get(code);
  if (!done || !data.length) return;
  const pk = unb64(JSON.parse(td.decode(data)).pk);
  if (await codeOf(pk) === code) done(b64(pk));
}
function lookupKey(code) {
  return new Promise(resolve => {
    const topic = `${ROOT}/k/${code}`;
    const finish = v => { clearTimeout(timer); keyLookups.delete(code); client.unsubscribe(topic); resolve(v); };
    const timer = setTimeout(() => finish(null), 7000);
    keyLookups.set(code, finish);
    client.subscribe(topic, { qos: 1 });
  });
}
const sendRequest = c => sendDirect(c, { t: 'req', ts: Date.now() }, null, `${ROOT}/r/${c.code}/${me.code}`, { retain: true, qos: 1 });
const clearRequest = code => pub(`${ROOT}/r/${me.code}/${code}`, '', { retain: true, qos: 1 });

async function addContact(code) {
  if (code.length !== 12) return toast('الكود لازم يكون ١٢ خانة');
  if (code === me.code) return toast('هذا كودك أنت');
  if (contact(code)) return toast('مضاف من قبل');
  const req = requests.find(r => r.code === code);
  if (req) return accept(req);
  if (!client || !client.connected) return toast('ما فيه اتصال بالسيرفر');
  toast('أبحث عن الكود…');
  const pk = await lookupKey(code);
  if (!pk) return toast('ما لقيت الكود. تأكد منه وإن صاحبه فاتح التطبيق');
  if (contact(code)) return;
  const c = { code, pk, name: prettyCode(code), ok: false };
  contacts.push(c); saveContacts(); renderContacts();
  await sendRequest(c);
  toast('انرسل طلب الإضافة — لازم يقبله');
}
async function accept(r) {
  requests = requests.filter(x => x.code !== r.code);
  let c = contact(r.code);
  if (!c) { c = { code: r.code, pk: r.pk, name: r.name, ok: true }; contacts.push(c); }
  c.ok = true; saveContacts();
  clearRequest(r.code);
  renderContacts();
  await sendDirect(c, { t: 'ok', ts: Date.now() }, null, `${ROOT}/r/${c.code}/${me.code}`, { retain: true, qos: 1 });
}
async function onRequest(fromTopic, m) {
  if (fromTopic !== m.code) return;
  const name = String(m.h.name || prettyCode(m.code)).slice(0, 24);
  const c = contact(m.code);
  if (m.h.t === 'ok') {
    if (c) { c.ok = true; c.name = name; saveContacts(); toast(name + ' قبل إضافتك'); sendDirect(c, { t: 'ping', ts: Date.now() }); }
    clearRequest(m.code);
  } else if (m.h.t === 'req') {
    const r = { code: m.code, pk: b64(m.pkRaw), name };
    if (c) return accept(r);
    if (!requests.some(x => x.code === r.code)) { requests.push(r); playSfx('ring'); }
  }
  renderContacts();
}

/* ---------- الموجة ---------- */
async function joinChannel(freqRaw, pass) {
  const freq = normFreq(freqRaw);
  if (!freq) return toast('اكتب رقم الموجة أو اسمها');
  const mine = ++joining;
  const ch = await deriveChannel(freq, pass);
  if (mine !== joining) return;
  leaveChannel();
  channel = ch;
  if (client) client.subscribe(ch.topic);
  if (client && client.connected) sendChannel(ch, { t: 'who' });
  store.set('channel', { freq, pass });
  store.set('recent', [{ freq, pass }, ...store.get('recent', []).filter(r => r.freq !== freq || r.pass !== pass)].slice(0, 6));
  $('freq').value = freq; $('pass').value = pass;
  renderChannel(); renderRecent(); closeSheet(); syncNative();
}
function leaveChannel() {
  if (!channel) return;
  stopTalk();
  const old = channel; channel = null; members.clear();
  // لو رجع دخل نفس الموجة قبل ما يخلص الوداع، ما نلغي استقباله
  sendChannel(old, { t: 'bye' }).then(() => { if (client && !(channel && channel.topic === old.topic)) client.unsubscribe(old.topic); });
  renderChannel(); renderPtt(); syncNative();
}

/* ---------- القروبات ---------- */
const saveGroups = () => { store.set('groups', groups); syncNative(); };
async function openRoom(g) {
  let room = groupRooms.get(g.id);
  if (!room) {
    const key = await crypto.subtle.importKey('raw', unb64(g.key), 'AES-GCM', false, ['encrypt', 'decrypt']);
    room = groupRooms.get(g.id) || { id: g.id, topic: `${ROOT}/g/${g.id}`, key, members: new Map() };
    groupRooms.set(g.id, room);
  }
  if (client) client.subscribe(room.topic);
  if (client && client.connected) sendChannel(room, { t: 'who' });
  return room;
}
function sendInvite(g, c) {
  return sendDirect(c, { t: 'grp', ts: Date.now(), gid: g.id, gkey: g.key, gname: g.name, count: g.count }, null,
    `${ROOT}/r/${c.code}/${me.code}_${g.id}`, { retain: true, qos: 1 });
}
async function createGroup(name, codes) {
  const g = { id: randId() + randId(), key: b64(crypto.getRandomValues(new Uint8Array(32))), name, count: codes.length + 1 };
  groups.push(g); saveGroups();
  selectedGroup = g.id;
  await openRoom(g);
  renderGroups();
  closeSheet();
  for (const code of codes) { const c = contact(code); if (c) await sendInvite(g, c); }
  toast('انعمل القروب وانرسلت الدعوات');
}
async function onInvite(m) {
  const c = contact(m.code), h = m.h;
  if (!c || !c.ok || !/^[0-9a-f]{24}$/.test(h.gid) || typeof h.gkey !== 'string') return false;
  if (store.get('left', []).includes(h.gid)) return true;
  if (!groups.some(g => g.id === h.gid)) {
    const g = { id: h.gid, key: h.gkey, name: String(h.gname).slice(0, 30), count: Number(h.count) || 2 };
    groups.push(g); saveGroups();
    await openRoom(g);
    toast(`${c.name} ضافك في قروب ${g.name}`);
    renderGroups();
  }
  return true;
}
function leaveGroup(g) {
  stopTalk();
  const room = groupRooms.get(g.id);
  if (room) { sendChannel(room, { t: 'bye' }).then(() => client && client.unsubscribe(room.topic)); groupRooms.delete(g.id); }
  groups = groups.filter(x => x.id !== g.id); saveGroups();
  store.set('left', [g.id, ...store.get('left', [])].slice(0, 50));
  if (selectedGroup === g.id) selectedGroup = null;
  renderGroups();
}

/* ---------- الواجهة ---------- */
function target() {
  if (tab === 'ch') {
    if (!channel) return null;
    const ch = channel;
    return { label: 'موجة ' + ch.freq, send: (h, a) => sendChannel(ch, h, a) };
  }
  if (tab === 'gr') {
    const g = groups.find(x => x.id === selectedGroup), room = g && groupRooms.get(g.id);
    return room ? { label: 'قروب ' + g.name, send: (h, a) => sendChannel(room, h, a) } : null;
  }
  const c = selected && contact(selected);
  if (!c || !c.ok) return null;
  return { label: c.name, send: (h, a) => sendDirect(c, h, a) };
}
let toastTimer;
function toast(text) {
  $('toast').textContent = text; $('toast').hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').hidden = true; }, 3500);
}
function setConn() {
  const up = client ? client.up() : [];
  $('conn').textContent = up.length ? 'متصل: ' + up.join(' + ') : linkList().length ? 'يتصل…' : 'ما اخترت طريقة اتصال';
  $('conn').className = 'conn ' + (up.length ? 'on' : 'off');
  if ($('linkState')) $('linkState').textContent = up.length ? 'المتصل الآن: ' + up.join(' + ') : 'ما فيه اتصال';
  renderPtt();
}
function renderPtt() {
  if (!me) return;
  const tg = target(), online = client && client.connected, busy = talkers.size > 0;
  const state = tx ? 'tx' : busy ? 'rx' : 'idle';
  document.body.dataset.state = state;
  $('stateText').textContent = state === 'tx' ? 'إرسال' : state === 'rx' ? 'استقبال' : 'جاهز';
  const b = $('ptt');
  b.disabled = !tx && (!tg || !online);
  b.className = tx ? 'tx' : busy && tg ? 'busy' : '';
  $('pttText').textContent = tx ? (tx.live ? 'تكلّم…' : 'لحظة…') : !tg ? (tab === 'ch' ? 'ادخل موجة' : tab === 'pp' ? 'اختر شخص' : 'اختر قروب') : busy ? 'مشغول' : 'اضغط باستمرار وتكلّم';
  renderLcd(tg);
}

/* ---------- شاشة الجهاز ---------- */
const SEGMENTS = { a: '8,2 36,2 31,9 13,9', b: '38,4 38,39 34,36 33,11', c: '38,43 38,78 33,71 34,46', d: '8,80 36,80 31,73 13,73', e: '6,43 10,46 11,71 6,78', f: '6,4 11,11 10,36 6,39', g: '9,41 13,37.5 31,37.5 35,41 31,44.5 13,44.5' };
const DIGITS = { 0: 'abcdef', 1: 'bc', 2: 'abged', 3: 'abgcd', 4: 'fgbc', 5: 'afgcd', 6: 'afgedc', 7: 'abc', 8: 'abcdefg', 9: 'abfgcd', '-': 'g' };
function sevenSegment(text) {
  let x = 0, out = '';
  for (const ch of text) {
    if (ch === '.') { out += `<rect x="${x + 1}" y="72" width="8" height="8" rx="1"/>`; x += 12; continue; }
    out += `<g transform="translate(${x} 0)">` + Object.entries(SEGMENTS).map(([k, p]) => `<polygon points="${p}"${(DIGITS[ch] || '').includes(k) ? '' : ' class="off"'}/>`).join('') + '</g>';
    x += 44;
  }
  return `<svg viewBox="-6 0 ${x + 10} 82" preserveAspectRatio="xMidYMid meet"><g transform="skewX(-5)">${out}</g></svg>`;
}
let lcdShown = null;
function showBig(text) {
  if (text === lcdShown) return;
  lcdShown = text;
  const box = $('lcdFreq');
  box.setAttribute('aria-label', text);
  if (/^[\d.\-]{1,9}$/.test(text)) box.innerHTML = sevenSegment(text);   // أرقام وشرطات فقط
  else box.replaceChildren(el('span', { textContent: text, dir: 'auto' }));
}
function renderLcd(tg) {
  let tag = 'CH', big = '---.---', info = 'اضغط «الموجة» عشان تبدأ';
  if (tab === 'ch' && channel) {
    big = channel.freq;
    info = `${channel.pass ? '🔒 خاصة' : 'مفتوحة'} • الموجودين معك: ${members.size}`;
  } else if (tab === 'pp') {
    tag = 'شخص';
    const c = selected && contact(selected);
    info = 'اختر من «الأشخاص»';
    if (c) { big = c.name; info = !c.ok ? 'بانتظار القبول' : isOnline(c.code) ? 'متصل الآن' : 'غير متصل'; }
  } else if (tab === 'gr') {
    tag = 'قروب';
    const g = groups.find(x => x.id === selectedGroup), room = g && groupRooms.get(g.id);
    info = 'اختر من «القروبات»';
    if (g) { big = g.name; info = `${g.count} أعضاء • متصل معك: ${room ? room.members.size : 0}`; }
  }
  $('modeTag').textContent = tag;
  // مؤشر القرص في الراديو القديم
  const f = parseFloat(big);
  const base = Number.isFinite(f) ? Math.floor(f / 100) * 100 : 400;
  $('dial').querySelectorAll('span').forEach((n, i) => { n.textContent = base + i * 25; });
  $('dial').style.setProperty('--needle', (Number.isFinite(f) ? 4 + (f - base) * 0.92 : 50) + '%');
  showBig(big);
  $('chInfo').textContent = info;
  $('target').textContent = tg ? 'بتكلّم: ' + tg.label : '';
}
let level = 0;
function feed(samples, scale) {
  let sum = 0;
  for (let i = 0; i < samples.length; i += 4) sum += samples[i] * samples[i];
  level = Math.max(level, Math.min(1, Math.sqrt(sum / Math.ceil(samples.length / 4)) * scale));
}
function drawMeter() {
  const bars = $('meter').children, lit = tx || talkers.size ? Math.round(level * bars.length) : 0;
  for (let i = 0; i < bars.length; i++) bars[i].classList.toggle('on', i < lit);
  level *= 0.75;
}

function renderRx() {
  const list = [...talkers.values()].map(t => t.label.text);
  $('rx').replaceChildren(...(list.length ? [el('div', { className: 'bars' }, el('i', {}), el('i', {}), el('i', {}), el('i', {})), el('span', { textContent: list.join('، ') })] : []));
  renderPtt();
}
function el(tag, props, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids); return e;
}
function renderChannel() {
  for (const [k, t] of members) if (Date.now() - t > 45000) members.delete(k);
  $('leaveBtn').hidden = !channel;
  renderPtt();
}
function renderRecent() {
  $('recent').replaceChildren(...store.get('recent', []).map(r =>
    el('button', { type: 'button', textContent: r.freq + (r.pass ? ' 🔒' : ''), onclick: () => joinChannel(r.freq, r.pass) })));
}
const COLORS = ['#6366f1', '#0ea5e9', '#14b8a6', '#8b5cf6', '#ec4899', '#ef6c3b', '#65a30d'];
function avatar(name, seed) {
  const n = [...seed].reduce((a, ch) => a + ch.charCodeAt(0), 0);
  const a = el('div', { className: 'av', textContent: [...name.trim()][0] || '؟' }, el('i', {}));
  a.style.background = COLORS[n % COLORS.length];
  return a;
}
function icon(id) {
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg'), u = document.createElementNS(ns, 'use');
  s.setAttribute('class', 'ic'); u.setAttribute('href', '#' + id); s.append(u); return s;
}
function ask(text, yes) {
  const d = $('ask');
  $('askText').textContent = text; d.returnValue = '';
  d.onclose = () => { if (d.returnValue === 'yes') yes(); };
  d.showModal();
}
function row({ name, seed, sub, online, sel, pick, remove }) {
  return el('li', { className: (online ? 'online ' : '') + (sel ? 'sel' : ''), onclick: pick },
    avatar(name, seed),
    el('div', { className: 'nm' }, el('span', { textContent: name }), el('small', { textContent: sub })),
    el('button', { className: 'del', title: 'حذف', onclick: e => { e.stopPropagation(); remove(); } }, icon('i-x')));
}
const empty = text => el('li', { className: 'empty', textContent: text });
const isOnline = code => Date.now() - (lastSeen.get(code) || 0) < 50000;

function renderContacts() {
  $('badge').hidden = !requests.length; $('badge').textContent = requests.length;
  $('requests').replaceChildren(...requests.map(r => el('div', { className: 'card' },
    el('b', { textContent: `${r.name} يبي يضيفك` }),
    el('small', { className: 'muted', textContent: prettyCode(r.code), dir: 'ltr' }),
    el('div', { className: 'row' },
      el('button', { textContent: 'قبول', className: 'primary grow', onclick: () => accept(r) }),
      el('button', { textContent: 'رفض', className: 'ghost', onclick: () => { requests = requests.filter(x => x !== r); clearRequest(r.code); renderContacts(); } })))));
  $('contacts').replaceChildren(...(contacts.length ? contacts.map(c => row({
    name: c.name, seed: c.code, online: isOnline(c.code), sel: selected === c.code,
    sub: !c.ok ? 'بانتظار القبول' : isOnline(c.code) ? 'متصل الآن' : 'غير متصل',
    pick: () => { stopTalk(); selected = c.code; renderContacts(); if (c.ok) closeSheet(); },
    remove: () => ask('تحذف ' + c.name + '؟', () => {
      stopTalk();
      contacts = contacts.filter(x => x.code !== c.code); saveContacts();
      pub(`${ROOT}/r/${c.code}/${me.code}`, '', { retain: true, qos: 1 });
      if (selected === c.code) selected = null;
      renderContacts();
    })
  })) : [empty('ما أضفت أحد للحين. أرسل كودك أو أدخل كود صاحبك.')]));
  renderPtt();
}
function renderGroups() {
  $('groups').replaceChildren(...(groups.length ? groups.map(g => {
    const room = groupRooms.get(g.id);
    if (room) for (const [k, t] of room.members) if (Date.now() - t > 45000) room.members.delete(k);
    const n = room ? room.members.size : 0;
    return row({
      name: g.name, seed: g.id, online: n > 0, sel: selectedGroup === g.id,
      sub: `${g.count} أعضاء • متصل معك: ${n}`,
      pick: () => { stopTalk(); selectedGroup = g.id; renderGroups(); closeSheet(); },
      remove: () => ask('تطلع من قروب ' + g.name + '؟', () => leaveGroup(g))
    });
  }) : [empty('اجمع أصحابك في قروب وكلّمهم كلهم بضغطة وحدة.')]));
  renderPtt();
}
function openGroupDialog() {
  const ready = contacts.filter(c => c.ok);
  if (!ready.length) return toast('أضف أشخاص أول من تبويب الأشخاص');
  $('groupName').value = '';
  $('pick').replaceChildren(...ready.map(c => el('label', {}, el('input', { type: 'checkbox', value: c.code }), c.name)));
  $('groupDlg').returnValue = ''; $('groupDlg').showModal();
}
function openSheet(t) {
  showTab(t);
  $('sheetTitle').textContent = { ch: 'الموجة', pp: 'الأشخاص', gr: 'القروبات' }[t];
  $('sheet').hidden = false;
  for (const [name, id] of [['ch', 'tabCh'], ['pp', 'tabPp'], ['gr', 'tabGr']]) $(id).classList.toggle('active', t === name);
}
function closeSheet() {
  $('sheet').hidden = true;
  for (const id of ['tabCh', 'tabPp', 'tabGr']) $(id).classList.remove('active');
}
const toggleSheet = t => (!$('sheet').hidden && tab === t) ? closeSheet() : openSheet(t);
function showTab(t) {
  stopTalk(); tab = t;
  for (const [name, view, btn] of [['ch', 'viewCh', 'tabCh'], ['pp', 'viewPp', 'tabPp'], ['gr', 'viewGr', 'tabGr']]) {
    $(view).hidden = t !== name; $(btn).classList.toggle('active', t === name && !$('sheet').hidden);
  }
  renderPtt();
}

function bind() {
  $('tabCh').onclick = () => toggleSheet('ch');
  $('tabPp').onclick = () => toggleSheet('pp');
  $('tabGr').onclick = () => toggleSheet('gr');
  $('sheetClose').onclick = closeSheet;
  setInterval(drawMeter, 80);
  $('newGroupBtn').onclick = openGroupDialog;
  $('groupDlg').onclose = () => {
    if ($('groupDlg').returnValue !== 'create') return;
    const codes = [...$('pick').querySelectorAll('input:checked')].map(i => i.value);
    if (!codes.length) return toast('اختر شخص واحد على الأقل');
    createGroup($('groupName').value.trim() || 'قروبي', codes);
  };
  $('welcome').onclose = () => store.set('name', $('firstName').value.trim());
  $('chForm').onsubmit = e => { e.preventDefault(); document.activeElement.blur(); joinChannel($('freq').value, $('pass').value.trim()); };
  $('leaveBtn').onclick = () => { joining++; leaveChannel(); store.set('channel', null); };
  $('addForm').onsubmit = e => { e.preventDefault(); const code = parseCode($('addCode').value); $('addCode').value = ''; addContact(code); };
  $('copyBtn').onclick = async () => {
    const text = prettyCode(me.code);
    try { await navigator.clipboard.writeText(text); }
    catch { const t = el('textarea', { value: text }); document.body.append(t); t.select(); document.execCommand('copy'); t.remove(); }
    toast('انتسخ الكود');
  };
  bindSettings();

  const turnVol = () => $('volKnob').style.setProperty('--turn', (-110 + volume * 73) + 'deg');
  turnVol();
  $('volKnob').onclick = () => {
    volume = (volume + 1) % VOLUMES.length; store.set('vol', volume); turnVol();
    rig().master.gain.value = VOLUMES[volume];
    syncNative();
    click(); tone(1000, 80, 0.03);
    toast('مستوى الصوت ' + VOLUMES[volume] * 100 + '%');
  };
  let chTurn = 0;
  $('chKnob').onclick = () => {
    const recent = store.get('recent', []);
    if (recent.length < 2) return toast('ادخل موجتين أو أكثر عشان تقلّب بينها');
    const next = recent[recent.length - 1];
    $('chKnob').style.setProperty('--turn', (chTurn += 45) + 'deg');
    click(); showTab('ch'); joinChannel(next.freq, next.pass);
  };

  const b = $('ptt');
  b.onpointerdown = e => { if (e.button) return; e.preventDefault(); try { b.setPointerCapture(e.pointerId); } catch {} startTalk(); };
  b.onpointerup = b.onpointercancel = b.onlostpointercapture = stopTalk;
  b.oncontextmenu = e => e.preventDefault();
  const typing = () => /INPUT|TEXTAREA|BUTTON/.test(document.activeElement.tagName) && document.activeElement !== b;
  addEventListener('keydown', e => { if (e.code === 'Space' && !typing() && !document.querySelector('dialog[open]')) { e.preventDefault(); if (!e.repeat) startTalk(); } });
  addEventListener('keyup', e => { if (e.code === 'Space' && tx) { e.preventDefault(); stopTalk(); } });
  addEventListener('blur', stopTalk);
  // آيفون ما يشغّل الصوت إلا بعد أول لمسة
  addEventListener('pointerdown', () => audioCtx(), { capture: true });
  addEventListener('touchend', () => audioCtx(), { capture: true });
  addEventListener('visibilitychange', () => { if (document.hidden) hidden(); else shown(); });
}
/* التطبيق راح للخلفية أو رجع */
let parked = false;
function hidden() {
  stopTalk(); clearTimeout(micTimer); closeMic();
  // الآيفون يوقّف الصفحة، فالمستقبِل الأصلي هو اللي يستلم
  if (native && native.kind === 'ios' && store.get('bg', true)) {
    parked = true;
    for (const key of [...talkers.keys()]) { clearTimeout(talkers.get(key).timer); talkers.delete(key); }
    setHiss(false); renderRx();
    if (client) client.end();
  }
}
function shown() {
  wakeLock();
  if (ctx) audioCtx();
  if (parked) { parked = false; connect(); }
  else if (client) client.reconnect();
}
window.__wtHidden = hidden;
window.__wtShown = shown;

/* ---------- الشكل ---------- */
const SKINS = [['black', 'أسود', '#1b1e22'], ['army', 'عسكري', '#4d5532'], ['yellow', 'أصفر', '#f2b705'], ['red', 'أحمر', '#a3202b'], ['blue', 'أزرق', '#1f3c69'], ['white', 'أبيض', '#e6e9ed']];
const LCDS = [['amber', 'كهرماني', '#ffab2e'], ['green', 'أخضر', '#8fdc5a'], ['blue', 'أزرق', '#49b8ff'], ['white', 'أبيض', '#dfe6ea'], ['red', 'أحمر', '#ff5a4d']];
const MODELS = [['handheld', 'يدوي'], ['car', 'سيارة'], ['vintage', 'خشبي قديم'], ['modern', 'عصري']];
function applyLook(skin = store.get('skin', 'black'), lcd = store.get('lcd', 'amber'), model = store.get('model', 'handheld')) {
  document.body.dataset.model = model;
  document.body.dataset.skin = skin;
  document.body.dataset.lcd = lcd;
}

/* ---------- الجهاز نفسه: أندرويد / ويندوز / آيفون ---------- */
const native = window.AndroidRadio ? {
  kind: 'android',
  background: async on => window.AndroidRadio.setBackground(on),
  tower: async on => JSON.parse(window.AndroidRadio.tower(on)),
  battery: () => window.AndroidRadio.askBattery()
} : window.desktopRadio ? {
  kind: 'windows',
  background: on => window.desktopRadio.setBackground(on),
  tower: on => window.desktopRadio.tower(on)
} : window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform() ? {
  kind: 'ios',
  background: async () => {},
  sync: cfg => window.Capacitor.nativePromise('Radio', 'sync', { json: JSON.stringify(cfg) })
} : null;
const lanAllowed = !!native || location.protocol !== 'https:';

let syncTimer, sounds = null;
function syncNative() {
  if (!native || !native.sync || !me) return;
  clearTimeout(syncTimer);
  syncTimer = setTimeout(async () => {
    try {
      const id = store.get('snd', 'classic') + roger() + store.get('clipId', 0);
      // لو فشل تسجيل الصوت، الاستقبال بالخلفية يشتغل بدونه
      if (!sounds || sounds.id !== id) sounds = { id, open: await renderSound(() => soundPack().rxOpen(), 0.6).catch(() => ''), close: await renderSound(() => soundPack().rxClose(0), 2.2).catch(() => '') };
      const rooms = [];
      if (channel) rooms.push({ topic: channel.topic, key: channel.raw });
      for (const g of groups) rooms.push({ topic: `${ROOT}/g/${g.id}`, key: g.key });
      const people = [];
      for (const c of contacts) people.push({ code: c.code, pk: c.pk, key: await rawKeyFor(c.pk) });
      await native.sync({
        enabled: store.get('bg', true), brokers: linkList().map(l => l.url), root: ROOT,
        code: me.code, pk: b64(me.pkRaw), name: myName(), volume: VOLUMES[volume], fx: store.get('fx', true),
        rooms, people, open: sounds.open, close: sounds.close
      });
    } catch (e) { console.warn('native sync', e); }
  }, 100);
}

async function setTower(on) {
  if (!native || !native.tower) return;
  let result = null;
  if (on) result = await native.tower(true);
  else await native.tower(false);
  tower = result && result.ok ? result : null;
  store.set('tower', !!tower);
  if (on && !tower) toast('ما قدرت أشغّل البرج على هذا الجهاز');
}
function showTower() {
  $('towerInfo').textContent = tower
    ? (tower.addresses.length ? 'عنوان البرج: ' + tower.addresses.join(' أو ') : 'البرج شغّال — وصّل الجهاز بشبكة واي فاي أو نقطة اتصال عشان يطلع العنوان')
    : '';
}

function chips(box, items, current, onPick) {
  box.replaceChildren(...items.map(([id, name, color]) => {
    const b = el('button', { type: 'button', className: 'chip' + (id === current ? ' on' : ''), onclick: () => {
      for (const other of box.children) other.classList.remove('on');
      b.classList.add('on'); onPick(id);
    } });
    if (color) b.append(el('i', { style: 'background:' + color }));
    b.append(name);
    b.dataset.id = id;
    return b;
  }));
}
function bindSettings() {
  let pick = {};
  $('settingsBtn').onclick = () => {
    pick = { model: store.get('model', 'handheld'), skin: store.get('skin', 'black'), lcd: store.get('lcd', 'amber'), snd: store.get('snd', 'classic') };
    const preview = () => applyLook(pick.skin, pick.lcd, pick.model);
    chips($('modelPick'), MODELS, pick.model, id => { pick.model = id; preview(); });
    chips($('skinPick'), SKINS, pick.skin, id => { pick.skin = id; preview(); });
    chips($('lcdPick'), LCDS, pick.lcd, id => { pick.lcd = id; preview(); });
    chips($('sndPick'), Object.entries(PACKS).map(([id, p]) => [id, p.name]), pick.snd, id => {
      pick.snd = id;
      showRecord();
      if (id === 'mine' && !store.get('myClip', []).length) return toast('اضغط «سجّل صوتك» أول');
      const p = PACKS[id]; audioCtx(); p.keyDown(); setTimeout(() => p.keyUp(), 350); setTimeout(() => p.rxClose(0), id === 'mine' ? 2200 : 900);
    });
    const showRecord = () => { $('recordBtn').hidden = pick.snd !== 'mine'; };
    showRecord();
    $('recordBtn').onclick = async () => {
      $('recordBtn').disabled = true; $('recordBtn').textContent = 'تكلّم الآن…';
      const ok = await recordClip();
      $('recordBtn').disabled = false; $('recordBtn').textContent = 'سجّل صوتك (ثانية ونص)';
      if (ok) { audioCtx(); playClip(0.2); toast('انحفظ صوتك'); }
    };
    $('optFx').checked = store.get('fx', true); $('optRoger').checked = roger(); $('myName').value = store.get('name', '');
    $('broker').value = store.get('broker', DEFAULT_BROKER);
    $('optNet').checked = store.get('useNet', true); $('optBackup').checked = store.get('useBackup', true);
    $('lan').value = store.get('lan', ''); $('lanRow').hidden = !lanAllowed;
    $('towerRow').hidden = !(native && native.tower); $('optTower').checked = !!tower; showTower();
    $('bgRow').hidden = !native; $('optBg').checked = store.get('bg', true);
    $('batteryBtn').hidden = !(native && native.battery);
    $('bgHint').textContent = !native ? '' : native.kind === 'windows' ? 'زر الإغلاق يخفي التطبيق جنب الساعة ويبقى يستقبل.' : 'تسمع والشاشة مقفلة. الإرسال يحتاج تفتح التطبيق. لو الجوال مطفي أو سكّرت التطبيق من قائمة التطبيقات ما يوصلك شي.';
    setConn();
    $('settings').returnValue = ''; $('settings').showModal();
  };
  $('optTower').onchange = async () => { await setTower($('optTower').checked); $('optTower').checked = !!tower; showTower(); reconnectIfChanged(); };
  $('batteryBtn').onclick = () => native.battery();
  $('settings').onclose = () => {
    const v = $('settings').returnValue, url = $('broker').value.trim();
    if (v === 'save') {
      store.set('name', $('myName').value.trim());
      store.set('fx', $('optFx').checked); store.set('roger', $('optRoger').checked);
      store.set('model', pick.model); store.set('skin', pick.skin); store.set('lcd', pick.lcd); store.set('snd', pick.snd);
      store.set('useNet', $('optNet').checked); store.set('useBackup', $('optBackup').checked);
      store.set('lan', latinDigits($('lan').value).replace(/\s/g, ''));
      if (native) { store.set('bg', $('optBg').checked); native.background($('optBg').checked); }
      if (/^wss?:\/\//.test(url)) store.set('broker', url);
    } else if (v === 'reset') store.set('broker', DEFAULT_BROKER);
    applyLook();
    setHiss(talkers.size > 0);
    reconnectIfChanged();
  };
}
let lock = null;
async function wakeLock() { try { if (!lock || lock.released) lock = await navigator.wakeLock.request('screen'); } catch {} }

async function init() {
  if (!window.crypto || !crypto.subtle) { document.body.textContent = 'لازم تفتح التطبيق عبر رابط https'; return; }
  await loadIdentity();
  $('myCode').textContent = prettyCode(me.code);
  applyLook(); bind(); renderContacts(); renderGroups(); renderRecent();
  if (!store.get('name', '')) $('welcome').showModal();
  if (native && native.background) native.background(store.get('bg', true));
  if (store.get('tower', false)) await setTower(true);
  connect();
  const last = store.get('channel');
  if (last) joinChannel(last.freq, last.pass);
  wakeLock();
  setInterval(() => {
    contacts.forEach(c => sendDirect(c, { t: 'ping', ts: Date.now() }));
    if (channel) sendChannel(channel, { t: 'here' });
    for (const room of groupRooms.values()) sendChannel(room, { t: 'here' });
    renderContacts(); renderGroups(); renderChannel();
  }, 20000);
  if ('serviceWorker' in navigator && location.protocol === 'https:' && !/Electron|; wv\)/.test(navigator.userAgent) && location.hostname !== 'wt.local')
    navigator.serviceWorker.register('sw.js').catch(() => {});
}
init();
})();
