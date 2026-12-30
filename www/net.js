'use strict';
/* شبكة متعددة: نفس الرسالة تنرسل على كل الطرق المتصلة (إنترنت، احتياطي، برج محلي)، والمكرر ينشال عند الاستقبال. */
function createMesh(links, { onUp, onState, onMessage }) {
  const subs = new Map();          // topic -> opts
  const seen = new Map();          // بصمة الرسالة -> وقت وصولها
  let ended = false;
  const list = [];

  function duplicate(topic, payload) {
    // مفاتيح الأشخاص ورسائل المسح ما تتكرر بشكل يضر
    if (payload.length < 29 || topic.split('/')[1] === 'k') return false;
    let tag = '';
    for (let i = payload.length - 16; i < payload.length; i++) tag += payload[i].toString(16).padStart(2, '0');
    const key = topic + '|' + payload.length + '|' + tag, now = Date.now();
    const at = seen.get(key);
    if (at && now - at < 120000) return true;
    seen.delete(key); seen.set(key, now);
    while (seen.size > 600) seen.delete(seen.keys().next().value);
    return false;
  }

  const mesh = {
    get connected() { return list.some(l => l.c.connected); },
    up: () => list.filter(l => l.c.connected).map(l => l.name),
    publish(topic, data, opts) { for (const l of list) if (l.c.connected) l.c.publish(topic, data, opts); },
    subscribe(topics, opts) {
      for (const t of [].concat(topics)) {
        subs.set(t, opts || { qos: 0 });
        for (const l of list) if (l.c.connected) l.c.subscribe(t, subs.get(t));
      }
    },
    unsubscribe(topic) { subs.delete(topic); for (const l of list) if (l.c.connected) l.c.unsubscribe(topic); },
    reconnect() { for (const l of list) if (!l.c.connected) l.c.reconnect(); },
    end() { ended = true; for (const l of list) l.c.end(true); }
  };

  for (const { name, url } of links) {
    let c;
    try {
      c = mqtt.connect(url, { clientId: 'wt_' + Math.random().toString(16).slice(2, 14), clean: true, keepalive: 30, reconnectPeriod: 2500, connectTimeout: 10000, queueQoSZero: false, resubscribe: false });
    } catch { continue; }
    list.push({ name, c });
    c.on('connect', () => {
      if (ended) return;
      for (const [t, o] of subs) c.subscribe(t, o);
      onState(); onUp();
    });
    c.on('close', () => { if (!ended) onState(); });
    c.on('error', () => {});
    c.on('message', (topic, payload) => {
      if (ended) return;
      const u8 = new Uint8Array(payload);
      if (!duplicate(topic, u8)) onMessage(topic, u8);
    });
  }
  return mesh;
}
