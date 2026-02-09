const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');
const { WebSocket, createWebSocketStream } = require('ws');

const UUID = process.env.UUID || '5efabea4-f6d4-91fd-b8f0-17e004c89c60';
const PORT = process.env.PORT || 3000;
const WSPATH = process.env.WSPATH || `api/v1/user?token=${UUID.slice(0, 8)}&lang=en`;
const uuid = UUID.replace(/-/g, '');

const httpServer = http.createServer((req, res) => {
  res.writeHead(204);
  res.end();
});

const wss = new WebSocket.Server({ server: httpServer });

function resolveHost(host) {
  return new Promise((resolve, reject) => {
    if (/^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(host)) {
      resolve(host);
      return;
    }
    const req = https.get(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, {
      headers: { 'Accept': 'application/dns-json' },
      timeout: 5000
    }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const json = JSON.parse(data);
          if (json.Status === 0 && json.Answer) {
            const ip = json.Answer.find(r => r.type === 1);
            if (ip) { resolve(ip.data); return; }
          }
          reject(new Error('No A record'));
        } catch { reject(new Error('Parse error')); }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
  });
}

// VLESS
function handleVless(ws, msg) {
  const id = msg.slice(1, 17);
  if (!id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) return false;

  const VERSION = msg[0];
  let i = msg.slice(17, 18).readUInt8() + 19;
  const port = msg.slice(i, i += 2).readUInt16BE(0);
  const ATYP = msg.slice(i, i += 1).readUInt8();
  const host = ATYP == 1 ? msg.slice(i, i += 4).join('.') :
    (ATYP == 2 ? new TextDecoder().decode(msg.slice(i + 1, i += 1 + msg.slice(i, i + 1).readUInt8())) :
    (ATYP == 3 ? msg.slice(i, i += 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':') : ''));

  ws.send(new Uint8Array([VERSION, 0]));
  const duplex = createWebSocketStream(ws);
  resolveHost(host).then(ip => {
    net.connect({ host: ip, port }, function () {
      this.write(msg.slice(i));
      duplex.on('error', () => {}).pipe(this).on('error', () => {}).pipe(duplex);
    }).on('error', () => {});
  }).catch(() => {
    net.connect({ host, port }, function () {
      this.write(msg.slice(i));
      duplex.on('error', () => {}).pipe(this).on('error', () => {}).pipe(duplex);
    }).on('error', () => {});
  });

  return true;
}

// Trojan
function handleTrojan(ws, msg) {
  if (msg.length < 58) return false;

  const hash = crypto.createHash('sha224').update(UUID).digest('hex');
  if (msg.slice(0, 56).toString() !== hash) return false;

  let offset = 56;
  if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;
  if (msg[offset] !== 0x01) return false;
  offset++;

  const atyp = msg[offset++];
  let host, port;
  if (atyp === 0x01) {
    host = msg.slice(offset, offset + 4).join('.');
    offset += 4;
  } else if (atyp === 0x03) {
    const len = msg[offset++];
    host = msg.slice(offset, offset + len).toString();
    offset += len;
  } else if (atyp === 0x04) {
    host = msg.slice(offset, offset + 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':');
    offset += 16;
  } else {
    return false;
  }

  port = msg.readUInt16BE(offset);
  offset += 2;
  if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;

  const duplex = createWebSocketStream(ws);
  resolveHost(host).then(ip => {
    net.connect({ host: ip, port }, function () {
      if (offset < msg.length) this.write(msg.slice(offset));
      duplex.on('error', () => {}).pipe(this).on('error', () => {}).pipe(duplex);
    }).on('error', () => {});
  }).catch(() => {
    net.connect({ host, port }, function () {
      if (offset < msg.length) this.write(msg.slice(offset));
      duplex.on('error', () => {}).pipe(this).on('error', () => {}).pipe(duplex);
    }).on('error', () => {});
  });

  return true;
}

wss.on('connection', (ws, req) => {
  const path = req.url?.replace(/^\/+/, '') || '';
  if (path !== WSPATH) { ws.close(); return; }

  ws.once('message', (msg) => {
    if (msg.length > 17 && msg[0] === 0) {
      const id = msg.slice(1, 17);
      if (id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) {
        if (handleVless(ws, msg)) return;
      }
    }
    if (!handleTrojan(ws, msg)) ws.close();
  }).on('error', () => {});
});

httpServer.listen(PORT, () => console.log(`Running on port ${PORT}`));
