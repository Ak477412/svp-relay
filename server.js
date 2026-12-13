const http = require('http');
const crypto = require('crypto');
const PORT = process.env.PORT || 8787;
const rooms = new Map();
const key0 = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function acc(k){ return crypto.createHash('sha1').update(k + key0).digest('base64'); }
function sendText(s, str){
  const p = Buffer.from(str, 'utf8'); let h;
  if (p.length < 126) h = Buffer.from([0x81, p.length]);
  else if (p.length < 65536){ h = Buffer.alloc(4); h[0]=0x81; h[1]=126; h.writeUInt16BE(p.length, 2); }
  else { h = Buffer.alloc(10); h[0]=0x81; h[1]=127; h.writeBigUInt64BE(BigInt(p.length), 2); }
  try { s.write(Buffer.concat([h, p])); } catch (e){}
}
const server = http.createServer((req, res) => {
  res.writeHead(200, {'content-type': 'text/plain; charset=utf-8'});
  res.end('svp relay ok');
});
server.on('upgrade', (req, sock) => {
  const code = (req.url || '/').slice(1).split('?')[0].toUpperCase();
  const key = req.headers['sec-websocket-key'];
  if (!code || !key) return sock.destroy();
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + acc(key) + '\r\n\r\n');
  let set = rooms.get(code);
  if (!set){ set = new Set(); rooms.set(code, set); }
  if (set.size >= 8) return sock.destroy();
  set.add(sock);
  let buf = Buffer.alloc(0);
  sock.on('data', chunk => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2){
      const op = buf[0] & 0x0f, masked = buf[1] & 0x80;
      let len = buf[1] & 0x7f, off = 2;
      if (len === 126){ if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127){ if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const ml = masked ? 4 : 0;
      if (buf.length < off + ml + len) return;
      const mask = masked ? buf.slice(off, off + 4) : null;
      const data = Buffer.from(buf.slice(off + ml, off + ml + len));
      if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
      buf = buf.slice(off + ml + len);
      if (op === 8){ sock.destroy(); return; }
      if (op === 1){
        const txt = data.toString('utf8');
        if (txt.length > 65536) continue;
        for (const c of set) if (c !== sock && !c.destroyed) sendText(c, txt);
      }
    }
  });
  const clean = () => { set.delete(sock); if (!set.size) rooms.delete(code); };
  sock.on('close', clean); sock.on('error', clean);
});
server.listen(PORT, () => console.log('relay on ' + PORT));
