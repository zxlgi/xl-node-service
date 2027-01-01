// Personal VLESS over WebSocket server (readable, no dependencies)
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const UUID = process.env.UUID || 'efe71bfb-72b7-4311-aba7-fb4d1c88db67';
const WS_PATH = process.env.WS_PATH || '/xl-node';
const PORT = process.env.PORT || process.env.SERVER_PORT || 3000;
const uuidBytes = Buffer.from(UUID.replace(/-/g, ''), 'hex');

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('ok\n');
});

server.on('upgrade', (req, socket) => {
  if (!req.url.startsWith(WS_PATH)) { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);

  let buf = Buffer.alloc(0);
  let remote = null;
  let headerDone = false;

  function sendFrame(data) {
    const len = data.length;
    let head;
    if (len < 126) { head = Buffer.from([0x82, len]); }
    else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x82; head[1] = 126; head.writeUInt16BE(len, 2); }
    else { head = Buffer.alloc(10); head[0] = 0x82; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
    socket.write(Buffer.concat([head, data]));
  }

  function handlePayload(payload) {
    if (headerDone) { if (remote) remote.write(payload); return; }
    // VLESS header: version(1) uuid(16) addonLen(1) addons cmd(1) port(2) addrType(1) addr
    if (payload.length < 22) { socket.destroy(); return; }
    if (!payload.subarray(1, 17).equals(uuidBytes)) { socket.destroy(); return; }
    const addonLen = payload[17];
    let off = 18 + addonLen;
    const cmd = payload[off]; off += 1;
    if (cmd !== 1) { socket.destroy(); return; } // TCP only
    const port = payload.readUInt16BE(off); off += 2;
    const addrType = payload[off]; off += 1;
    let host;
    if (addrType === 1) { host = [...payload.subarray(off, off + 4)].join('.'); off += 4; }
    else if (addrType === 2) { const l = payload[off]; off += 1; host = payload.subarray(off, off + l).toString(); off += l; }
    else if (addrType === 3) {
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(payload.readUInt16BE(off + i * 2).toString(16));
      host = parts.join(':'); off += 16;
    } else { socket.destroy(); return; }
    const rest = payload.subarray(off);
    headerDone = true;
    sendFrame(Buffer.from([0, 0])); // VLESS response header
    remote = net.connect(port, host, () => { if (rest.length) remote.write(rest); });
    remote.on('data', sendFrame);
    remote.on('error', () => socket.destroy());
    remote.on('close', () => socket.destroy());
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      let payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
      if (masked) {
        const mask = buf.subarray(off, off + 4);
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      }
      buf = buf.subarray(off + maskLen + len);
      if (opcode === 8) { socket.destroy(); return; }
      if (opcode === 9) { socket.write(Buffer.from([0x8a, 0])); continue; }
      if (opcode === 1 || opcode === 2 || opcode === 0) handlePayload(payload);
    }
  });
  socket.on('error', () => { if (remote) remote.destroy(); });
  socket.on('close', () => { if (remote) remote.destroy(); });
});

server.listen(PORT, () => console.log('listening on', PORT));
