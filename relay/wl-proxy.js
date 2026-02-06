// Simple IP-allowlist reverse proxy for WhisperLink
// Exposes:
// - :3000 -> Next dev server at 127.0.0.1:3100
// - :3001 -> Socket.io relay at 127.0.0.1:3101 (supports websockets)
//
// This is NOT a firewall. It's an application-layer gate.

const http = require('http');
const httpProxy = require('http-proxy');

const ALLOW_IPS = (process.env.WHISPERLINK_ALLOW_IPS || '').split(',').map(s => s.trim()).filter(Boolean);

function normIp(ip) {
  if (!ip) return '';
  // handle ::ffff:1.2.3.4
  if (ip.startsWith('::ffff:')) return ip.slice(7);
  return ip;
}

function isAllowed(remoteAddress) {
  if (ALLOW_IPS.length === 0) return true; // if unset, allow all
  const ip = normIp(remoteAddress);
  return ALLOW_IPS.includes(ip);
}

function makeProxyServer({ listenPort, target }) {
  const proxy = httpProxy.createProxyServer({
    target,
    ws: true,
    xfwd: true,
  });

  proxy.on('error', (err, req, res) => {
    try {
      if (res && !res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
      }
      res && res.end('Bad gateway');
    } catch {}
  });

  const server = http.createServer((req, res) => {
    const ip = req.socket.remoteAddress;
    if (!isAllowed(ip)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('Forbidden');
    }
    proxy.web(req, res);
  });

  server.on('upgrade', (req, socket, head) => {
    const ip = req.socket.remoteAddress;
    if (!isAllowed(ip)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      return socket.destroy();
    }
    proxy.ws(req, socket, head);
  });

  server.listen(listenPort, '0.0.0.0', () => {
    console.log(`[proxy] listening on :${listenPort} -> ${target} allow=${ALLOW_IPS.length ? ALLOW_IPS.join(',') : 'ALL'}`);
  });

  return server;
}

makeProxyServer({ listenPort: 3000, target: 'http://127.0.0.1:3100' });
makeProxyServer({ listenPort: 3001, target: 'http://127.0.0.1:3101' });
