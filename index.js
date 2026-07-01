const express = require('express');
const crypto = require('crypto');
const app = express();
const port = 3000;

const SECRET = crypto.randomBytes(64).toString('hex');
const TOKEN_EXPIRY_MS = 5 * 60 * 1000;

const users = {
  "admin": { hwid: "A1-B2-C3-D4-E5", hwidBan: false, sub: "admin" },
  "test":  { hwid: "F6-G7-H8-I9-J0", hwidBan: false, sub: "test" },
};

function base64url(buf) {
  return (Buffer.isBuffer(buf) ? buf : Buffer.from(buf))
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function createToken(payload) {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body   = base64url(JSON.stringify(payload));
  const sig    = base64url(
    crypto.createHmac('sha256', SECRET).update(header + '.' + body).digest()
  );
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [header, body, sig] = parts;
  const expected = base64url(
    crypto.createHmac('sha256', SECRET).update(header + '.' + body).digest()
  );
  if (sig !== expected) return null;

  const payload = JSON.parse(Buffer.from(body, 'base64').toString());
  if (Date.now() > payload.exp) return null;

  return payload;
}

// GET /start — client reads JSON and extracts "bearer" field
app.get('/start', (req, res) => {
  const userKey = req.query.user || req.query.username || 'admin';
  const hwid    = req.query.hwid || 'unknown';

  const user = users[userKey];
  if (!user) {
    return res.status(403).json({ error: 'user not found' });
  }
  if (user.hwidBan) {
    return res.status(403).json({ error: 'hwid banned' });
  }
  if (user.hwid !== hwid) {
    return res.status(403).json({ error: 'hwid mismatch' });
  }

  const now = Date.now();
  const token = createToken({
    sub: user.sub,
    hwid: hwid,
    iat: now,
    exp: now + TOKEN_EXPIRY_MS,
  });

  console.log(`[start] issued token for ${user.sub} (hwid: ${hwid})`);

  // FIXED: Changed "token" to "bearer" and added "refresh_token" to match the script
  res.json({ 
    "bearer": token, 
    "refresh_token": "mock_refresh_token_" + now 
  });
});

// GET /finish?bearer=TOKEN — client eval()s the plain text JS response
app.get('/finish', (req, res) => {
  const token = req.query.bearer;

  if (!token) {
    console.log('[finish] REJECTED — no bearer token provided');
    return res.status(400).send('error: missing bearer token');
  }

  console.log(`[finish] bearer received: ${token.substring(0, 40)}...`);

  const payload = verifyToken(token);
  if (!payload) {
    console.log('[finish] REJECTED — invalid or expired token');
    return res.status(401).send('error: invalid or expired token');
  }

  console.log(`[finish] VERIFIED — user: ${payload.sub}`);

  // Plain text JS — the client will eval() this directly
  const cheatCode = `
console.log("[backend] authenticated as ${payload.sub}");
console.log("[backend] token issued: ${new Date(payload.iat).toISOString()}");

var module = Process.findModuleByName("GameAssembly.dll");
if (!module) module = Process.findModuleByName("libil2cpp.so");
if (!module) module = Process.findModuleByName("GameAssembly.so");
if (!module) { console.log("[backend] GameAssembly not found!"); }
else { console.log("[backend] GameAssembly base: " + module.base); }
`.trim();

  res.type('text/plain').send(cheatCode);
});

app.listen(port, () => {
  console.log(`Backend running on port ${port}`);
  console.log(`HMAC secret: ${SECRET.substring(0, 16)}...`);
});