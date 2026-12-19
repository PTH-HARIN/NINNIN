const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'db.json');
const UPLOADS_DIR = path.join(__dirname, 'uploads');

if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const ADMIN_USER = process.env.ADMIN_USERNAME;
const ADMIN_PASS = process.env.ADMIN_PASSWORD;

const SEPAY_API_KEY = process.env.SEPAY_API_KEY;

const COOKIE_NAME = 'ninnin_token';
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365;

const ADMIN_COOKIE = 'admin_session';
const ADMIN_COOKIE_MAX_AGE = 60 * 60 * 24 * 7;
const adminSessions = new Map();

const PAYMENT_CONFIG = {
  bankId: process.env.BANK_ID,
  accountNo: process.env.BANK_ACCOUNT,
  accountName: process.env.BANK_ACCOUNT_NAME,
  template: process.env.BANK_TEMPLATE
};

// ===== MULTER =====
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const id = crypto.randomBytes(8).toString('hex');
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${id}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 100 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const okExt = /\.(jpeg|jpg|png|gif|webp|mp4|webm|mov|m4v)$/i;
    const okMime = /^(image|video)\//i;
    if (okExt.test(file.originalname) && okMime.test(file.mimetype)) cb(null, true);
    else cb(new Error('Loại file không hỗ trợ'));
  }
});

// ===== DB =====
function loadDB() {
  if (!fs.existsSync(DB_FILE)) return { records: {}, ipMap: {}, media: [] };
  try {
    const raw = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!raw.records) {
      const migrated = { records: {}, ipMap: {}, media: [] };
      for (const [ip, rec] of Object.entries(raw)) {
        const token = 'legacy-' + crypto.randomBytes(8).toString('hex');
        migrated.records[token] = {
          ...rec,
          token,
          ipHistory: [],
          transfers: rec.paidAmount
            ? [{ amount: rec.paidAmount, date: new Date().toISOString(), note: 'legacy' }]
            : []
        };
        migrated.ipMap[ip] = [token];
      }
      return migrated;
    }
    if (!raw.ipMap) raw.ipMap = {};
    if (!raw.media) raw.media = [];
    for (const rec of Object.values(raw.records)) {
      if (!Array.isArray(rec.transfers)) {
        rec.transfers = rec.paidAmount
          ? [{ amount: rec.paidAmount, date: new Date().toISOString(), note: 'migrate' }]
          : [];
        delete rec.paidAmount;
      }
    }
    return raw;
  } catch {
    return { records: {}, ipMap: {}, media: [] };
  }
}

function saveDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// ===== HELPERS =====
function getClientIP(req) {
  const cfIp = req.headers['cf-connecting-ip'];
  const xff = req.headers['x-forwarded-for'];
  let ip = cfIp || (xff ? xff.split(',')[0].trim() : req.socket.remoteAddress);
  if (ip && ip.startsWith('::ffff:')) ip = ip.replace('::ffff:', '');
  return ip || 'unknown';
}

function generateRandomMemo() {
  const num = Math.floor(1000 + Math.random() * 9000);
  const randHex = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `NININ ${randHex}${num}`;
}

function generateToken() {
  return 't-' + crypto.randomBytes(12).toString('hex');
}

function extractToken(req) {

  const h = req.headers['x-device-token'];
  if (h && typeof h === 'string' && h.length > 5) return h;
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(new RegExp(`${COOKIE_NAME}=([^;]+)`));
  if (match) return decodeURIComponent(match[1]);
  return null;
}

function linkIp(db, ip, token) {
  if (!ip || !token) return;
  if (!db.ipMap[ip]) db.ipMap[ip] = [];
  if (!db.ipMap[ip].includes(token)) db.ipMap[ip].push(token);
}

async function getIpLocation(ip) {
  try {
    if (!ip || ip === 'unknown' || ip === '127.0.0.1' || ip === '::1') return 'Localhost';
    const res = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,regionName,city`);
    const data = await res.json();
    if (data.status === 'success') {
      return `${data.city || ''}, ${data.regionName || ''}, ${data.country || ''}`.trim();
    }
  } catch {}
  return 'Không xác định';
}

function getYearMonth(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

function getMonthlyTotal(record, yearMonth) {
  const ym = yearMonth || getYearMonth();
  return (record.transfers || [])
    .filter(t => (t.date || '').slice(0, 7) === ym)
    .reduce((sum, t) => sum + (Number(t.amount) || 0), 0);
}

function getTotal(record) {
  return (record.transfers || []).reduce((s, t) => s + (Number(t.amount) || 0), 0);
}

function parseSePayDate(str) {
  if (!str) return new Date().toISOString();
  const iso = String(str).replace(' ', 'T');
  const d = new Date(iso);
  return isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

async function findOrCreateRecord(db, token, ip) {
  if (token && db.records[token]) {
    const record = db.records[token];
    if (ip && ip !== record.ip) {
      if (!record.ipHistory) record.ipHistory = [];
      if (record.ip && !record.ipHistory.includes(record.ip)) record.ipHistory.push(record.ip);
      record.ip = ip;
      linkIp(db, ip, token);
    }
    record.lastSeen = new Date().toISOString();
    if (!Array.isArray(record.transfers)) record.transfers = [];
    return { record, isNew: false };
  }
  if (ip && db.ipMap[ip] && db.ipMap[ip].length === 1) {
    const existingToken = db.ipMap[ip][0];
    const existingRecord = db.records[existingToken];
    if (existingRecord) {
      const targetToken = token || existingToken;
      if (targetToken !== existingToken) {
        db.records[targetToken] = { ...existingRecord, token: targetToken };
        linkIp(db, ip, targetToken);
      }
      db.records[targetToken].lastSeen = new Date().toISOString();
      if (!Array.isArray(db.records[targetToken].transfers)) db.records[targetToken].transfers = [];
      return { record: db.records[targetToken], isNew: false, migrated: true };
    }
  }
  const finalToken = token || generateToken();
  const location = await getIpLocation(ip);
  const record = {
    token: finalToken,
    ip: ip || 'unknown',
    ipHistory: [],
    location,
    memo: generateRandomMemo(),
    transfers: [],
    createdAt: new Date().toISOString(),
    lastSeen: new Date().toISOString()
  };
  db.records[finalToken] = record;
  linkIp(db, ip, finalToken);
  return { record, isNew: true };
}

function isAdmin(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(new RegExp(`${ADMIN_COOKIE}=([^;]+)`));
  if (!match) return false;
  const token = decodeURIComponent(match[1]);
  const expiry = adminSessions.get(token);
  if (!expiry || expiry < Date.now()) {
    adminSessions.delete(token);
    return false;
  }
  return true;
}

// ===== APP =====
app.set('trust proxy', true);
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOADS_DIR));
app.use('/images', express.static(path.join(__dirname, 'images')));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});
// Main QR endpoint
app.get('/api/qr', async (req, res) => {
  const ip = getClientIP(req);
  const token = extractToken(req);
  const db = loadDB();

  const { record, isNew, migrated } = await findOrCreateRecord(db, token, ip);
  saveDB(db);

  res.setHeader('Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(record.token)}; Path=/; Max-Age=${COOKIE_MAX_AGE}; SameSite=Lax`
  );

  const qrUrl =
    `https://vietqr.app/img?bank=${PAYMENT_CONFIG.bankId}&acc=${PAYMENT_CONFIG.accountNo}&template=${PAYMENT_CONFIG.template}` +
    `&des=${encodeURIComponent(record.memo)}&holder=${encodeURIComponent(PAYMENT_CONFIG.accountName)}&fullacc=false&showinfo=true`;

  const monthlyPaid = getMonthlyTotal(record);
  const totalPaid = getTotal(record);

  const mediaSorted = [...db.media].sort((a, b) => a.milestone - b.milestone);
  const unlockedMedia = mediaSorted.filter(m => monthlyPaid >= m.milestone);
  const nextMilestone = mediaSorted.find(m => m.milestone > monthlyPaid);

  res.json({
    token: record.token,
    ip: record.ip,
    location: record.location,
    memo: record.memo,
    accountName: PAYMENT_CONFIG.accountName,
    bank: PAYMENT_CONFIG.bankId.toUpperCase(),
    accountNo: PAYMENT_CONFIG.accountNo,
    qrUrl,
    monthlyPaid,
    totalPaid,
    yearMonth: getYearMonth(),
    unlockedMedia,
    nextMilestone: nextMilestone ? nextMilestone.milestone : null,
    allMedia: mediaSorted,
    isNew: !!isNew,
    migrated: !!migrated
  });
});

// Download route (attachment)
app.get('/download/:id', (req, res) => {
  const db = loadDB();
  const media = db.media.find(m => m.id === req.params.id);
  if (!media) return res.status(404).send('Không tìm thấy');
  const filePath = path.join(UPLOADS_DIR, media.filename);
  if (!fs.existsSync(filePath)) return res.status(404).send('File không tồn tại');
  res.download(filePath, media.originalName || media.filename);
});

// Download the VietQR image through the server to avoid browser CORS restrictions.
app.get('/api/qr/download', async (req, res) => {
  const ip = getClientIP(req);
  const token = extractToken(req);
  const db = loadDB();
  const { record } = await findOrCreateRecord(db, token, ip);
  saveDB(db);

  const qrUrl =
    `https://vietqr.app/img?bank=${PAYMENT_CONFIG.bankId}&acc=${PAYMENT_CONFIG.accountNo}&template=${PAYMENT_CONFIG.template}` +
    `&des=${encodeURIComponent(record.memo)}&holder=${encodeURIComponent(PAYMENT_CONFIG.accountName)}&fullacc=false&showinfo=true`;

  try {
      const response = await fetch(qrUrl);
      if (!response.ok) throw new Error(`VietQR returned ${response.status}`);

      const contentType = response.headers.get('content-type') || 'image/png';

      res.setHeader('Content-Type', contentType);
      res.setHeader(
          'Content-Disposition',
          'attachment; filename="qr-gop-gao-NINNIN.svg"'
      );

      res.send(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      console.error('QR download failed:', error);
      res.redirect(qrUrl);
    }
});

// ===== SEPAY WEBHOOK (nguồn tiền duy nhất) =====
app.post('/api/webhook/sepay', (req, res) => {
  const auth = (req.headers['authorization'] || '').trim();
  if (auth !== `Apikey ${SEPAY_API_KEY}`) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const body = req.body || {};

  if (body.transferType && body.transferType !== 'in') {
    return res.json({ ok: true, ignored: 'not incoming' });
  }

  const content = (body.content || body.description || '').toString().trim();
  const amount = Number(body.transferAmount || body.amount || 0);
  if (!content || !(amount > 0)) {
    return res.status(400).json({ error: 'Missing content or amount' });
  }

  const db = loadDB();
  const upper = content.toUpperCase();
  const record = Object.values(db.records).find(r => upper.includes(r.memo.toUpperCase()));

  if (!record) {
    return res.status(404).json({ error: 'Không khớp memo nào', content });
  }

  if (!Array.isArray(record.transfers)) record.transfers = [];
  const sepayId = body.id || body.referenceCode;
  if (sepayId && record.transfers.some(t => t.sepayId === sepayId)) {
    return res.json({ ok: true, duplicate: true });
  }

  record.transfers.push({
    amount,
    date: parseSePayDate(body.transactionDate),
    note: body.description || 'SePay',
    gateway: body.gateway || '',
    referenceCode: body.referenceCode || '',
    sepayId: sepayId || null,
    content
  });
  record.lastUpdated = new Date().toISOString();
  saveDB(db);

  res.json({
    ok: true,
    token: record.token,
    memo: record.memo,
    monthlyPaid: getMonthlyTotal(record)
  });
});

// ===== ADMIN AUTH =====
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const session = crypto.randomBytes(24).toString('hex');
    adminSessions.set(session, Date.now() + ADMIN_COOKIE_MAX_AGE * 1000);
    res.setHeader('Set-Cookie',
      `${ADMIN_COOKIE}=${session}; Path=/; Max-Age=${ADMIN_COOKIE_MAX_AGE}; SameSite=Lax; HttpOnly`
    );
    res.json({ ok: true });
  } else {
    res.status(401).json({ ok: false, error: 'Sai tài khoản hoặc mật khẩu' });
  }
});

app.post('/api/admin/logout', (req, res) => {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(new RegExp(`${ADMIN_COOKIE}=([^;]+)`));
  if (match) adminSessions.delete(decodeURIComponent(match[1]));
  res.setHeader('Set-Cookie', `${ADMIN_COOKIE}=; Path=/; Max-Age=0`);
  res.json({ ok: true });
});

app.get('/api/admin/check', (req, res) => {
  res.json({ isAdmin: isAdmin(req) });
});

// ===== ADMIN MEDIA =====
app.post('/api/admin/upload', (req, res, next) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  next();
}, upload.array('files', 20), (req, res) => {
  const files = req.files || [];
  if (files.length === 0) return res.status(400).json({ error: 'Không có file' });

  const milestoneNum = parseInt(req.body.milestone, 10);
  if (isNaN(milestoneNum) || milestoneNum < 0) {
    files.forEach(f => { try { fs.unlinkSync(f.path); } catch {} });
    return res.status(400).json({ error: 'Mốc tiền không hợp lệ' });
  }

  const title = (req.body.title || '').toString().slice(0, 200);
  const db = loadDB();
  const created = [];

  for (const file of files) {
    const type = file.mimetype.startsWith('video') ? 'video' : 'image';
    const media = {
      id: crypto.randomBytes(8).toString('hex'),
      type,
      filename: file.filename,
      url: `/uploads/${file.filename}`,
      originalName: file.originalname,
      milestone: milestoneNum,
      title,
      createdAt: new Date().toISOString()
    };
    db.media.push(media);
    created.push(media);
  }
  saveDB(db);

  res.json({ ok: true, media: created, count: created.length });
});

app.get('/api/admin/media', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const db = loadDB();
  const groupsMap = {};
  for (const m of db.media) {
    if (!groupsMap[m.milestone]) groupsMap[m.milestone] = [];
    groupsMap[m.milestone].push(m);
  }
  const groups = Object.keys(groupsMap)
    .map(k => Number(k))
    .sort((a, b) => a - b)
    .map(milestone => ({
      milestone,
      count: groupsMap[milestone].length,
      media: groupsMap[milestone].sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt))
    }));
  res.json({ groups, media: [...db.media].sort((a, b) => a.milestone - b.milestone) });
});

// Xoá cả nhóm — đặt TRƯỚC route :id
app.delete('/api/admin/media/group/:milestone', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const milestone = parseInt(req.params.milestone, 10);
  if (isNaN(milestone)) return res.status(400).json({ error: 'Mốc không hợp lệ' });

  const db = loadDB();
  const toDelete = db.media.filter(m => m.milestone === milestone);
  if (toDelete.length === 0) return res.status(404).json({ error: 'Không có media nào ở mốc này' });

  for (const m of toDelete) {
    try { fs.unlinkSync(path.join(UPLOADS_DIR, m.filename)); } catch {}
  }
  db.media = db.media.filter(m => m.milestone !== milestone);
  saveDB(db);

  res.json({ ok: true, deleted: toDelete.length, milestone });
});

// Xoá 1 media
app.delete('/api/admin/media/:id', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const db = loadDB();
  const idx = db.media.findIndex(m => m.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Không tìm thấy' });
  try { fs.unlinkSync(path.join(UPLOADS_DIR, db.media[idx].filename)); } catch {}
  db.media.splice(idx, 1);
  saveDB(db);
  res.json({ ok: true });
});

// ===== ADMIN RECORDS (read-only, tiền chỉ vào qua SePay) =====
app.get('/api/admin/records', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const db = loadDB();
  const ym = getYearMonth();
  const records = Object.values(db.records).map(r => ({
    token: r.token,
    memo: r.memo,
    ip: r.ip,
    ipHistory: r.ipHistory || [],
    location: r.location,
    monthlyPaid: getMonthlyTotal(r, ym),
    totalPaid: getTotal(r),
    transfers: r.transfers || [],
    createdAt: r.createdAt,
    lastSeen: r.lastSeen
  })).sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen));
  res.json({ records, yearMonth: ym });
});

// Xoá 1 transfer (chỉ để dọn giao dịch trùng/sai từ webhook)
app.delete('/api/admin/records/:token/transfer/:index', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const db = loadDB();
  const record = db.records[req.params.token];
  if (!record) return res.status(404).json({ error: 'Không tìm thấy' });
  const idx = parseInt(req.params.index, 10);
  if (!Array.isArray(record.transfers) || idx < 0 || idx >= record.transfers.length) {
    return res.status(400).json({ error: 'Chỉ mục không hợp lệ' });
  }
  record.transfers.splice(idx, 1);
  saveDB(db);
  res.json({ ok: true, record, monthlyPaid: getMonthlyTotal(record), totalPaid: getTotal(record) });
});

// SePay info (cho admin xem URL + hướng dẫn cấu hình)
app.get('/api/admin/sepay-info', (req, res) => {
  if (!isAdmin(req)) return res.status(401).json({ error: 'Chưa đăng nhập' });
  const protocol = req.protocol;
  const host = req.headers.host;
  res.json({
    webhookUrl: `${protocol}://${host}/api/webhook/sepay`,
    authHeader: 'Authorization: Apikey <SEPAY_API_KEY>',
    keyConfigured: SEPAY_API_KEY !== 'CHANGE_ME_SEPAY_API_KEY'
  });
});

app.listen(PORT, '0.0.0.0', async () => {
  console.log(`SePay webhook: POST /api/webhook/sepay`);
  if (SEPAY_API_KEY === 'CHANGE_ME_SEPAY_API_KEY') {
    console.log('Chưa set SEPAY_API_KEY — webhook sẽ luôn trả 401!');
  }
});
