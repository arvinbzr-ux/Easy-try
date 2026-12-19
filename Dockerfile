# syntax=docker/dockerfile:1
FROM public.ecr.aws/docker/library/node:20-alpine
WORKDIR /app

COPY <<'EOF' /app/server.js
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || 'easy-try-secret-v4-cloud-987654321';

// کلید ذخیره‌سازی ابری رایگان (بدون نیاز به کارت بانکی و Volume)
const CLOUD_KEY = process.env.CLOUD_KEY || 'easy_try_arvinbzr_v4_9f2c1a7b';
const CLOUD_GET = 'https://textdb.online/get/?key=' + CLOUD_KEY;
const CLOUD_UPD = 'https://textdb.online/update/?key=' + CLOUD_KEY + '&value=';

const DATA_DIR = fs.existsSync('/data') ? '/data' : path.join(__dirname, 'data');
try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}

const UFILE = path.join(DATA_DIR, 'users.json');
const CFILE = path.join(DATA_DIR, 'comments.json');
const SFILE = path.join(DATA_DIR, 'settings.json');

const readJ = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJ = (f, d) => {
  try {
    const tmp = f + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(d));
    fs.renameSync(tmp, f);
  } catch {}
};

let users = readJ(UFILE, []);
let comments = readJ(CFILE, []);
let settings = readJ(SFILE, null);

if (!settings) {
  settings = {
    tonBase: 650000,
    starsBase: 2500,
    dailyIncreasePercent: 10,
    startDay: Math.floor(Date.now() / 86400000)
  };
  writeJ(SFILE, settings);
}

const nid = a => a.length ? Math.max(...a.map(x => x.id)) + 1 : 1;

// --- همگام‌سازی ابری (برای دیده شدن نظرات در مرورگرهای مختلف و ماندگاری) ---
let lastCloud = 0;
async function loadCloud(force = false) {
  const now = Date.now();
  if (!force && now - lastCloud < 700) return;
  lastCloud = now;
  try {
    const r = await fetch(CLOUD_GET + '&_=' + now, { headers: { 'Cache-Control': 'no-cache' } });
    if (!r.ok) return;
    const txt = (await r.text()).trim();
    if (!txt || txt === 'null' || txt === 'undefined') return;
    const obj = JSON.parse(txt);
    if (obj && typeof obj === 'object') {
      if (Array.isArray(obj.u)) users = obj.u;
      if (Array.isArray(obj.c)) comments = obj.c;
      if (obj.s && typeof obj.s === 'object') settings = { ...settings, ...obj.s };
      writeJ(UFILE, users);
      writeJ(CFILE, comments);
      writeJ(SFILE, settings);
    }
  } catch (e) {
    console.error('cloud load:', e.message);
  }
}

async function saveCloud() {
  const payload = JSON.stringify({ u: users, c: comments, s: settings });
  writeJ(UFILE, users);
  writeJ(CFILE, comments);
  writeJ(SFILE, settings);
  lastCloud = Date.now();
  try {
    // اگر حجم داده زیاد شد، نظرات قدیمی‌تر را برای ارسال کوتاه می‌کنیم
    let body = payload;
    if (body.length > 5000) {
      const trimmed = { u: users, c: comments.slice(0, 40), s: settings };
      body = JSON.stringify(trimmed);
    }
    await fetch(CLOUD_UPD + encodeURIComponent(body), { method: 'GET' });
  } catch (e) {
    console.error('cloud save:', e.message);
  }
}

// --- نرمال‌سازی ایمیل (جلوگیری از ثبت‌نام تکراری جیمیل) ---
function normalizeEmail(raw) {
  let e = String(raw || '').trim().toLowerCase();
  const at = e.lastIndexOf('@');
  if (at <= 0) return e;
  let local = e.slice(0, at);
  let domain = e.slice(at + 1);
  if (domain === 'googlemail.com') domain = 'gmail.com';
  if (domain === 'gmail.com') {
    local = local.split('+')[0].replace(/\./g, '');
  }
  return local + '@' + domain;
}

// --- محاسبه قیمت روزانه تون و استارز (+۱۰٪ مرکب در روز) ---
function getDailyPrices() {
  const today = Math.floor(Date.now() / 86400000);
  const daysPassed = Math.max(0, today - Number(settings.startDay || today));
  const rate = Number(settings.dailyIncreasePercent || 10) / 100;
  const factor = Math.pow(1 + rate, daysPassed);
  return {
    dailyIncreasePercent: Number(settings.dailyIncreasePercent || 10),
    dayNumber: daysPassed + 1,
    nextUpdateAt: (today + 1) * 86400000,
    ton: {
      base: Number(settings.tonBase || 650000),
      current: Math.round(Number(settings.tonBase || 650000) * factor),
      unit: 'تومان'
    },
    stars: {
      base: Number(settings.starsBase || 2500),
      current: Math.round(Number(settings.starsBase || 2500) * factor),
      unit: 'تومان'
    }
  };
}

// --- رمز عبور ---
const hashPw = (pw) => {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return salt + ':' + hash;
};
const verifyPw = (pw, stored) => {
  try {
    const [salt, hash] = (stored || '').split(':');
    if (!salt || !hash) return false;
    const h = crypto.scryptSync(pw, salt, 64).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(hash, 'hex'));
  } catch { return false; }
};

// --- توکن‌های امضاشده ---
const sign = (d) => crypto.createHmac('sha256', SECRET).update(d).digest('base64url');
const makeToken = (obj) => {
  const p = Buffer.from(JSON.stringify(obj)).toString('base64url');
  return p + '.' + sign(p);
};
const verifyToken = (tok) => {
  if (!tok || typeof tok !== 'string') return null;
  const i = tok.lastIndexOf('.');
  if (i <= 0) return null;
  const p = tok.slice(0, i), sig = tok.slice(i + 1);
  const exp = sign(p);
  if (sig.length !== exp.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(exp))) return null;
  try {
    const obj = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    if (obj.exp && obj.exp < Date.now()) return null;
    return obj;
  } catch { return null; }
};

const parseCookies = (req) => {
  const c = {};
  (req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) {
      try { c[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch {}
    }
  });
  return c;
};

const getAuthUser = (req) => {
  const c = parseCookies(req);
  const payload = verifyToken(c.auth);
  if (!payload || !payload.uid) return null;
  return users.find(u => u.id === payload.uid) || null;
};

const getCsrfFromCookie = (req) => {
  const c = parseCookies(req);
  const payload = verifyToken(c.csrf);
  return payload && payload.t ? payload.t : null;
};

// --- محدودکننده نرخ ---
const rl = new Map();
const checkRL = (ip, max, win) => {
  const now = Date.now();
  const arr = (rl.get(ip) || []).filter(t => now - t < win);
  if (arr.length >= max) return false;
  arr.push(now);
  rl.set(ip, arr);
  return true;
};

const readBody = (req) => new Promise(resolve => {
  let b = '';
  req.on('data', chunk => { b += chunk; if (b.length > 100000) req.destroy(); });
  req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve({}); } });
});

const secHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate'
};

const sendJson = (res, status, obj, extra = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders, ...extra });
  res.end(JSON.stringify(obj));
};

const setCookie = (name, value, maxAge = 604800) =>
  `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;

const HTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Easy-Try</title>
<style>
*{box-sizing:border-box;margin:0}
body{font-family:system-ui,sans-serif;max-width:800px;margin:0 auto;padding:1rem;background:#f5f7fa;color:#1a202c;line-height:1.6}
.card{background:#fff;border-radius:12px;padding:1.5rem;box-shadow:0 2px 8px rgba(0,0,0,.06);margin-bottom:1rem}
label{display:block;margin-bottom:.3rem;font-weight:500}
input,textarea,select{width:100%;padding:.7rem;border:1px solid #cbd5e0;border-radius:8px;margin-bottom:.9rem;font:inherit}
button{padding:.7rem 1.4rem;border:none;border-radius:8px;background:#2563eb;color:#fff;cursor:pointer;font:inherit}
button.small{padding:.3rem .7rem;font-size:.8rem;background:#475569}
button.ghost{background:none;color:#2563eb;padding:0;font-size:.85rem}
.error{color:#dc2626;margin-bottom:.5rem}.success{color:#16a34a;margin-bottom:.5rem}
.comment{padding:.8rem 0;border-bottom:1px solid #e2e8f0}.comment-meta{color:#64748b;font-size:.85rem;display:flex;justify-content:space-between;align-items:center;gap:.5rem;flex-wrap:wrap}
.rating{color:#f59e0b}
nav{display:flex;gap:1rem;justify-content:flex-end;margin-bottom:1rem;flex-wrap:wrap}
nav a{color:#2563eb;text-decoration:none}
.price-row{display:flex;justify-content:space-between;align-items:center;padding:.8rem 0;border-bottom:1px solid #e2e8f0}
.price-val{font-weight:700;color:#1d4ed8}
.badge{display:inline-block;background:#dbeafe;color:#1d4ed8;padding:.2rem .6rem;border-radius:999px;font-size:.8rem}
.actions{display:flex;gap:.5rem;align-items:center;margin-top:.4rem;flex-wrap:wrap}
</style></head>
<body>
<nav><a href="#home">خانه</a><a href="#login">ورود</a><a href="#register">ثبت‌نام</a><a href="#account">حساب</a></nav>

<div id="view-home" class="view">
  <div class="card"><h1>Easy-Try</h1><p>به سایت خوش آمدید.</p></div>

  <div class="card">
    <h2>قیمت روز تون و استارز</h2>
    <p style="color:#64748b;font-size:.9rem;margin-bottom:.8rem">
      افزایش خودکار <span id="inc-pct">10</span>٪ روزانه — روز <span id="price-day">1</span> — تا افزایش بعدی: <strong id="price-countdown">...</strong>
    </p>
    <div class="price-row">
      <div><strong>تون (TON)</strong> <span class="badge" id="ton-badge"></span></div>
      <div class="price-val" id="ton-price">...</div>
    </div>
    <div class="price-row" style="border-bottom:none">
      <div><strong>استارز تلگرام (Stars)</strong> <span class="badge" id="stars-badge"></span></div>
      <div class="price-val" id="stars-price">...</div>
    </div>
  </div>

  <div class="card">
    <h2>نظرات کاربران</h2>
    <div id="comments">در حال بارگذاری...</div>
  </div>

  <div class="card">
    <h2>نظر بده</h2>
    <p id="comment-msg"></p>
    <p id="comment-hint" style="display:none">برای نظر دادن باید <a href="#login">وارد شوی</a>.</p>
    <form id="comment-form" style="display:none">
      <label>امتیاز:</label>
      <select id="comment-rating">
        <option value="">بدون امتیاز</option>
        <option value="5">★★★★★</option>
        <option value="4">★★★★</option>
        <option value="3">★★★</option>
        <option value="2">★★</option>
        <option value="1">★</option>
      </select>
      <label>متن نظر:</label>
      <textarea id="comment-content" rows="4" minlength="5" maxlength="2000" required></textarea>
      <button type="submit">ثبت نظر</button>
    </form>
  </div>
</div>

<div id="view-login" class="view" style="display:none">
  <div class="card"><h1>ورود</h1><p id="login-msg"></p>
    <form id="login-form">
      <label>ایمیل:</label><input id="login-email" type="email" required>
      <label>رمز:</label><input id="login-password" type="password" required>
      <button type="submit">ورود</button>
    </form>
    <p style="margin-top:1rem">حساب نداری؟ <a href="#register">ثبت‌نام کن</a></p>
  </div>
</div>

<div id="view-register" class="view" style="display:none">
  <div class="card"><h1>ثبت‌نام</h1><p id="register-msg"></p>
    <form id="register-form">
      <label>نام کاربری:</label><input id="reg-username" required minlength="3" maxlength="30" pattern="[a-zA-Z0-9_]+">
      <label>ایمیل:</label><input id="reg-email" type="email" required>
      <label>رمز:</label><input id="reg-password" type="password" required minlength="8">
      <p style="font-size:.85rem;color:#64748b;margin-bottom:.9rem">رمز: حداقل ۸ کاراکتر با حرف بزرگ، کوچک و عدد</p>
      <button type="submit">ثبت‌نام</button>
    </form>
    <p style="margin-top:1rem">حساب داری؟ <a href="#login">وارد شو</a></p>
  </div>
</div>

<div id="view-account" class="view" style="display:none">
  <div class="card"><h1>حساب کاربری</h1>
    <div id="profile">...</div>
    <button id="logout-btn" style="margin-top:1rem">خروج</button>
  </div>
  <div class="card"><h2>تغییر رمز عبور</h2>
    <p id="pw-msg"></p>
    <form id="pw-form">
      <label>رمز فعلی:</label><input id="pw-old" type="password" required>
      <label>رمز جدید:</label><input id="pw-new" type="password" required minlength="8">
      <button type="submit">تغییر رمز</button>
    </form>
  </div>
</div>

<script>
let CSRF = null;
let ME = null;
let PRICE_TIMER = null;

async function api(p, o = {}) {
  const h = { 'Content-Type': 'application/json', ...(o.headers || {}) };
  if (o.method && o.method !== 'GET' && CSRF) h['X-CSRF-Token'] = CSRF;
  const r = await fetch(p, { ...o, headers: h, credentials: 'same-origin', cache: 'no-store' });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtNum(n) { try { return Number(n).toLocaleString('fa-IR'); } catch { return String(n); } }

async function loadPrices() {
  try {
    const p = await api('/api/prices');
    document.getElementById('inc-pct').textContent = fmtNum(p.dailyIncreasePercent);
    document.getElementById('price-day').textContent = fmtNum(p.dayNumber);
    document.getElementById('ton-price').textContent = fmtNum(p.ton.current) + ' ' + p.ton.unit;
    document.getElementById('stars-price').textContent = fmtNum(p.stars.current) + ' ' + p.stars.unit;
    document.getElementById('ton-badge').textContent = 'پایه: ' + fmtNum(p.ton.base);
    document.getElementById('stars-badge').textContent = 'پایه: ' + fmtNum(p.stars.base);
    if (PRICE_TIMER) clearInterval(PRICE_TIMER);
    const update = () => {
      const diff = Math.max(0, p.nextUpdateAt - Date.now());
      const h = Math.floor(diff / 3600000);
      const m = Math.floor((diff % 3600000) / 60000);
      const s = Math.floor((diff % 60000) / 1000);
      document.getElementById('price-countdown').textContent =
        String(h).padStart(2,'0') + ':' + String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0');
      if (diff <= 0) { clearInterval(PRICE_TIMER); loadPrices(); }
    };
    update();
    PRICE_TIMER = setInterval(update, 1000);
  } catch (e) {}
}

async function init() {
  CSRF = (await api('/api/csrf')).csrf;
  try { ME = (await api('/api/auth/me')).user; } catch { ME = null; }

  function show(v) {
    const ok = ['home','login','register','account'];
    if (!ok.includes(v)) v = 'home';
    document.querySelectorAll('.view').forEach(x => x.style.display = 'none');
    document.getElementById('view-' + v).style.display = 'block';
  }
  function route() { show(location.hash.slice(1) || 'home'); }
  window.addEventListener('hashchange', route);
  route();

  loadPrices();

  const cform = document.getElementById('comment-form');
  const chint = document.getElementById('comment-hint');
  if (ME) { cform.style.display = 'block'; chint.style.display = 'none'; }
  else { cform.style.display = 'none'; chint.style.display = 'block'; }

  async function loadComments() {
    try {
      const data = await api('/api/comments');
      const c = document.getElementById('comments');
      if (!data.comments.length) {
        c.innerHTML = '<p>هنوز نظری ثبت نشده. اولین نفر باش!</p>';
        return;
      }
      c.innerHTML = data.comments.map(x => {
        const mine = ME && ME.id === x.user_id;
        return '<div class="comment">' +
          '<div class="comment-meta">' +
            '<span><strong>' + esc(x.username) + '</strong>' +
            (x.rating ? ' <span class="rating">★ ' + x.rating + '/5</span>' : '') +
            '</span>' +
            (mine ? '<button class="ghost del" data-id="' + x.id + '" style="color:#dc2626">حذف</button>' : '') +
          '</div>' +
          '<p>' + esc(x.content) + '</p>' +
          '<div class="actions">' +
            '<button class="small like" data-id="' + x.id + '">👍 مفید بود (' + (x.likes || 0) + ')</button>' +
            '<button class="small copy" data-text="' + esc(x.content).replace(/"/g, '&quot;') + '">📋 کپی متن</button>' +
          '</div>' +
        '</div>';
      }).join('');

      c.querySelectorAll('.del').forEach(b => b.addEventListener('click', async () => {
        if (!confirm('این نظر حذف شود؟')) return;
        try {
          await api('/api/comments/delete', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.id) }) });
          await loadComments();
        } catch (e) { alert(e.message); }
      }));

      c.querySelectorAll('.like').forEach(b => b.addEventListener('click', async () => {
        try {
          await api('/api/comments/like', { method: 'POST', body: JSON.stringify({ id: Number(b.dataset.id) }) });
          await loadComments();
        } catch (e) { alert(e.message); }
      }));

      c.querySelectorAll('.copy').forEach(b => b.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(b.dataset.text || '');
          const old = b.textContent;
          b.textContent = '✅ کپی شد';
          setTimeout(() => b.textContent = old, 1200);
        } catch {
          prompt('متن نظر:', b.dataset.text || '');
        }
      }));
    } catch (e) {
      document.getElementById('comments').textContent = 'خطا در بارگذاری';
    }
  }
  loadComments();

  cform.addEventListener('submit', async e => {
    e.preventDefault();
    const m = document.getElementById('comment-msg');
    m.textContent = ''; m.className = '';
    try {
      await api('/api/comments', {
        method: 'POST',
        body: JSON.stringify({
          content: document.getElementById('comment-content').value,
          rating: document.getElementById('comment-rating').value || null
        })
      });
      m.className = 'success'; m.textContent = 'نظر ثبت شد!';
      e.target.reset();
      await loadComments();
    } catch (err) { m.className = 'error'; m.textContent = err.message; }
  });

  document.getElementById('login-form').addEventListener('submit', async e => {
    e.preventDefault();
    const m = document.getElementById('login-msg');
    m.textContent = ''; m.className = '';
    try {
      const d = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('login-email').value,
          password: document.getElementById('login-password').value
        })
      });
      if (d.csrf) CSRF = d.csrf;
      m.className = 'success'; m.textContent = 'وارد شدی!';
      setTimeout(() => { location.hash = 'home'; location.reload(); }, 400);
    } catch (err) { m.className = 'error'; m.textContent = err.message; }
  });

  document.getElementById('register-form').addEventListener('submit', async e => {
    e.preventDefault();
    const m = document.getElementById('register-msg');
    m.textContent = ''; m.className = '';
    try {
      const d = await api('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('reg-username').value,
          email: document.getElementById('reg-email').value,
          password: document.getElementById('reg-password').value
        })
      });
      m.className = 'success'; m.textContent = d.message;
      e.target.reset();
    } catch (err) { m.className = 'error'; m.textContent = err.message; }
  });

  if (ME) {
    document.getElementById('profile').innerHTML =
      '<p><strong>نام کاربری:</strong> ' + esc(ME.username) + '</p>' +
      '<p><strong>ایمیل:</strong> ' + esc(ME.email) + '</p>' +
      '<p><strong>نقش:</strong> ' + esc(ME.role) + '</p>';
  } else {
    document.getElementById('profile').innerHTML = '<p>وارد نشدی. <a href="#login">ورود</a></p>';
  }

  document.getElementById('logout-btn').addEventListener('click', async () => {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
    location.hash = 'home'; location.reload();
  });

  document.getElementById('pw-form').addEventListener('submit', async e => {
    e.preventDefault();
    const m = document.getElementById('pw-msg');
    m.textContent = ''; m.className = '';
    try {
      const d = await api('/api/account/change-password', {
        method: 'POST',
        body: JSON.stringify({
          currentPassword: document.getElementById('pw-old').value,
          newPassword: document.getElementById('pw-new').value
        })
      });
      m.className = 'success'; m.textContent = d.message;
      e.target.reset();
    } catch (err) { m.className = 'error'; m.textContent = err.message; }
  });
}
init();
</script>
</body></html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || 'ip';

  if (req.method === 'GET' && p === '/') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
      ...secHeaders
    });
    return res.end(HTML);
  }

  await loadCloud();

  if (req.method === 'GET' && p === '/api/csrf') {
    let t = getCsrfFromCookie(req);
    if (t) return sendJson(res, 200, { csrf: t });
    t = crypto.randomBytes(24).toString('hex');
    const cookieVal = makeToken({ t, exp: Date.now() + 7 * 86400000 });
    return sendJson(res, 200, { csrf: t }, { 'Set-Cookie': setCookie('csrf', cookieVal) });
  }

  if (req.method === 'GET' && p === '/api/prices') {
    return sendJson(res, 200, getDailyPrices());
  }

  if (req.method === 'GET' && p === '/api/auth/me') {
    const u = getAuthUser(req);
    if (!u) return sendJson(res, 401, { error: 'وارد نشدی' });
    return sendJson(res, 200, { user: { id: u.id, username: u.username, email: u.email, role: u.role } });
  }

  if (req.method === 'GET' && p === '/api/comments') {
    const out = comments.filter(c => c.approved)
      .sort((a, b) => b.created_at - a.created_at).slice(0, 100)
      .map(c => {
        const u = users.find(x => x.id === c.user_id);
        return {
          id: c.id,
          user_id: c.user_id,
          content: c.content,
          rating: c.rating,
          likes: c.likes || 0,
          created_at: c.created_at,
          username: u ? u.username : 'ناشناس'
        };
      });
    return sendJson(res, 200, { comments: out });
  }

  if (req.method === 'POST') {
    const body = await readBody(req);

    const cookieCsrf = getCsrfFromCookie(req);
    const headerCsrf = req.headers['x-csrf-token'] || body._csrf;
    if (!cookieCsrf || !headerCsrf || cookieCsrf.length !== String(headerCsrf).length ||
        !crypto.timingSafeEqual(Buffer.from(cookieCsrf), Buffer.from(String(headerCsrf)))) {
      return sendJson(res, 403, { error: 'CSRF نامعتبر' });
    }

    if (p === '/api/auth/register') {
      if (!checkRL(ip, 20, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'تلاش زیاد. کمی بعد امتحان کن.' });
      const { username, email, password } = body;
      const cleanUsername = String(username || '').trim();
      const cleanEmail = String(email || '').trim().toLowerCase();
      const normEmail = normalizeEmail(cleanEmail);

      if (!/^[a-zA-Z0-9_]{3,30}$/.test(cleanUsername)) return sendJson(res, 400, { error: 'نام کاربری: ۳-۳۰ کاراکتر a-z0-9_' });
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleanEmail)) return sendJson(res, 400, { error: 'ایمیل نامعتبر' });
      if (!password || password.length < 8 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password))
        return sendJson(res, 400, { error: 'رمز: ۸+ کاراکتر با حرف بزرگ، کوچک و عدد' });

      if (users.some(u => normalizeEmail(u.email_norm || u.email) === normEmail)) {
        return sendJson(res, 409, { error: 'این ایمیل (یا نسخه جیمیل آن) قبلاً ثبت شده است' });
      }
      if (users.some(u => String(u.username).toLowerCase() === cleanUsername.toLowerCase())) {
        return sendJson(res, 409, { error: 'نام کاربری قبلاً ثبت شده' });
      }

      const user = {
        id: nid(users),
        username: cleanUsername,
        email: cleanEmail,
        email_norm: normEmail,
        password_hash: hashPw(password),
        role: 'user',
        created_at: Date.now()
      };
      users.push(user);
      await saveCloud();
      return sendJson(res, 201, { message: 'حساب ساخته شد! حالا وارد شو.' });
    }

    if (p === '/api/auth/login') {
      if (!checkRL(ip, 20, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'تلاش زیاد. کمی بعد امتحان کن.' });
      const { email, password } = body;
      const normEmail = normalizeEmail(email);
      const u = users.find(x => normalizeEmail(x.email_norm || x.email) === normEmail);
      if (!u || !verifyPw(password || '', u.password_hash)) return sendJson(res, 401, { error: 'ایمیل یا رمز اشتباه' });
      const authTok = makeToken({ uid: u.id, uname: u.username, role: u.role, exp: Date.now() + 7 * 86400000 });
      const csrf = crypto.randomBytes(24).toString('hex');
      const csrfCookie = makeToken({ t: csrf, exp: Date.now() + 7 * 86400000 });
      return sendJson(res, 200, {
        user: { id: u.id, username: u.username, email: u.email, role: u.role },
        csrf
      }, {
        'Set-Cookie': [setCookie('auth', authTok), setCookie('csrf', csrfCookie)]
      });
    }

    if (p === '/api/auth/logout') {
      return sendJson(res, 200, { message: 'خارج شدی' }, {
        'Set-Cookie': [setCookie('auth', '', 0)]
      });
    }

    if (p === '/api/comments') {
      const u = getAuthUser(req);
      if (!u) return sendJson(res, 401, { error: 'اول وارد شو' });
      if (!checkRL(ip, 30, 60 * 60 * 1000)) return sendJson(res, 429, { error: 'تعداد نظرات زیاد است' });
      const { content, rating } = body;
      if (!content || content.trim().length < 5) return sendJson(res, 400, { error: 'نظر حداقل ۵ کاراکتر' });
      if (content.length > 2000) return sendJson(res, 400, { error: 'نظر خیلی طولانی' });
      const c = {
        id: nid(comments),
        user_id: u.id,
        content: content.trim(),
        rating: rating ? Math.min(5, Math.max(1, Number(rating))) : null,
        likes: 0,
        approved: true,
        created_at: Date.now()
      };
      comments.push(c);
      await saveCloud();
      return sendJson(res, 201, { comment: { ...c, username: u.username } });
    }

    if (p === '/api/comments/like') {
      if (!checkRL(ip, 60, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'تعداد درخواست زیاد است' });
      const id = Number(body.id);
      const c = comments.find(x => x.id === id);
      if (!c) return sendJson(res, 404, { error: 'نظر پیدا نشد' });
      c.likes = Number(c.likes || 0) + 1;
      await saveCloud();
      return sendJson(res, 200, { likes: c.likes });
    }

    if (p === '/api/comments/delete') {
      const u = getAuthUser(req);
      if (!u) return sendJson(res, 401, { error: 'اول وارد شو' });
      const id = Number(body.id);
      const idx = comments.findIndex(c => c.id === id);
      if (idx === -1) return sendJson(res, 404, { error: 'پیدا نشد' });
      if (comments[idx].user_id !== u.id && u.role !== 'admin') return sendJson(res, 403, { error: 'اجازه نداری' });
      comments.splice(idx, 1);
      await saveCloud();
      return sendJson(res, 200, { message: 'حذف شد' });
    }

    if (p === '/api/account/change-password') {
      const u = getAuthUser(req);
      if (!u) return sendJson(res, 401, { error: 'اول وارد شو' });
      const { currentPassword, newPassword } = body;
      if (!verifyPw(currentPassword || '', u.password_hash)) return sendJson(res, 401, { error: 'رمز فعلی اشتباه است' });
      if (!newPassword || newPassword.length < 8 || !/[a-z]/.test(newPassword) || !/[A-Z]/.test(newPassword) || !/[0-9]/.test(newPassword))
        return sendJson(res, 400, { error: 'رمز جدید: ۸+ کاراکتر با حرف بزرگ، کوچک و عدد' });
      u.password_hash = hashPw(newPassword);
      await saveCloud();
      return sendJson(res, 200, { message: 'رمز تغییر یافت' });
    }
  }

  return sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => console.log('Server running on ' + PORT));
EOF

EXPOSE 3000
ENV PORT=3000
CMD ["node", "/app/server.js"]
