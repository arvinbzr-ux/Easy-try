# syntax=docker/dockerfile:1
FROM public.ecr.aws/docker/library/node:20-alpine
WORKDIR /app

COPY <<'EOF' /app/server.js
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = fs.existsSync('/data') ? '/data' : path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const UFILE = path.join(DATA_DIR, 'users.json');
const CFILE = path.join(DATA_DIR, 'comments.json');
const SFILE = path.join(DATA_DIR, 'sessions.json');

const readJ = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJ = (f, d) => { try { fs.writeFileSync(f, JSON.stringify(d)); } catch {} };

let users = readJ(UFILE, []);
let comments = readJ(CFILE, []);
let sessions = readJ(SFILE, {});

const saveU = () => writeJ(UFILE, users);
const saveC = () => writeJ(CFILE, comments);
const saveS = () => writeJ(SFILE, sessions);
const nid = a => a.length ? Math.max(...a.map(x => x.id)) + 1 : 1;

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

const parseCookies = (req) => {
  const c = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) c[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return c;
};

const getSession = (req) => {
  const sid = parseCookies(req).sid;
  if (!sid || !sessions[sid]) return { sid: null, data: null };
  return { sid, data: sessions[sid] };
};

const createSession = (userId, username, role) => {
  const sid = crypto.randomBytes(32).toString('hex');
  const csrf = crypto.randomBytes(32).toString('hex');
  sessions[sid] = { userId, username, role, csrf, created: Date.now() };
  saveS();
  return sid;
};

const rl = new Map();
const checkRL = (ip, max, win) => {
  const now = Date.now();
  const arr = (rl.get(ip) || []).filter(t => now - t < win);
  if (arr.length >= max) return false;
  arr.push(now);
  rl.set(ip, arr);
  return true;
};

const readBody = (req) => new Promise((resolve) => {
  let b = '';
  req.on('data', chunk => {
    b += chunk;
    if (b.length > 100000) req.destroy();
  });
  req.on('end', () => {
    try { resolve(JSON.parse(b || '{}')); } catch { resolve({}); }
  });
});

const secHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

const sendJson = (res, status, obj, extra = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders, ...extra });
  res.end(JSON.stringify(obj));
};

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
.error{color:#dc2626;margin-bottom:.5rem}.success{color:#16a34a;margin-bottom:.5rem}
.comment{padding:.8rem 0;border-bottom:1px solid #e2e8f0}.comment-meta{color:#64748b;font-size:.85rem}
.rating{color:#f59e0b}
nav{display:flex;gap:1rem;justify-content:flex-end;margin-bottom:1rem;flex-wrap:wrap}
nav a{color:#2563eb;text-decoration:none}
</style></head>
<body>
<nav><a href="#home">خانه</a><a href="#login">ورود</a><a href="#register">ثبت‌نام</a><a href="#account">حساب</a></nav>
<div id="view-home" class="view">
  <div class="card"><h1>Easy-Try</h1><p>به سایت خوش آمدید.</p></div>
  <div class="card"><h2>نظرات کاربران</h2><div id="comments">در حال بارگذاری...</div></div>
  <div class="card"><h2>نظر بده</h2><p id="comment-msg"></p><p id="comment-hint" style="display:none">برای نظر دادن باید <a href="#login">وارد شوی</a>.</p>
    <form id="comment-form" style="display:none">
      <label>امتیاز:</label><select id="comment-rating"><option value="">بدون امتیاز</option><option value="5">★★★★★</option><option value="4">★★★★</option><option value="3">★★★</option><option value="2">★★</option><option value="1">★</option></select>
      <label>متن نظر:</label><textarea id="comment-content" rows="4" minlength="5" maxlength="2000" required></textarea>
      <button type="submit">ثبت نظر</button>
    </form>
  </div>
</div>
<div id="view-login" class="view" style="display:none"><div class="card"><h1>ورود</h1><p id="login-msg"></p>
  <form id="login-form"><label>ایمیل:</label><input id="login-email" type="email" required><label>رمز:</label><input id="login-password" type="password" required><button type="submit">ورود</button></form>
  <p style="margin-top:1rem">حساب نداری؟ <a href="#register">ثبت‌نام کن</a></p></div></div>
<div id="view-register" class="view" style="display:none"><div class="card"><h1>ثبت‌نام</h1><p id="register-msg"></p>
  <form id="register-form"><label>نام کاربری:</label><input id="reg-username" required minlength="3" maxlength="30" pattern="[a-zA-Z0-9_]+"><label>ایمیل:</label><input id="reg-email" type="email" required><label>رمز:</label><input id="reg-password" type="password" required minlength="8"><button type="submit">ثبت‌نام</button></form>
  <p style="margin-top:1rem">حساب داری؟ <a href="#login">وارد شو</a></p></div></div>
<div id="view-account" class="view" style="display:none"><div class="card"><h1>حساب کاربری</h1><div id="profile">...</div><button id="logout-btn" style="margin-top:1rem">خروج</button></div></div>
<script>
let CSRF=null;
async function api(p,o={}){
  const h={'Content-Type':'application/json',...(o.headers||{})};
  if(o.method&&o.method!=='GET')h['X-CSRF-Token']=CSRF;
  const r=await fetch(p,{...o,headers:h,credentials:'same-origin'});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||('HTTP '+r.status));
  return d;
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function init(){
  CSRF=(await api('/api/csrf')).csrf;
  let me=null;
  try{me=(await api('/api/auth/me')).user;}catch{}
  function show(v){const ok=['home','login','register','account'];if(!ok.includes(v))v='home';document.querySelectorAll('.view').forEach(x=>x.style.display='none');document.getElementById('view-'+v).style.display='block';}
  function route(){show(location.hash.slice(1)||'home');}
  window.addEventListener('hashchange',route);route();
  const cform=document.getElementById('comment-form'),chint=document.getElementById('comment-hint');
  if(me){cform.style.display='block';chint.style.display='none';}else{cform.style.display='none';chint.style.display='block';}
  async function loadComments(){
    try{
      const data=await api('/api/comments');
      const c=document.getElementById('comments');
      if(!data.comments.length){c.innerHTML='<p>هنوز نظری ثبت نشده.</p>';return;}
      c.innerHTML=data.comments.map(x=>'<div class="comment"><div class="comment-meta"><strong>'+esc(x.username)+'</strong>'+(x.rating?' <span class="rating">★ '+x.rating+'/5</span>':'')+'</div><p>'+esc(x.content)+'</p></div>').join('');
    }catch(e){document.getElementById('comments').textContent='خطا';}
  }
  loadComments();
  cform.addEventListener('submit',async e=>{
    e.preventDefault();
    const m=document.getElementById('comment-msg');m.textContent='';m.className='';
    try{
      await api('/api/comments',{method:'POST',body:JSON.stringify({content:document.getElementById('comment-content').value,rating:document.getElementById('comment-rating').value||null})});
      m.className='success';m.textContent='نظر ثبت شد!';e.target.reset();await loadComments();
    }catch(err){m.className='error';m.textContent=err.message;}
  });
  document.getElementById('login-form').addEventListener('submit',async e=>{
    e.preventDefault();
    const m=document.getElementById('login-msg');m.textContent='';m.className='';
    try{
      const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({email:document.getElementById('login-email').value,password:document.getElementById('login-password').value})});
      if(d.csrf)CSRF=d.csrf;
      m.className='success';m.textContent='وارد شدی!';
      setTimeout(()=>{location.hash='home';location.reload();},400);
    }catch(err){m.className='error';m.textContent=err.message;}
  });
  document.getElementById('register-form').addEventListener('submit',async e=>{
    e.preventDefault();
    const m=document.getElementById('register-msg');m.textContent='';m.className='';
    try{
      const d=await api('/api/auth/register',{method:'POST',body:JSON.stringify({username:document.getElementById('reg-username').value,email:document.getElementById('reg-email').value,password:document.getElementById('reg-password').value})});
      m.className='success';m.textContent=d.message;e.target.reset();
    }catch(err){m.className='error';m.textContent=err.message;}
  });
  if(me){document.getElementById('profile').innerHTML='<p><strong>نام کاربری:</strong> '+esc(me.username)+'</p><p><strong>ایمیل:</strong> '+esc(me.email)+'</p>';}
  else{document.getElementById('profile').innerHTML='<p>وارد نشدی.</p>';}
  document.getElementById('logout-btn').addEventListener('click',async()=>{
    try{await api('/api/auth/logout',{method:'POST'});}catch{}
    location.hash='home';location.reload();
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
      'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
      ...secHeaders
    });
    return res.end(HTML);
  }

  if (req.method === 'GET' && p === '/api/csrf') {
    let s = getSession(req);
    if (!s.data) {
      const sid = crypto.randomBytes(32).toString('hex');
      const csrf = crypto.randomBytes(32).toString('hex');
      sessions[sid] = { csrf, created: Date.now() };
      saveS();
      return sendJson(res, 200, { csrf }, { 'Set-Cookie': 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800' });
    }
    return sendJson(res, 200, { csrf: s.data.csrf });
  }

  if (req.method === 'GET' && p === '/api/auth/me') {
    const s = getSession(req);
    if (!s.data || !s.data.userId) return sendJson(res, 401, { error: 'وارد نشدی' });
    const u = users.find(x => x.id === s.data.userId);
    if (!u) return sendJson(res, 401, { error: 'وارد نشدی' });
    return sendJson(res, 200, { user: { id: u.id, username: u.username, email: u.email, role: u.role } });
  }

  if (req.method === 'GET' && p === '/api/comments') {
    const out = comments.filter(c => c.approved).sort((a, b) => b.created_at - a.created_at).slice(0, 100).map(c => {
      const u = users.find(x => x.id === c.user_id);
      return { id: c.id, content: c.content, rating: c.rating, created_at: c.created_at, username: u ? u.username : 'ناشناس' };
    });
    return sendJson(res, 200, { comments: out });
  }

  if (req.method === 'POST') {
    const body = await readBody(req);
    const s = getSession(req);
    const csrfOk = req.headers['x-csrf-token'] && s.data && req.headers['x-csrf-token'] === s.data.csrf;
    if (!csrfOk) return sendJson(res, 403, { error: 'CSRF نامعتبر' });

    if (p === '/api/auth/register') {
      if (!checkRL(ip, 15, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'تلاش زیاد' });
      const { username, email, password } = body;
      if (!/^[a-zA-Z0-9_]{3,30}$/.test(username || '')) return sendJson(res, 400, { error: 'نام کاربری: ۳-۳۰ کاراکتر a-z0-9_' });
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email || '')) return sendJson(res, 400, { error: 'ایمیل نامعتبر' });
      if (!password || password.length < 8 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password))
        return sendJson(res, 400, { error: 'رمز: ۸+ کاراکتر با حرف بزرگ، کوچک و عدد' });
      if (users.some(u => u.email.toLowerCase() === email.toLowerCase())) return sendJson(res, 409, { error: 'ایمیل قبلاً ثبت شده' });
      if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) return sendJson(res, 409, { error: 'نام کاربری قبلاً ثبت شده' });
      const user = { id: nid(users), username, email, password_hash: hashPw(password), role: 'user', created_at: Date.now() };
      users.push(user); saveU();
      return sendJson(res, 201, { message: 'حساب ساخته شد! حالا وارد شو.' });
    }

    if (p === '/api/auth/login') {
      if (!checkRL(ip, 15, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'تلاش زیاد' });
      const { email, password } = body;
      const u = users.find(x => x.email.toLowerCase() === (email || '').toLowerCase());
      if (!u || !verifyPw(password || '', u.password_hash)) return sendJson(res, 401, { error: 'ایمیل یا رمز اشتباه' });
      const sid = createSession(u.id, u.username, u.role);
      const newCsrf = sessions[sid].csrf;
      return sendJson(res, 200, {
        user: { id: u.id, username: u.username, email: u.email },
        csrf: newCsrf
      }, { 'Set-Cookie': 'sid=' + sid + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800' });
    }

    if (p === '/api/auth/logout') {
      if (s.sid && sessions[s.sid]) { delete sessions[s.sid]; saveS(); }
      return sendJson(res, 200, { message: 'خارج شدی' }, { 'Set-Cookie': 'sid=; Path=/; Max-Age=0' });
    }

    if (p === '/api/comments') {
      if (!s.data || !s.data.userId) return sendJson(res, 401, { error: 'اول وارد شو' });
      const { content, rating } = body;
      if (!content || content.trim().length < 5) return sendJson(res, 400, { error: 'نظر حداقل ۵ کاراکتر' });
      if (content.length > 2000) return sendJson(res, 400, { error: 'نظر خیلی طولانی' });
      const c = {
        id: nid(comments),
        user_id: s.data.userId,
        content: content.trim(),
        rating: rating ? Math.min(5, Math.max(1, Number(rating))) : null,
        approved: true,
        created_at: Date.now()
      };
      comments.push(c); saveC();
      return sendJson(res, 201, { comment: { ...c, username: s.data.username } });
    }
  }

  return sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => console.log('Server running on ' + PORT));
EOF

EXPOSE 3000
ENV PORT=3000
CMD ["node", "/app/server.js"]
