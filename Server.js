const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const UFILE = path.join(DATA_DIR, 'users.json');
const CFILE = path.join(DATA_DIR, 'comments.json');
const readJ = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJ = (f, d) => fs.writeFileSync(f, JSON.stringify(d, null, 2));
let users = readJ(UFILE, []);
let comments = readJ(CFILE, []);
const saveU = () => writeJ(UFILE, users);
const saveC = () => writeJ(CFILE, comments);
const nid = a => a.length ? Math.max(...a.map(x => x.id)) + 1 : 1;

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'change-this-secret-easy-try-1234567890',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: false, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 }
}));

app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 300 }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 15 });

app.use((req, res, next) => {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
  next();
});
app.use((req, res, next) => {
  if (['POST','PUT','DELETE','PATCH'].includes(req.method) && req.path.startsWith('/api/')) {
    const t = req.headers['x-csrf-token'] || req.body._csrf;
    if (!t || t !== req.session.csrf) return res.status(403).json({ error: 'CSRF نامعتبر' });
  }
  next();
});
app.get('/api/csrf', (req, res) => res.json({ csrf: req.session.csrf }));

app.post('/api/auth/register', authLimiter, async (req, res) => {
  const { username, email, password } = req.body;
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(username || '')) return res.status(400).json({ error: 'نام کاربری: ۳-۳۰ کاراکتر a-z0-9_' });
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email || '')) return res.status(400).json({ error: 'ایمیل نامعتبر' });
  if (!password || password.length < 8 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password))
    return res.status(400).json({ error: 'رمز: ۸+ کاراکتر با حرف بزرگ، کوچک و عدد' });
  if (users.some(u => u.email.toLowerCase() === email.toLowerCase())) return res.status(409).json({ error: 'ایمیل قبلاً ثبت شده' });
  if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) return res.status(409).json({ error: 'نام کاربری قبلاً ثبت شده' });
  const hash = await bcrypt.hash(password, 12);
  const user = { id: nid(users), username, email, password_hash: hash, email_verified: true, role: 'user', created_at: Date.now() };
  users.push(user); saveU();
  res.status(201).json({ message: 'حساب ساخته شد! حالا وارد شو.' });
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  const u = users.find(x => x.email.toLowerCase() === (email || '').toLowerCase());
  const hash = u ? u.password_hash : '$2a$12$InvalidInvalidInvalidInvalidInvalidInvalidInvalidInvalidIn';
  const ok = await bcrypt.compare(password || '', hash);
  if (!u || !ok) return res.status(401).json({ error: 'ایمیل یا رمز اشتباه' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'خطای نشست' });
    req.session.userId = u.id; req.session.username = u.username; req.session.role = u.role;
    req.session.csrf = crypto.randomBytes(32).toString('hex');
    res.json({ user: { id: u.id, username: u.username, email: u.email }, csrf: req.session.csrf });
  });
});

app.post('/api/auth/logout', (req, res) => req.session.destroy(() => { res.clearCookie('connect.sid'); res.json({ message: 'خارج شدی' }); }));

app.get('/api/auth/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'وارد نشدی' });
  const u = users.find(x => x.id === req.session.userId);
  if (!u) return res.status(401).json({ error: 'وارد نشدی' });
  res.json({ user: { id: u.id, username: u.username, email: u.email, role: u.role } });
});

app.get('/api/comments', (req, res) => {
  const out = comments.filter(c => c.approved).sort((a, b) => b.created_at - a.created_at).slice(0, 100).map(c => {
    const u = users.find(x => x.id === c.user_id);
    return { id: c.id, content: c.content, rating: c.rating, created_at: c.created_at, username: u ? u.username : 'ناشناس' };
  });
  res.json({ comments: out });
});

app.post('/api/comments', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'اول وارد شو' });
  const { content, rating } = req.body;
  if (!content || content.trim().length < 5) return res.status(400).json({ error: 'نظر حداقل ۵ کاراکتر' });
  if (content.length > 2000) return res.status(400).json({ error: 'نظر خیلی طولانی' });
  const c = { id: nid(comments), user_id: req.session.userId, content: content.trim(), rating: rating ? Math.min(5, Math.max(1, Number(rating))) : null, approved: true, created_at: Date.now() };
  comments.push(c); saveC();
  res.status(201).json({ comment: { ...c, username: req.session.username } });
});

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
async function api(p,o={}){const h={'Content-Type':'application/json',...(o.headers||{})};if(o.method&&o.method!=='GET')h['X-CSRF-Token']=CSRF;const r=await fetch(p,{...o,headers:h});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d;}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function init(){CSRF=(await api('/api/csrf')).csrf;let me=null;try{me=(await api('/api/auth/me')).user;}catch{}
function show(v){const ok=['home','login','register','account'];if(!ok.includes(v))v='home';document.querySelectorAll('.view').forEach(x=>x.style.display='none');document.getElementById('view-'+v).style.display='block';}
function route(){show(location.hash.slice(1)||'home');}
window.addEventListener('hashchange',route);route();
const cform=document.getElementById('comment-form'),chint=document.getElementById('comment-hint');
if(me){cform.style.display='block';chint.style.display='none';}else{cform.style.display='none';chint.style.display='block';}
async function loadComments(){try{const data=await api('/api/comments');const c=document.getElementById('comments');if(!data.comments.length){c.innerHTML='<p>هنوز نظری ثبت نشده.</p>';return;}c.innerHTML=data.comments.map(x=>'<div class="comment"><div class="comment-meta"><strong>'+esc(x.username)+'</strong>'+(x.rating?' <span class="rating">★ '+x.rating+'/5</span>':'')+'</div><p>'+esc(x.content)+'</p></div>').join('');}catch(e){document.getElementById('comments').textContent='خطا';}}
loadComments();
cform.addEventListener('submit',async e=>{e.preventDefault();const m=document.getElementById('comment-msg');m.textContent='';m.className='';try{await api('/api/comments',{method:'POST',body:JSON.stringify({content:document.getElementById('comment-content').value,rating:document.getElementById('comment-rating').value||null})});m.className='success';m.textContent='نظر ثبت شد!';e.target.reset();await loadComments();}catch(err){m.className='error';m.textContent=err.message;}});
document.getElementById('login-form').addEventListener('submit',async e=>{e.preventDefault();const m=document.getElementById('login-msg');m.textContent='';m.className='';try{const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({email:document.getElementById('login-email').value,password:document.getElementById('login-password').value})});if(d.csrf)CSRF=d.csrf;m.className='success';m.textContent='وارد شدی!';setTimeout(()=>{location.hash='home';location.reload();},500);}catch(err){m.className='error';m.textContent=err.message;}});
document.getElementById('register-form').addEventListener('submit',async e=>{e.preventDefault();const m=document.getElementById('register-msg');m.textContent='';m.className='';try{const d=await api('/api/auth/register',{method:'POST',body:JSON.stringify({username:document.getElementById('reg-username').value,email:document.getElementById('reg-email').value,password:document.getElementById('reg-password').value})});m.className='success';m.textContent=d.message;e.target.reset();}catch(err){m.className='error';m.textContent=err.message;}});
if(me){document.getElementById('profile').innerHTML='<p><strong>نام کاربری:</strong> '+esc(me.username)+'</p><p><strong>ایمیل:</strong> '+esc(me.email)+'</p>';}else{document.getElementById('profile').innerHTML='<p>وارد نشدی.</p>';}
document.getElementById('logout-btn').addEventListener('click',async()=>{try{await api('/api/auth/logout',{method:'POST'});}catch{}location.hash='home';location.reload();});}
init();
</script>
</body></html>`;

app.get('/', (req, res) => res.send(HTML));
app.listen(PORT, '0.0.0.0', () => console.log('Server running on ' + PORT));
