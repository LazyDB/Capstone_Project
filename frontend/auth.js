// auth.js — front-end auth glue for MongoDB API
const API_BASE = (location.hostname === 'localhost' || location.hostname === '127.0.0.1')
  ? 'http://localhost:3001'
  : `${location.origin}`;

function setToken(token) { localStorage.setItem('auth_token', token); }
function getToken() { return localStorage.getItem('auth_token'); }
function clearToken() { localStorage.removeItem('auth_token'); }

async function requireAuth() {
  const token = getToken();
  if (!token) { location.href = 'login.html'; return; }
  try {
    const res = await fetch(`${API_BASE}/api/me`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    if (!res.ok) throw new Error('unauthorized');
  } catch {
    clearToken();
    location.href = 'login.html';
  }
}

/* -------- SIGNUP (full name + confirm password) -------- */
const sf = document.getElementById('signupForm');
if (sf) {
  sf.addEventListener('submit', async (e) => {
    e.preventDefault();
    const full_name = document.getElementById('s_fullname')?.value.trim();
    const email = document.getElementById('s_email')?.value.trim();
    const password = document.getElementById('s_password')?.value;
    const confirm  = document.getElementById('s_confirm')?.value;

    const errEl = document.getElementById('signupError');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }

    if (!full_name || !email || !password || !confirm) {
      if (errEl) { errEl.textContent = 'All fields are required.'; errEl.style.display = 'block'; }
      return;
    }
    if (password !== confirm) {
      if (errEl) { errEl.textContent = 'Passwords do not match.'; errEl.style.display = 'block'; }
      return;
    }
    if (password.length < 6) {
      if (errEl) { errEl.textContent = 'Password must be at least 6 characters.'; errEl.style.display = 'block'; }
      return;
    }

    try {
      const res = await fetch(`${API_BASE}/api/signup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ full_name, email, password })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to sign up');
      setToken(data.token);
      location.href = 'index.html';
    } catch (err) {
      if (errEl) { errEl.textContent = err.message; errEl.style.display = 'block'; }
      else alert(err.message);
    }
  });
}

/* -------- LOGIN -------- */
const lf = document.getElementById('loginForm');
if (lf) {
  lf.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('email')?.value.trim();
    const password = document.getElementById('password')?.value;

    const errEl = document.getElementById('loginError');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }

    try {
      const res = await fetch(`${API_BASE}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Login failed');
      setToken(data.token);
      location.href = 'index.html';
    } catch (err) {
      if (errEl) { errEl.textContent = err.message; errEl.style.display = 'block'; }
      else alert(err.message);
    }
  });
}

/* -------- LOGOUT (optional button/link) -------- */
const logoutBtn = document.getElementById('logoutBtn');
if (logoutBtn) {
  logoutBtn.addEventListener('click', (e) => {
    e.preventDefault();
    clearToken();
    location.href = 'login.html';
  });
}
