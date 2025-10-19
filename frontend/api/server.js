require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();

/* ---------- Middleware ---------- */
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

/* ---------- Mongo Connection ---------- */
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/capstone_auth';
mongoose.connect(MONGODB_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch((e) => { console.error('❌ Mongo connection error', e); process.exit(1); });

/* ---------- User Model ---------- */
const userSchema = new mongoose.Schema(
  {
    full_name: { type: String, default: '' },
    email:     { type: String, required: true, unique: true, index: true },
    password_hash: { type: String, required: true },

    // NEW FIELDS:
    phone:    { type: String, default: '' },
    location: { type: String, default: '' },
    about:    { type: String, default: '' },
  },
  { timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' } }
);

const User = mongoose.model('User', userSchema);

/* ---------- Auth Helpers ---------- */
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const TOKEN_TTL = '7d';
const makeToken = (user) =>
  jwt.sign({ uid: user._id.toString(), email: user.email }, JWT_SECRET, { expiresIn: TOKEN_TTL });

function authRequired(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Missing token' });
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

/* ---------- Routes ---------- */

// optional health check
app.get('/api/health', (req, res) => {
  res.json({ ok: true, db: mongoose.connection.readyState === 1 ? 'up' : 'down' });
});

// SIGNUP: full_name + email + password
app.post('/api/signup', async (req, res) => {
  try {
    const { full_name, email, password } = req.body || {};
    if (!full_name || !email || !password)
      return res.status(400).json({ error: 'Full name, email and password are required.' });
    if (!/^\S+@\S+\.\S+$/.test(email))
      return res.status(400).json({ error: 'Invalid email format.' });
    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });

    const exists = await User.findOne({ email });
    if (exists) return res.status(409).json({ error: 'Email already registered.' });

    const hash = await bcrypt.hash(password, 12);
    const user = await User.create({ full_name, email, password_hash: hash });
    const token = makeToken(user);
    res.json({ token, email: user.email, full_name: user.full_name });
  } catch (e) {
    if (e && e.code === 11000)
      return res.status(409).json({ error: 'Email already registered.' });
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// LOGIN: email + password
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: 'Invalid credentials.' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials.' });

    const token = makeToken(user);
    res.json({ token, email: user.email, full_name: user.full_name });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

// ME: quick token validation
app.get('/api/me', authRequired, (req, res) => {
  res.json({ email: req.user.email, uid: req.user.uid });
});

// PROFILE: fetch current user details
app.get('/api/profile', authRequired, async (req, res) => {
  const user = await User.findById(
    req.user.uid,
    { full_name: 1, email: 1, created_at: 1, phone: 1, location: 1, about: 1 }
  );
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json(user);
});

// PROFILE UPDATE: update name/email and optionally password
app.put('/api/profile', authRequired, async (req, res) => {
  try {
    const { full_name, email, phone, location, about, new_password } = req.body || {};
    if (!full_name || !email)
      return res.status(400).json({ error: 'Full name and email are required.' });
    if (!/^\S+@\S+\.\S+$/.test(email))
      return res.status(400).json({ error: 'Invalid email format.' });

    const existing = await User.findOne({ email });
    if (existing && existing._id.toString() !== req.user.uid)
      return res.status(409).json({ error: 'Email already in use by another account.' });

    const updates = {
      full_name,
      email,
      phone: (phone || '').trim(),
      location: (location || '').trim(),
      about: (about || '').trim(),
    };

    if (new_password) {
      if (new_password.length < 6)
        return res.status(400).json({ error: 'New password must be at least 6 characters.' });
      updates.password_hash = await bcrypt.hash(new_password, 12);
    }

    await User.updateOne({ _id: req.user.uid }, { $set: updates });
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});


/* ---------- Start ---------- */
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`🚀 API listening on http://localhost:${PORT}`));
