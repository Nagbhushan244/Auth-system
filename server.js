const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Data directory
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir);
}

const USERS_FILE = path.join(dataDir, 'users.json');
const SESSIONS_FILE = path.join(dataDir, 'sessions.json');

// Initialize files
const initFiles = () => {
  if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, JSON.stringify([]));
  if (!fs.existsSync(SESSIONS_FILE)) fs.writeFileSync(SESSIONS_FILE, JSON.stringify([]));
};

// File operations
const readUsers = () => JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
const readSessions = () => JSON.parse(fs.readFileSync(SESSIONS_FILE, 'utf8'));

const writeUsers = (data) => fs.writeFileSync(USERS_FILE, JSON.stringify(data, null, 2));
const writeSessions = (data) => fs.writeFileSync(SESSIONS_FILE, JSON.stringify(data, null, 2));

// Utilities
const generateId = () => crypto.randomBytes(12).toString('hex');
const hashPassword = (password) => crypto.createHash('sha256').update(password + 'salt2024').digest('hex');
const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
const isValidMobile = (mobile) => /^[0-9]{10}$/.test(mobile.replace(/\D/g, ''));

// Session middleware
const verifySession = (req, res, next) => {
  const token = req.headers['x-session-token'] || req.body.sessionToken;
  
  if (!token) {
    return res.status(401).json({ success: false, message: 'Session required' });
  }

  const sessions = readSessions();
  const session = sessions.find(s => s.token === token && s.expiresAt > Date.now());

  if (!session) {
    return res.status(401).json({ success: false, message: 'Invalid or expired session' });
  }

  req.userId = session.userId;
  next();
};

// ============ AUTH ROUTES ============

// REGISTER
app.post('/api/auth/register', (req, res) => {
  try {
    const { email, mobile, password, confirmPassword } = req.body;
    const errors = {};

    if (!email || !isValidEmail(email)) errors.email = 'Valid email required';
    if (!mobile || !isValidMobile(mobile)) errors.mobile = 'Valid 10-digit mobile required';
    if (!password || password.length < 6) errors.password = 'Password min 6 characters';
    if (password !== confirmPassword) errors.confirmPassword = 'Passwords do not match';

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ success: false, errors });
    }

    const users = readUsers();

    if (users.some(u => u.email === email)) {
      return res.status(400).json({ success: false, errors: { email: 'Email already registered' } });
    }

    if (users.some(u => u.mobile === mobile)) {
      return res.status(400).json({ success: false, errors: { mobile: 'Mobile already registered' } });
    }

    const newUser = {
      userId: generateId(),
      email,
      mobile,
      password: hashPassword(password),
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeUsers(users);

    res.status(201).json({
      success: true,
      message: 'Registration successful! Please login.',
      userId: newUser.userId
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Registration failed' });
  }
});

// LOGIN
app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body;
    const errors = {};

    if (!email) errors.email = 'Email required';
    if (!password) errors.password = 'Password required';

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ success: false, errors });
    }

    const users = readUsers();
    const user = users.find(u => u.email === email);

    if (!user || user.password !== hashPassword(password)) {
      return res.status(401).json({ success: false, message: 'Invalid email or password' });
    }

    const sessions = readSessions();
    const sessionToken = generateId();
    const expiresAt = Date.now() + (24 * 60 * 60 * 1000);

    sessions.push({
      token: sessionToken,
      userId: user.userId,
      email: user.email,
      mobile: user.mobile,
      createdAt: new Date().toISOString(),
      expiresAt
    });

    writeSessions(sessions);

    res.json({
      success: true,
      message: 'Login successful!',
      sessionToken,
      user: {
        userId: user.userId,
        email: user.email,
        mobile: user.mobile
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Login failed' });
  }
});

// LOGOUT
app.post('/api/auth/logout', verifySession, (req, res) => {
  try {
    const token = req.headers['x-session-token'] || req.body.sessionToken;
    let sessions = readSessions();
    sessions = sessions.filter(s => s.token !== token);
    writeSessions(sessions);

    res.json({ success: true, message: 'Logged out successfully' });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Logout failed' });
  }
});

// GET PROFILE
app.get('/api/auth/profile', verifySession, (req, res) => {
  try {
    const sessions = readSessions();
    const session = sessions.find(s => s.userId === req.userId);

    if (!session) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    res.json({
      success: true,
      user: {
        userId: session.userId,
        email: session.email,
        mobile: session.mobile
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to fetch profile' });
  }
});

// HEALTH
app.get('/api/health', (req, res) => {
  res.json({ success: true, message: 'Server running' });
});

// Initialize and start
initFiles();
app.listen(PORT, () => {
  console.log(`✅ Server running on port ${PORT}`);
  console.log(`📍 Auth API: http://localhost:${PORT}/api/auth`);
});
