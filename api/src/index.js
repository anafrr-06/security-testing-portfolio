/**
 * INTENTIONALLY VULNERABLE API
 *
 * This API contains deliberate security vulnerabilities for educational
 * and testing purposes. DO NOT use this code in production.
 *
 * Vulnerabilities demonstrated:
 * - SQL Injection
 * - Broken Authentication
 * - Sensitive Data Exposure
 * - Broken Access Control
 * - Security Misconfiguration
 * - XSS (reflected)
 * - IDOR (Insecure Direct Object Reference)
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Vulnerability: Weak secret key (Security Misconfiguration)
const JWT_SECRET = 'secret123';

// In-memory SQLite database
const db = new sqlite3.Database(':memory:');

// Initialize database with test data
db.serialize(() => {
  db.run(`CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    password TEXT,
    email TEXT,
    role TEXT,
    credit_card TEXT
  )`);

  db.run(`CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT,
    price REAL,
    owner_id INTEGER
  )`);

  db.run(`CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    product_id INTEGER,
    status TEXT
  )`);

  // Insert test users (passwords stored in plain text - vulnerability)
  db.run(`INSERT INTO users VALUES (1, 'admin', 'admin123', 'admin@test.com', 'admin', '4111111111111111')`);
  db.run(`INSERT INTO users VALUES (2, 'user1', 'password123', 'user1@test.com', 'user', '4222222222222222')`);
  db.run(`INSERT INTO users VALUES (3, 'user2', 'password456', 'user2@test.com', 'user', '4333333333333333')`);

  // Insert test products
  db.run(`INSERT INTO products VALUES (1, 'Laptop', 999.99, 1)`);
  db.run(`INSERT INTO products VALUES (2, 'Phone', 599.99, 2)`);
  db.run(`INSERT INTO products VALUES (3, 'Tablet', 399.99, 3)`);

  // Insert test orders
  db.run(`INSERT INTO orders VALUES (1, 2, 1, 'completed')`);
  db.run(`INSERT INTO orders VALUES (2, 3, 2, 'pending')`);
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', message: 'Vulnerable API for security testing' });
});

// ============================================
// VULNERABILITY: SQL Injection
// ============================================
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;

  // VULNERABLE: Direct string concatenation allows SQL injection
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;

  db.get(query, (err, user) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '1h' }
    );

    // VULNERABLE: Exposing sensitive data in response
    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        credit_card: user.credit_card  // Should never expose this!
      }
    });
  });
});

// ============================================
// VULNERABILITY: Broken Authentication
// ============================================
app.post('/api/register', (req, res) => {
  const { username, password, email } = req.body;

  // VULNERABLE: No password strength validation
  // VULNERABLE: Storing password in plain text
  const query = `INSERT INTO users (username, password, email, role, credit_card) VALUES (?, ?, ?, 'user', '')`;

  db.run(query, [username, password, email], function(err) {
    if (err) {
      return res.status(400).json({ error: 'Username already exists' });
    }
    res.status(201).json({ id: this.lastID, username });
  });
});

// ============================================
// VULNERABILITY: Broken Access Control / IDOR
// ============================================
app.get('/api/users/:id', (req, res) => {
  const userId = req.params.id;

  // VULNERABLE: No authentication check
  // VULNERABLE: Any user can access any other user's data
  db.get(`SELECT * FROM users WHERE id = ?`, [userId], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'User not found' });
    }
    // VULNERABLE: Exposing all user data including sensitive info
    res.json(user);
  });
});

// ============================================
// VULNERABILITY: Mass Assignment
// ============================================
app.put('/api/users/:id', (req, res) => {
  const userId = req.params.id;
  const updates = req.body;

  // VULNERABLE: Accepting all fields from request body
  // Attacker can set role='admin' to escalate privileges
  const fields = Object.keys(updates).map(k => `${k} = ?`).join(', ');
  const values = [...Object.values(updates), userId];

  db.run(`UPDATE users SET ${fields} WHERE id = ?`, values, function(err) {
    if (err) {
      return res.status(400).json({ error: err.message });
    }
    res.json({ updated: this.changes });
  });
});

// ============================================
// VULNERABILITY: SQL Injection in search
// ============================================
app.get('/api/products/search', (req, res) => {
  const { name } = req.query;

  // VULNERABLE: SQL injection via search parameter
  const query = `SELECT * FROM products WHERE name LIKE '%${name}%'`;

  db.all(query, (err, products) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(products);
  });
});

// ============================================
// VULNERABILITY: IDOR on orders
// ============================================
app.get('/api/orders/:id', (req, res) => {
  const orderId = req.params.id;

  // VULNERABLE: No ownership verification
  db.get(`SELECT * FROM orders WHERE id = ?`, [orderId], (err, order) => {
    if (err || !order) {
      return res.status(404).json({ error: 'Order not found' });
    }
    res.json(order);
  });
});

// ============================================
// VULNERABILITY: XSS (Reflected)
// ============================================
app.get('/api/search', (req, res) => {
  const { q } = req.query;

  // VULNERABLE: Reflecting user input without sanitization
  res.send(`<html><body>Search results for: ${q}</body></html>`);
});

// ============================================
// VULNERABILITY: Information Disclosure
// ============================================
app.get('/api/debug', (req, res) => {
  // VULNERABLE: Exposing sensitive server information
  res.json({
    nodeVersion: process.version,
    platform: process.platform,
    env: process.env,
    cwd: process.cwd(),
    memory: process.memoryUsage()
  });
});

// ============================================
// VULNERABILITY: Missing Rate Limiting
// ============================================
app.post('/api/password-reset', (req, res) => {
  const { email } = req.body;

  // VULNERABLE: No rate limiting - allows brute force
  // In real scenario, would send password reset email
  res.json({ message: `Password reset link sent to ${email}` });
});

// ============================================
// VULNERABILITY: Insecure JWT
// ============================================
app.get('/api/verify-token', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }

  try {
    // VULNERABLE: Using weak secret, algorithm not enforced
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ valid: true, decoded });
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
});

// ============================================
// SECURE ENDPOINT (for comparison)
// ============================================
app.get('/api/secure/profile', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });

    db.get(`SELECT id, username, email, role FROM users WHERE id = ?`, [decoded.id], (err, user) => {
      if (err || !user) {
        return res.status(404).json({ error: 'User not found' });
      }
      // Only return non-sensitive fields
      res.json({
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role
      });
    });
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
});

// Error handler - VULNERABLE: Exposes stack traces
app.use((err, req, res, next) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack  // Should never expose in production
  });
});

const PORT = process.env.PORT || 3200;
app.listen(PORT, () => {
  console.log(`Vulnerable API running on http://localhost:${PORT}`);
  console.log('WARNING: This API is intentionally vulnerable for testing purposes');
});

module.exports = app;
