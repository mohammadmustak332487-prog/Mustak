/**
 * CreativeNest 2 - Complete learning + live-class backend
 * Node.js 20+, Express, SQLite, LiveKit
 * Payments are disabled.
 */
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const { AccessToken } = require("livekit-server-sdk");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = String(process.env.JWT_SECRET || "");
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const DATA_DIR = process.env.RENDER_DISK_PATH || "/tmp";
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, "creativenest.db");
const LIVEKIT_URL = String(process.env.LIVEKIT_URL || "");
const LIVEKIT_API_KEY = String(process.env.LIVEKIT_API_KEY || "");
const LIVEKIT_API_SECRET = String(process.env.LIVEKIT_API_SECRET || "");
const LIVEKIT_READY = Boolean(LIVEKIT_URL && LIVEKIT_API_KEY && LIVEKIT_API_SECRET);

if (JWT_SECRET.length < 32) {
  console.error("ERROR: JWT_SECRET must contain at least 32 characters.");
  process.exit(1);
}
if (!ADMIN_EMAIL) {
  console.error("ERROR: Set ADMIN_EMAIL in Render environment variables.");
  process.exit(1);
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

app.disable("x-powered-by");
app.set("trust proxy", 1);

const allowedOrigins = String(process.env.CLIENT_ORIGIN || "")
  .split(",").map(x => x.trim()).filter(Boolean);

app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      connectSrc: ["'self'", "https:", "wss:"],
      imgSrc: ["'self'", "data:", "https:"],
      mediaSrc: ["'self'", "blob:"],
      frameSrc: ["'self'"]
    }
  }
}));

app.use(cors({
  origin(origin, callback) {
    if (!origin || !allowedOrigins.length || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed"));
  }
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
}));
app.use(express.static(__dirname));

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.pragma("busy_timeout = 5000");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','admin')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS classes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  room TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled','live','ended')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS enrollments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(user_id,class_id)
);
CREATE TABLE IF NOT EXISTS join_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at TEXT,
  decided_by INTEGER REFERENCES users(id),
  UNIQUE(user_id,class_id)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_requests_status ON join_requests(status);
CREATE INDEX IF NOT EXISTS idx_messages_class_id ON messages(class_id,id);
`);

const clean = v => String(v ?? "").trim();
const fail = (res, status, error) => res.status(status).json({ error });
const validEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const safeUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });

function signToken(user) {
  return jwt.sign({ sub: user.id }, JWT_SECRET, {
    expiresIn: "7d",
    issuer: "creativenest2"
  });
}

function auth(req, res, next) {
  const token = clean(req.headers.authorization).replace(/^Bearer\s+/i, "");
  if (!token) return fail(res, 401, "Please log in.");
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: "creativenest2" });
    const user = db.prepare("SELECT id,name,email,role FROM users WHERE id=?").get(payload.sub);
    if (!user) return fail(res, 401, "Account not found.");
    req.user = user;
    next();
  } catch {
    return fail(res, 401, "Session expired. Please log in again.");
  }
}

function adminOnly(req, res, next) {
  if (req.user.role === "admin") return next();
  return fail(res, 403, "Admin access required.");
}

function classAccess(req, res, next) {
  const classId = Number(req.params.id || req.body.classId);
  if (!Number.isInteger(classId) || classId < 1) return fail(res, 400, "Invalid class ID.");
  const cls = db.prepare("SELECT * FROM classes WHERE id=?").get(classId);
  if (!cls) return fail(res, 404, "Class not found.");
  if (req.user.role !== "admin") {
    const enrolled = db.prepare(
      "SELECT 1 FROM enrollments WHERE user_id=? AND class_id=?"
    ).get(req.user.id, classId);
    if (!enrolled) return fail(res, 403, "Enroll in this class first.");
  }
  req.classInfo = cls;
  next();
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));

app.get("/api/health", (_req, res) => res.json({
  ok: true,
  app: "CreativeNest 2",
  livekitConfigured: LIVEKIT_READY,
  payments: false
}));

app.post("/api/auth/signup", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8 }), async (req, res) => {
  try {
    const name = clean(req.body.name);
    const email = clean(req.body.email).toLowerCase();
    const password = String(req.body.password || "");
    if (name.length < 2 || name.length > 80) return fail(res, 400, "Name must be 2 to 80 characters.");
    if (!validEmail(email) || email.length > 180) return fail(res, 400, "Enter a valid email.");
    if (password.length < 8 || password.length > 128) return fail(res, 400, "Password must be at least 8 characters.");
    if (db.prepare("SELECT id FROM users WHERE email=?").get(email)) return fail(res, 409, "Email already registered.");
    const role = email === ADMIN_EMAIL ? "admin" : "student";
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      "INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)"
    ).run(name, email, hash, role);
    const user = db.prepare("SELECT id,name,email,role FROM users WHERE id=?").get(result.lastInsertRowid);
    res.status(201).json({ token: signToken(user), user: safeUser(user) });
  } catch (e) {
    console.error("Signup:", e);
    fail(res, 500, "Could not create account.");
  }
});

app.post("/api/auth/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 12 }), async (req, res) => {
  try {
    const email = clean(req.body.email).toLowerCase();
    const password = String(req.body.password || "");
    if (!validEmail(email) || !password) return fail(res, 400, "Enter email and password.");
    const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return fail(res, 401, "Email or password is incorrect.");
    }
    if (email === ADMIN_EMAIL && user.role !== "admin") {
      db.prepare("UPDATE users SET role='admin' WHERE id=?").run(user.id);
      user.role = "admin";
    }
    res.json({ token: signToken(user), user: safeUser(user) });
  } catch (e) {
    console.error("Login:", e);
    fail(res, 500, "Login failed.");
  }
});

app.get("/api/me", auth, (req, res) => res.json({ user: safeUser(req.user) }));

app.get("/api/classes", auth, (req, res) => {
  const rows = db.prepare(`
    SELECT c.*,
      CASE WHEN e.id IS NULL THEN 0 ELSE 1 END AS enrolled,
      (SELECT status FROM join_requests jr WHERE jr.class_id=c.id AND jr.user_id=? LIMIT 1) AS myRequest
    FROM classes c
    LEFT JOIN enrollments e ON e.class_id=c.id AND e.user_id=?
    ORDER BY c.id DESC
  `).all(req.user.id, req.user.id);
  res.json({ classes: rows });
});

app.post("/api/admin/classes", auth, adminOnly, (req, res) => {
  const title = clean(req.body.title);
  const description = clean(req.body.description).slice(0, 2000);
  if (title.length < 3 || title.length > 120) return fail(res, 400, "Class title must be 3 to 120 characters.");
  const room = "cn-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20);
  try {
    const result = db.prepare(
      "INSERT INTO classes(title,description,room) VALUES(?,?,?)"
    ).run(title, description, room);
    res.status(201).json({ class: db.prepare("SELECT * FROM classes WHERE id=?").get(result.lastInsertRowid) });
  } catch (e) {
    console.error(e);
    fail(res, 500, "Could not create class.");
  }
});

app.post("/api/classes/:id/enroll", auth, (req, res) => {
  const id = Number(req.params.id);
  const cls = db.prepare("SELECT id FROM classes WHERE id=?").get(id);
  if (!cls) return fail(res, 404, "Class not found.");
  db.prepare("INSERT OR IGNORE INTO enrollments(user_id,class_id) VALUES(?,?)").run(req.user.id, id);
  res.json({ ok: true, message: "You are enrolled." });
});

app.post("/api/admin/classes/:id/status", auth, adminOnly, (req, res) => {
  const status = clean(req.body.status);
  if (!["scheduled", "live", "ended"].includes(status)) return fail(res, 400, "Invalid class status.");
  const result = db.prepare("UPDATE classes SET status=? WHERE id=?").run(status, Number(req.params.id));
  if (!result.changes) return fail(res, 404, "Class not found.");
  res.json({ ok: true, status });
});

app.get("/api/admin/requests", auth, adminOnly, (_req, res) => {
  const requests = db.prepare(`
    SELECT jr.id,jr.status,jr.created_at AS createdAt,
      u.id AS userId,u.name AS studentName,u.email AS studentEmail,
      c.id AS classId,c.title AS classTitle,c.room
    FROM join_requests jr
    JOIN users u ON u.id=jr.user_id
    JOIN classes c ON c.id=jr.class_id
    WHERE jr.status='pending'
    ORDER BY jr.id ASC
  `).all();
  res.json({ requests });
});

app.post("/api/classes/:id/request-join", auth, classAccess, (req, res) => {
  if (req.user.role === "admin") return res.json({ status: "admin" });
  const prior = db.prepare(
    "SELECT id,status FROM join_requests WHERE user_id=? AND class_id=?"
  ).get(req.user.id, req.classInfo.id);
  if (prior && prior.status === "pending") return res.json({ requestId: prior.id, status: prior.status });
  if (prior && prior.status === "approved") return res.json({ requestId: prior.id, status: prior.status });
  if (prior) {
    db.prepare("UPDATE join_requests SET status='pending',created_at=CURRENT_TIMESTAMP,decided_at=NULL,decided_by=NULL WHERE id=?").run(prior.id);
    return res.json({ requestId: prior.id, status: "pending" });
  }
  const result = db.prepare(
    "INSERT INTO join_requests(user_id,class_id) VALUES(?,?)"
  ).run(req.user.id, req.classInfo.id);
  res.status(201).json({ requestId: result.lastInsertRowid, status: "pending" });
});

app.get("/api/classes/:id/request-status", auth, classAccess, (req, res) => {
  if (req.user.role === "admin") return res.json({ status: "admin" });
  const row = db.prepare(
    "SELECT id,status FROM join_requests WHERE user_id=? AND class_id=?"
  ).get(req.user.id, req.classInfo.id);
  res.json(row || { status: "none" });
});

app.post("/api/admin/requests/:id/decision", auth, adminOnly, (req, res) => {
  const decision = clean(req.body.decision);
  if (!["approved", "rejected"].includes(decision)) return fail(res, 400, "Decision must be approved or rejected.");
  const result = db.prepare(`
    UPDATE join_requests SET status=?,decided_at=CURRENT_TIMESTAMP,decided_by=?
    WHERE id=? AND status='pending'
  `).run(decision, req.user.id, Number(req.params.id));
  if (!result.changes) return fail(res, 404, "Pending request not found.");
  res.json({ ok: true, status: decision });
});

app.post("/api/live/token", auth, async (req, res) => {
  if (!LIVEKIT_READY) return fail(res, 503, "LiveKit is not configured. Add LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET.");
  const classId = Number(req.body.classId);
  const cls = db.prepare("SELECT * FROM classes WHERE id=?").get(classId);
  if (!cls) return fail(res, 404, "Class not found.");
  if (req.user.role !== "admin") {
    const enrolled = db.prepare("SELECT 1 FROM enrollments WHERE user_id=? AND class_id=?").get(req.user.id, classId);
    if (!enrolled) return fail(res, 403, "Enroll in this class first.");
    const approved = db.prepare(
      "SELECT id FROM join_requests WHERE user_id=? AND class_id=? AND status='approved'"
    ).get(req.user.id, classId);
    if (!approved) return fail(res, 403, "Admin approval is required before joining.");
  }
  try {
    const identity = `cn-user-${req.user.id}`;
    const token = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, {
      identity,
      name: req.user.name,
      ttl: "2h"
    });
    token.addGrant({
      roomJoin: true,
      room: cls.room,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true
    });
    res.json({ url: LIVEKIT_URL, token: await token.toJwt(), identity, name: req.user.name });
  } catch (e) {
    console.error("LiveKit token:", e);
    fail(res, 500, "Could not create live session token.");
  }
});

app.get("/api/classes/:id/messages", auth, classAccess, (req, res) => {
  const after = Math.max(0, Number(req.query.after || 0));
  const messages = db.prepare(`
    SELECT m.id,m.message,m.created_at AS createdAt,u.id AS userId,u.name,u.role
    FROM messages m JOIN users u ON u.id=m.user_id
    WHERE m.class_id=? AND m.id>?
    ORDER BY m.id ASC LIMIT 100
  `).all(req.classInfo.id, after);
  res.json({ messages });
});

app.post("/api/classes/:id/messages", auth, classAccess, (req, res) => {
  const message = clean(req.body.message);
  if (!message || message.length > 1000) return fail(res, 400, "Message must be 1 to 1000 characters.");
  const result = db.prepare(
    "INSERT INTO messages(class_id,user_id,message) VALUES(?,?,?)"
  ).run(req.classInfo.id, req.user.id, message);
  const saved = db.prepare(`
    SELECT m.id,m.message,m.created_at AS createdAt,u.id AS userId,u.name,u.role
    FROM messages m JOIN users u ON u.id=m.user_id WHERE m.id=?
  `).get(result.lastInsertRowid);
  res.status(201).json({ message: saved });
});

app.get("/api/admin/overview", auth, adminOnly, (_req, res) => {
  const students = db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='student'").get().n;
  const classes = db.prepare("SELECT COUNT(*) AS n FROM classes").get().n;
  const pending = db.prepare("SELECT COUNT(*) AS n FROM join_requests WHERE status='pending'").get().n;
  res.json({ students, classes, pending });
});

app.use((err, _req, res, _next) => {
  console.error("Unhandled server error:", err);
  if (res.headersSent) return;
  res.status(500).json({ error: "Internal server error." });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`CreativeNest 2 running on port ${PORT}`);
  console.log(`LiveKit configured: ${LIVEKIT_READY}`);
});
