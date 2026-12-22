/**
 * CreativeNest 2 — PostgreSQL + approved LiveKit classrooms
 * Node.js 20+ | Payments disabled
 */
require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { AccessToken, RoomServiceClient } = require("livekit-server-sdk");
const path = require("path");
const crypto = require("crypto");
const multer = require("multer");
const { v2: cloudinary } = require("cloudinary");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = String(process.env.JWT_SECRET || "");
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const LIVEKIT_URL = String(process.env.LIVEKIT_URL || "");
const LIVEKIT_API_KEY = String(process.env.LIVEKIT_API_KEY || "");
const LIVEKIT_API_SECRET = String(process.env.LIVEKIT_API_SECRET || "");
const LIVEKIT_READY = Boolean(LIVEKIT_URL && LIVEKIT_API_KEY && LIVEKIT_API_SECRET);
const roomService = LIVEKIT_READY ? new RoomServiceClient(LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET) : null;

const CLOUDINARY_CLOUD_NAME = String(process.env.CLOUDINARY_CLOUD_NAME || "").trim();
const CLOUDINARY_API_KEY = String(process.env.CLOUDINARY_API_KEY || "").trim();
const CLOUDINARY_API_SECRET = String(process.env.CLOUDINARY_API_SECRET || "").trim();
const CLOUDINARY_READY = Boolean(CLOUDINARY_CLOUD_NAME && CLOUDINARY_API_KEY && CLOUDINARY_API_SECRET);
if (CLOUDINARY_READY) {
  cloudinary.config({ cloud_name: CLOUDINARY_CLOUD_NAME, api_key: CLOUDINARY_API_KEY, api_secret: CLOUDINARY_API_SECRET, secure: true });
}

if (JWT_SECRET.length < 32) throw new Error("Set JWT_SECRET to at least 32 characters in Render.");
if (!ADMIN_EMAIL) throw new Error("Set ADMIN_EMAIL in Render environment variables.");
if (!process.env.DATABASE_URL) throw new Error("Set DATABASE_URL to your Neon PostgreSQL connection string in Render.");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "disable" ? false : { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
pool.on("error", err => console.error("Unexpected PostgreSQL pool error:", err));

const mediaUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const ok = /^(image\/(jpeg|png|gif|webp)|video\/(mp4|webm|ogg|quicktime))$/i.test(file.mimetype);
    cb(ok ? null : new Error("Only JPG, PNG, GIF, WEBP, MP4, WEBM and MOV files are allowed."), ok);
  }
});

app.get("/about.html", (req, res) => res.sendFile(path.join(__dirname, "about.html")));
app.get("/contact.html", (req, res) => res.sendFile(path.join(__dirname, "contact.html")));
app.get("/admin-dashboard.html", (req, res) => res.sendFile(path.join(__dirname, "admin-dashboard.html")));
app.get("/student-dashboard.html", (req, res) => res.sendFile(path.join(__dirname, "student-dashboard.html")));

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  contentSecurityPolicy: { directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net"],
    scriptSrcAttr: ["'unsafe-inline'"],
    styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
    connectSrc: ["'self'", "https:", "wss:"],
    imgSrc: ["'self'", "data:", "https:"],
    mediaSrc: ["'self'", "blob:", "https:"],
    frameSrc: ["'self'"]
  }}
}));
const origins = String(process.env.CLIENT_ORIGIN || "").split(",").map(s => s.trim()).filter(Boolean);
app.use(cors({ origin(origin, cb) {
  if (!origin || !origins.length || origins.includes(origin)) return cb(null, true);
  return cb(new Error("Origin not allowed"));
}}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const clean = v => String(v ?? "").trim();
const fail = (res, code, error) => res.status(code).json({ error });
const validEmail = s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const safeUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });
const signToken = u => jwt.sign({ sub: u.id }, JWT_SECRET, { expiresIn: "7d", issuer: "creativenest2" });

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users(
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      banned INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS classes(
      id BIGSERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      room TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled','live','ended')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS enrollments(
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      class_id BIGINT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(user_id,class_id)
    );
    CREATE TABLE IF NOT EXISTS join_requests(
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      class_id BIGINT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      decided_at TIMESTAMPTZ,
      decided_by BIGINT REFERENCES users(id),
      UNIQUE(user_id,class_id)
    );
    CREATE TABLE IF NOT EXISTS messages(
      id BIGSERIAL PRIMARY KEY,
      class_id BIGINT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS private_messages(
      id BIGSERIAL PRIMARY KEY,
      student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      sender_role TEXT NOT NULL CHECK(sender_role IN ('student','admin')),
      message TEXT NOT NULL CHECK(length(message) BETWEEN 1 AND 2000),
      read_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS media_files(
      id BIGSERIAL PRIMARY KEY,
      public_id TEXT NOT NULL UNIQUE,
      secure_url TEXT NOT NULL,
      resource_type TEXT NOT NULL CHECK(resource_type IN ('image','video')),
      original_name TEXT NOT NULL,
      bytes BIGINT NOT NULL,
      uploaded_by BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS user_locations(
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      latitude DOUBLE PRECISION NOT NULL CHECK(latitude >= -90 AND latitude <= 90),
      longitude DOUBLE PRECISION NOT NULL CHECK(longitude >= -180 AND longitude <= 180),
      accuracy DOUBLE PRECISION,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_requests_status ON join_requests(status);
    CREATE INDEX IF NOT EXISTS idx_messages_class_id ON messages(class_id,id);
    CREATE INDEX IF NOT EXISTS idx_private_messages_student ON private_messages(student_id,id);
    CREATE INDEX IF NOT EXISTS idx_media_created ON media_files(id DESC);
  `);
  await pool.query("UPDATE users SET role=CASE WHEN lower(email)=$1 THEN 'admin' ELSE 'student' END", [ADMIN_EMAIL]);
}

function auth(req, res, next) {
  (async () => {
    const token = clean(req.headers.authorization).replace(/^Bearer\s+/i, "");
    if (!token) return fail(res, 401, "Please log in.");
    try {
      const p = jwt.verify(token, JWT_SECRET, { issuer: "creativenest2" });
      const result = await pool.query("SELECT id,name,email,role,banned FROM users WHERE id=$1", [p.sub]);
      const user = result.rows[0];
      if (!user) return fail(res, 401, "Account not found.");
      if (user.banned) return fail(res, 403, "Your account has been suspended by the admin.");
      const role = user.email.toLowerCase() === ADMIN_EMAIL ? "admin" : "student";
      if (user.role !== role) await pool.query("UPDATE users SET role=$1 WHERE id=$2", [role, user.id]);
      user.role = role;
      req.user = user;
      next();
    } catch (e) {
      if (e.name === "JsonWebTokenError" || e.name === "TokenExpiredError") return fail(res, 401, "Session expired. Please log in again.");
      console.error("Authentication:", e);
      return fail(res, 500, "Authentication failed.");
    }
  })().catch(e => { console.error(e); fail(res, 500, "Authentication failed."); });
}
function adminOnly(req, res, next) {
  if (req.user.role === "admin" && req.user.email.toLowerCase() === ADMIN_EMAIL) return next();
  return fail(res, 403, "Admin access required.");
}
function classAccess(req, res, next) {
  (async () => {
    const id = Number(req.params.id || req.body.classId);
    if (!Number.isInteger(id) || id < 1) return fail(res, 400, "Invalid class ID.");
    const result = await pool.query("SELECT * FROM classes WHERE id=$1", [id]);
    const cls = result.rows[0];
    if (!cls) return fail(res, 404, "Class not found.");
    if (req.user.role !== "admin") {
      const enrolled = await pool.query("SELECT 1 FROM enrollments WHERE user_id=$1 AND class_id=$2", [req.user.id, id]);
      if (!enrolled.rowCount) return fail(res, 403, "Enroll in this class first.");
    }
    req.classInfo = cls;
    next();
  })().catch(e => { console.error(e); fail(res, 500, "Could not check class access."); });
}
function approvedLiveStudent(req, res, next) {
  (async () => {
    if (req.user.role === "admin") return next();
    if (req.classInfo.status !== "live") return fail(res, 409, "Host has not started this live class yet.");
    const result = await pool.query("SELECT 1 FROM join_requests WHERE user_id=$1 AND class_id=$2 AND status='approved'", [req.user.id, req.classInfo.id]);
    if (!result.rowCount) return fail(res, 403, "Admin approval is required.");
    next();
  })().catch(e => { console.error(e); fail(res, 500, "Could not verify approval."); });
}
function cloudinaryUpload(buffer, resourceType) {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream({
      folder: "creativenest2/gallery",
      resource_type: resourceType,
      use_filename: false,
      unique_filename: true,
      overwrite: false
    }, (error, result) => error ? reject(error) : resolve(result));
    stream.end(buffer);
  });
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "home.html")));
app.get("/home.html", (_req, res) => res.sendFile(path.join(__dirname, "home.html")));
app.get("/index.html", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/media.html", (_req, res) => res.sendFile(path.join(__dirname, "media.html")));
app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, app: "CreativeNest 2", database: "connected", livekitConfigured: LIVEKIT_READY, cloudinaryConfigured: CLOUDINARY_READY, payments: false });
  } catch {
    res.status(503).json({ ok: false, database: "disconnected" });
  }
});

/* MEDIA GALLERY — public viewing, admin-only upload/delete */
app.get("/api/media", async (_req, res) => {
  try {
    const r = await pool.query('SELECT id,secure_url AS url,resource_type AS type,original_name AS name,bytes,created_at AS "createdAt" FROM media_files ORDER BY id DESC');
    res.json({ media: r.rows, cloudinaryConfigured: CLOUDINARY_READY });
  } catch (e) { console.error(e); fail(res, 500, "Could not load gallery."); }
});
app.post("/api/admin/media", auth, adminOnly, (req, res) => {
  if (!CLOUDINARY_READY) return fail(res, 503, "Cloudinary is not configured. Add its three environment variables in Render.");
  mediaUpload.single("media")(req, res, async err => {
    if (err) return fail(res, err.code === "LIMIT_FILE_SIZE" ? 413 : 400, err.code === "LIMIT_FILE_SIZE" ? "File is larger than 100 MB." : err.message || "Upload failed.");
    if (!req.file) return fail(res, 400, "Choose an image or video first.");
    try {
      const resourceType = req.file.mimetype.startsWith("video/") ? "video" : "image";
      const uploaded = await cloudinaryUpload(req.file.buffer, resourceType);
      const saved = await pool.query(
        "INSERT INTO media_files(public_id,secure_url,resource_type,original_name,bytes,uploaded_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING id",
        [uploaded.public_id, uploaded.secure_url, resourceType, path.basename(req.file.originalname).slice(0, 180), uploaded.bytes || req.file.size, req.user.id]
      );
      res.status(201).json({ ok: true, id: saved.rows[0].id, url: uploaded.secure_url, type: resourceType });
    } catch (e) { console.error("Cloudinary upload:", e); fail(res, 502, "Cloudinary upload failed. Check Cloudinary settings and try again."); }
  });
});
app.delete("/api/admin/media/:id", auth, adminOnly, async (req, res) => {
  if (!CLOUDINARY_READY) return fail(res, 503, "Cloudinary is not configured.");
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return fail(res, 400, "Invalid media ID.");
  try {
    const found = await pool.query("SELECT * FROM media_files WHERE id=$1", [id]);
    const item = found.rows[0];
    if (!item) return fail(res, 404, "Media item not found.");
    const result = await cloudinary.uploader.destroy(item.public_id, { resource_type: item.resource_type });
    if (result.result !== "ok" && result.result !== "not found") return fail(res, 502, "Cloudinary could not delete this file.");
    await pool.query("DELETE FROM media_files WHERE id=$1", [id]);
    res.json({ ok: true });
  } catch (e) { console.error("Cloudinary delete:", e); fail(res, 502, "Could not delete media from Cloudinary."); }
});

/* AUTH */
app.post("/api/auth/signup", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8 }), async (req, res) => {
  try {
    const name = clean(req.body.name), email = clean(req.body.email).toLowerCase(), password = String(req.body.password || "");
    if (name.length < 2 || name.length > 80) return fail(res, 400, "Name must be 2 to 80 characters.");
    if (!validEmail(email) || email.length > 180) return fail(res, 400, "Enter a valid email.");
    if (password.length < 8 || password.length > 128) return fail(res, 400, "Password must be at least 8 characters.");
    const hash = await bcrypt.hash(password, 12), role = email === ADMIN_EMAIL ? "admin" : "student";
    const r = await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,$4) ON CONFLICT(email) DO NOTHING RETURNING id,name,email,role", [name, email, hash, role]);
    if (!r.rowCount) return fail(res, 409, "Email already registered. Please log in.");
    const user = r.rows[0];
    res.status(201).json({ token: signToken(user), user: safeUser(user) });
  } catch (e) { console.error("Signup:", e); fail(res, 500, "Could not create account."); }
});
app.post("/api/auth/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 12 }), async (req, res) => {
  try {
    const email = clean(req.body.email).toLowerCase(), password = String(req.body.password || "");
    if (!validEmail(email) || !password) return fail(res, 400, "Enter email and password.");
    const r = await pool.query("SELECT * FROM users WHERE lower(email)=$1", [email]), user = r.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return fail(res, 401, "Email or password is incorrect.");
    if (user.banned) return fail(res, 403, "Your account has been suspended by the admin.");
    const role = email === ADMIN_EMAIL ? "admin" : "student";
    if (user.role !== role) await pool.query("UPDATE users SET role=$1 WHERE id=$2", [role, user.id]);
    user.role = role;
    res.json({ token: signToken(user), user: safeUser(user) });
  } catch (e) { console.error("Login:", e); fail(res, 500, "Login failed."); }
});
app.get("/api/me", auth, (req, res) => res.json({ user: safeUser(req.user) }));

/* CLASSES */
app.get("/api/classes", auth, async (req, res) => {
  try {
    const r = await pool.query(`SELECT c.*,CASE WHEN e.id IS NULL THEN 0 ELSE 1 END AS enrolled,
      (SELECT status FROM join_requests jr WHERE jr.class_id=c.id AND jr.user_id=$1 LIMIT 1) AS "myRequest"
      FROM classes c LEFT JOIN enrollments e ON e.class_id=c.id AND e.user_id=$1 ORDER BY c.id DESC`, [req.user.id]);
    res.json({ classes: r.rows });
  } catch (e) { console.error(e); fail(res, 500, "Could not load classes."); }
});
app.post("/api/admin/classes", auth, adminOnly, async (req, res) => {
  const title = clean(req.body.title), description = clean(req.body.description).slice(0, 2000);
  if (title.length < 3 || title.length > 120) return fail(res, 400, "Class title must be 3 to 120 characters.");
  const room = "cn-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20);
  try {
    const r = await pool.query("INSERT INTO classes(title,description,room) VALUES($1,$2,$3) RETURNING *", [title, description, room]);
    res.status(201).json({ class: r.rows[0] });
  } catch (e) { console.error(e); fail(res, 500, "Could not create class."); }
});
app.post("/api/classes/:id/enroll", auth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return fail(res, 400, "Invalid class ID.");
  try {
    const c = await pool.query("SELECT id FROM classes WHERE id=$1", [id]);
    if (!c.rowCount) return fail(res, 404, "Class not found.");
    await pool.query("INSERT INTO enrollments(user_id,class_id) VALUES($1,$2) ON CONFLICT(user_id,class_id) DO NOTHING", [req.user.id, id]);
    res.json({ ok: true, message: "You are enrolled." });
  } catch (e) { console.error(e); fail(res, 500, "Could not enroll."); }
});
app.post("/api/admin/classes/:id/status", auth, adminOnly, async (req, res) => {
  const status = clean(req.body.status);
  if (!["scheduled", "live", "ended"].includes(status)) return fail(res, 400, "Invalid class status.");
  const id = Number(req.params.id);
  try {
    const r = await pool.query("SELECT id,status,room FROM classes WHERE id=$1", [id]), cls = r.rows[0];
    if (!cls) return fail(res, 404, "Class not found.");
    if (status === "live" && cls.status !== "live") await pool.query("DELETE FROM messages WHERE class_id=$1", [id]);
    await pool.query("UPDATE classes SET status=$1 WHERE id=$2", [status, id]);
    if (status !== "live" && cls.status === "live" && roomService) {
      try {
        const participants = await roomService.listParticipants(cls.room);
        for (const p of participants) {
          try { await roomService.removeParticipant(cls.room, p.identity); }
          catch (e) { console.warn("End class participant removal:", e.message); }
        }
      } catch (e) { console.warn("End class cleanup:", e.message); }
    }
    res.json({ ok: true, status, chatReset: status === "live" && cls.status !== "live" });
  } catch (e) { console.error(e); fail(res, 500, "Could not update class status."); }
});
app.get("/api/admin/requests", auth, adminOnly, async (_req, res) => {
  try {
     const r = await pool.query(`SELECT jr.id,jr.status,jr.created_at AS "createdAt",u.id AS "userId",u.name AS "studentName",u.email AS "studentEmail",c.id AS "classId",c.title AS "classTitle",c.room
      FROM join_requests jr JOIN users u ON u.id=jr.user_id JOIN classes c ON c.id=jr.class_id WHERE jr.status='pending' ORDER BY jr.id ASC`);
    res.json({ requests: r.rows });
  } catch (e) { console.error(e); fail(res, 500, "Could not load join requests."); }
});
app.post("/api/classes/:id/request-join", auth, classAccess, async (req, res) => {
  if (req.user.role === "admin") return res.json({ status: "admin" });
  try {
    const old = (await pool.query("SELECT id,status FROM join_requests WHERE user_id=$1 AND class_id=$2", [req.user.id, req.classInfo.id])).rows[0];
    if (old && ["pending", "approved"].includes(old.status)) return res.json({ requestId: old.id, status: old.status });
    if (old) {
      await pool.query("UPDATE join_requests SET status='pending',created_at=CURRENT_TIMESTAMP,decided_at=NULL,decided_by=NULL WHERE id=$1", [old.id]);
      return res.json({ requestId: old.id, status: "pending" });
    }
    const r = await pool.query("INSERT INTO join_requests(user_id,class_id) VALUES($1,$2) RETURNING id,status", [req.user.id, req.classInfo.id]);
    res.status(201).json({ requestId: r.rows[0].id, status: r.rows[0].status });
  } catch (e) { console.error(e); fail(res, 500, "Could not request to join."); }
});
app.get("/api/classes/:id/request-status", auth, classAccess, async (req, res) => {
  if (req.user.role === "admin") return res.json({ status: "admin" });
  try {
    const r = await pool.query(
      "SELECT id AS \"requestId\",status FROM join_requests WHERE user_id=$1 AND class_id=$2",
      [req.user.id, req.classInfo.id]
    );
    res.json(r.rows[0] || { status: "none" });
  } catch (e) { console.error(e); fail(res, 500, "Could not load request status."); }
});
app.post("/api/admin/requests/:id/decision", auth, adminOnly, async (req, res) => {
  const decision = clean(req.body.decision);
  if (!["approved", "rejected"].includes(decision)) return fail(res, 400, "Decision must be approved or rejected.");
  try {
    const r = await pool.query("UPDATE join_requests SET status=$1,decided_at=CURRENT_TIMESTAMP,decided_by=$2 WHERE id=$3 AND status='pending' RETURNING id", [decision, req.user.id, Number(req.params.id)]);
    if (!r.rowCount) return fail(res, 404, "Pending request not found.");
    res.json({ ok: true, status: decision });
  } catch (e) { console.error(e); fail(res, 500, "Could not save decision."); }
});

/* LIVEKIT */
app.post("/api/live/token", auth, async (req, res) => {
  if (!LIVEKIT_READY) return fail(res, 503, "LiveKit is not configured. Add LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET.");
  const id = Number(req.body.classId);
  try {
    const r = await pool.query("SELECT * FROM classes WHERE id=$1", [id]), cls = r.rows[0];
    if (!cls) return fail(res, 404, "Class not found.");
    if (cls.status !== "live") return fail(res, 409, "Host has not started this live class yet. Please wait for the host.");
    if (req.user.role !== "admin") {
      const [enrolled, approved] = await Promise.all([
        pool.query("SELECT 1 FROM enrollments WHERE user_id=$1 AND class_id=$2", [req.user.id, id]),
        pool.query("SELECT 1 FROM join_requests WHERE user_id=$1 AND class_id=$2 AND status='approved'", [req.user.id, id])
      ]);
      if (!enrolled.rowCount) return fail(res, 403, "Enroll in this class first.");
      if (!approved.rowCount) return fail(res, 403, "Admin approval is required before joining.");
    }
    const admin = (await pool.query("SELECT id FROM users WHERE lower(email)=$1 AND role='admin'", [ADMIN_EMAIL])).rows[0];
    if (!admin) return fail(res, 503, "Host account is not configured.");
    const hostIdentity = `cn-user-${admin.id}`;
    if (req.user.role !== "admin") {
      let participants = [];
      try { participants = await roomService.listParticipants(cls.room); } catch {}
      if (!participants.some(p => p.identity === hostIdentity)) return fail(res, 409, "Host is not connected yet. Please wait for the host to go live.");
    }
    const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, { identity: `cn-user-${req.user.id}`, name: req.user.name, ttl: "2h" });
    at.addGrant({ roomJoin: true, room: cls.room, canPublish: true, canSubscribe: true, canPublishData: true });
    res.json({ url: LIVEKIT_URL, token: await at.toJwt(), hostIdentity });
  } catch (e) { console.error("LiveKit token:", e); fail(res, 500, "Could not create live session token."); }
});
app.get("/api/live/status", auth, async (req, res) => {
  const id = Number(req.query.classId);
  try {
    const r = await pool.query("SELECT * FROM classes WHERE id=$1", [id]), cls = r.rows[0];
    if (!cls) return fail(res, 404, "Class not found.");
    if (req.user.role !== "admin") {
      const [enrolled, approved] = await Promise.all([
        pool.query("SELECT 1 FROM enrollments WHERE user_id=$1 AND class_id=$2", [req.user.id, id]),
        pool.query("SELECT 1 FROM join_requests WHERE user_id=$1 AND class_id=$2 AND status='approved'", [req.user.id, id])
      ]);
      if (!enrolled.rowCount) return fail(res, 403, "Enroll in this class first.");
      if (!approved.rowCount) return fail(res, 403, "Admin approval is required.");
    }
    const admin = (await pool.query("SELECT id FROM users WHERE lower(email)=$1 AND role='admin'", [ADMIN_EMAIL])).rows[0];
    const hostIdentity = admin ? `cn-user-${admin.id}` : "";
    if (req.user.role === "admin") return res.json({ hostOnline: true });
    let participants = [];
    try { if (LIVEKIT_READY) participants = await roomService.listParticipants(cls.room); } catch {}
    const hostOnline = cls.status === "live" && participants.some(p => p.identity === hostIdentity);
    if (!hostOnline && roomService) {
      try { await roomService.removeParticipant(cls.room, `cn-user-${req.user.id}`); } catch {}
    }
    res.json({ hostOnline });
  } catch (e) { console.error(e); fail(res, 500, "Could not check live status."); }
});

/* LIVE CHAT */
app.get("/api/classes/:id/messages", auth, classAccess, approvedLiveStudent, async (req, res) => {
  const after = Math.max(0, Number(req.query.after || 0));
  try {
    const r = await pool.query(`SELECT m.id,m.message,m.created_at AS "createdAt",u.id AS "userId",u.name,u.role
      FROM messages m JOIN users u ON u.id=m.user_id WHERE m.class_id=$1 AND m.id>$2 ORDER BY m.id ASC LIMIT 100`, [req.classInfo.id, after]);
    res.json({ messages: r.rows });
  } catch (e) { console.error(e); fail(res, 500, "Could not load messages."); }
});
app.post("/api/classes/:id/messages", auth, classAccess, approvedLiveStudent, async (req, res) => {
  const message = clean(req.body.message);
  if (!message || message.length > 1000) return fail(res, 400, "Message must be 1 to 1000 characters.");
  try {
const r = await pool.query("INSERT INTO messages(class_id,user_id,message) VALUES($1,$2,$3) RETURNING id", [req.classInfo.id, req.user.id, message]);
    const saved = await pool.query(`SELECT m.id,m.message,m.created_at AS "createdAt",u.id AS "userId",u.name,u.role
      FROM messages m JOIN users u ON u.id=m.user_id WHERE m.id=$1`, [r.rows[0].id]);
    res.status(201).json({ message: saved.rows[0] });
  } catch (e) { console.error(e); fail(res, 500, "Could not send message."); }
});

/* PRIVATE STUDENT ↔ ADMIN MESSAGES */
app.get("/api/messages", auth, async (req, res) => {
  if (req.user.role !== "student") return fail(res, 403, "Student account required.");
  try {
    await pool.query(
      "UPDATE private_messages SET read_at=CURRENT_TIMESTAMP WHERE student_id=$1 AND sender_role='admin' AND read_at IS NULL",
      [req.user.id]
    );
    const r = await pool.query(
      'SELECT id,sender_role AS "senderRole",message,created_at AS "createdAt" FROM private_messages WHERE student_id=$1 ORDER BY id ASC LIMIT 300',
      [req.user.id]
    );
    res.json({ messages: r.rows });
  } catch (e) { console.error("Student private messages:", e); fail(res, 500, "Could not load messages."); }
});
app.post("/api/messages", auth, async (req, res) => {
  if (req.user.role !== "student") return fail(res, 403, "Student account required.");
  const message = clean(req.body.message);
  if (!message || message.length > 2000) return fail(res, 400, "Message must be 1 to 2000 characters.");
  try {
    const r = await pool.query(
      `INSERT INTO private_messages(student_id,sender_id,sender_role,message)
       VALUES($1,$1,'student',$2)
       RETURNING id,sender_role AS "senderRole",message,created_at AS "createdAt"`,
      [req.user.id, message]
    );
    res.status(201).json({ success: true, message: r.rows[0] });
  } catch (e) { console.error("Student private message send:", e); fail(res, 500, "Could not send message."); }
});
app.get("/api/admin/conversations", auth, adminOnly, async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT u.id AS "studentId",u.name AS "studentName",u.email AS "studentEmail",
        last.message AS "lastMessage",last.sender_role AS "lastSenderRole",
        last.created_at AS "lastAt",
        (SELECT COUNT(*)::int FROM private_messages unread
         WHERE unread.student_id=u.id AND unread.sender_role='student' AND unread.read_at IS NULL) AS "unreadCount"
      FROM users u
      LEFT JOIN LATERAL (
        SELECT message,sender_role,created_at
        FROM private_messages p WHERE p.student_id=u.id
        ORDER BY p.id DESC LIMIT 1
      ) last ON TRUE
      WHERE u.role='student'
      ORDER BY COALESCE(last.created_at,u.created_at) DESC, lower(u.name)
    `);
    res.json({ conversations: r.rows });
  } catch (e) { console.error("Admin conversation list:", e); fail(res, 500, "Could not load conversations."); }
});
app.get("/api/admin/conversations/:studentId/messages", auth, adminOnly, async (req, res) => {
  const studentId = Number(req.params.studentId);
  if (!Number.isSafeInteger(studentId) || studentId < 1) return fail(res, 400, "Invalid student ID.");
  try {
    const student = await pool.query("SELECT id FROM users WHERE id=$1 AND role='student'", [studentId]);
    if (!student.rowCount) return fail(res, 404, "Student not found.");
    await pool.query(
      "UPDATE private_messages SET read_at=CURRENT_TIMESTAMP WHERE student_id=$1 AND sender_role='student' AND read_at IS NULL",
      [studentId]
    );
    const r = await pool.query(
      'SELECT id,sender_role AS "senderRole",message,created_at AS "createdAt" FROM private_messages WHERE student_id=$1 ORDER BY id ASC LIMIT 300',
      [studentId]
    );
    res.json({ messages: r.rows });
  } catch (e) { console.error("Admin private thread:", e); fail(res, 500, "Could not load conversation."); }
});
app.post("/api/admin/conversations/:studentId/messages", auth, adminOnly, async (req, res) => {
  const studentId = Number(req.params.studentId);
  const message = clean(req.body.message);
  if (!Number.isSafeInteger(studentId) || studentId < 1) return fail(res, 400, "Invalid student ID.");
  if (!message || message.length > 2000) return fail(res, 400, "Message must be 1 to 2000 characters.");
  try {
    const student = await pool.query("SELECT id FROM users WHERE id=$1 AND role='student'", [studentId]);
    if (!student.rowCount) return fail(res, 404, "Student not found.");
    const r = await pool.query(
      `INSERT INTO private_messages(student_id,sender_id,sender_role,message)
       VALUES($1,$2,'admin',$3)
       RETURNING id,sender_role AS "senderRole",message,created_at AS "createdAt"`,
      [studentId, req.user.id, message]
    );
    res.status(201).json({ success: true, message: r.rows[0] });
  } catch (e) { console.error("Admin private reply:", e); fail(res, 500, "Could not send reply."); }
});

/* ADMIN STUDENTS */
app.get("/api/admin/students", auth, adminOnly, async (_req, res) => {
try {
    const r = await pool.query('SELECT id,name,email,banned,created_at AS "createdAt" FROM users WHERE role=\'student\' ORDER BY lower(name)');
    res.json({ students: r.rows });
  } catch (e) { console.error(e); fail(res, 500, "Could not load students."); }
});
app.post("/api/admin/students/:id/ban", auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  try {
    const student = await pool.query("SELECT id FROM users WHERE id=$1 AND role='student'", [id]);
    if (!student.rowCount) return fail(res, 404, "Student not found.");
    await pool.query("UPDATE users SET banned=1 WHERE id=$1", [id]);
    await pool.query("UPDATE join_requests SET status='rejected',decided_at=CURRENT_TIMESTAMP,decided_by=$1 WHERE user_id=$2 AND status IN ('pending','approved')", [req.user.id, id]);
    if (roomService) {
      const liveClasses = await pool.query("SELECT room FROM classes WHERE status='live'");
      for (const cls of liveClasses.rows) {
        try { await roomService.removeParticipant(cls.room, `cn-user-${id}`); }
        catch (e) { console.warn("Ban room removal:", e.message); }
      }
    }
    res.json({ ok: true, banned: true });
  } catch (e) { console.error(e); fail(res, 500, "Could not ban student."); }
});
app.post("/api/admin/students/:id/unban", auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  try {
    const r = await pool.query("UPDATE users SET banned=0 WHERE id=$1 AND role='student' RETURNING id", [id]);
    if (!r.rowCount) return fail(res, 404, "Student not found.");
    res.json({ ok: true, banned: false });
  } catch (e) { console.error(e); fail(res, 500, "Could not unban student."); }
});
app.post("/api/admin/classes/:id/kick", auth, adminOnly, async (req, res) => {
  if (!LIVEKIT_READY) return fail(res, 503, "LiveKit is not configured.");
  const classId = Number(req.params.id), userId = Number(req.body.userId);
  try {
    const [c, s] = await Promise.all([
      pool.query("SELECT * FROM classes WHERE id=$1 AND status='live'", [classId]),
      pool.query("SELECT id FROM users WHERE id=$1 AND role='student'", [userId])
    ]);
    const cls = c.rows[0];
    if (!cls) return fail(res, 409, "This class is not live.");
    if (!s.rowCount) return fail(res, 404, "Student not found.");
    try { await roomService.removeParticipant(cls.room, `cn-user-${userId}`); }
    catch (e) { return fail(res, 409, "Student is not currently connected to this live class."); }
    await pool.query("UPDATE join_requests SET status='rejected',decided_at=CURRENT_TIMESTAMP,decided_by=$1 WHERE user_id=$2 AND class_id=$3", [req.user.id, userId, classId]);
    res.json({ ok: true, message: "Student removed from the live class. They must request approval again." });
  } catch (e) { console.error(e); fail(res, 500, "Could not remove student."); }
});
app.get("/api/admin/messages", auth, adminOnly, async (req, res) => {
  const classId = Number(req.query.classId);
  if (!Number.isInteger(classId) || classId < 1) return fail(res, 400, "Select a class.");
  try {
    const r = await pool.query(`SELECT m.id,m.message,m.created_at AS "createdAt",u.id AS "userId",u.name,u.email
      FROM messages m JOIN users u ON u.id=m.user_id WHERE m.class_id=$1 ORDER BY m.id DESC LIMIT 100`, [classId]);
    res.json({ messages: r.rows.reverse() });
  } catch (e) { console.error(e); fail(res, 500, "Could not load admin messages."); }
});
app.delete("/api/admin/classes/:id/messages", auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  try {
    const c = await pool.query("SELECT id FROM classes WHERE id=$1", [id]);
    if (!c.rowCount) return fail(res, 404, "Class not found.");
    const r = await pool.query("DELETE FROM messages WHERE class_id=$1", [id]);
    res.json({ ok: true, deleted: r.rowCount });
  } catch (e) { console.error(e); fail(res, 500, "Could not clear messages."); }
});

/* LOCATION — saved only after the student explicitly grants browser permission */
app.post("/api/location", auth, async (req, res) => {
  if (req.user.role !== "student") return fail(res, 403, "Only student accounts can share location.");
  const latitude = Number(req.body.latitude), longitude = Number(req.body.longitude);
  const accuracy = req.body.accuracy == null ? null : Number(req.body.accuracy);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
      !Number.isFinite(longitude) || longitude < -180 || longitude > 180)
    return fail(res, 400, "Invalid location coordinates.");
  if (accuracy !== null && (!Number.isFinite(accuracy) || accuracy < 0 || accuracy > 100000))
    return fail(res, 400, "Invalid location accuracy.");
  try {
    await pool.query(
      `INSERT INTO user_locations(user_id,latitude,longitude,accuracy,updated_at)
       VALUES($1,$2,$3,$4,CURRENT_TIMESTAMP)
       ON CONFLICT(user_id) DO UPDATE SET latitude=EXCLUDED.latitude,
longitude=EXCLUDED.longitude,accuracy=EXCLUDED.accuracy,updated_at=CURRENT_TIMESTAMP`,
      [req.user.id, latitude, longitude, accuracy]
    );
    res.json({ ok: true, message: "Location shared successfully." });
  } catch (e) { console.error("Save student location:", e); fail(res, 500, "Could not save location."); }
});
app.delete("/api/location", auth, async (req, res) => {
  if (req.user.role !== "student") return fail(res, 403, "Only student accounts can remove a shared location.");
  try {
    await pool.query("DELETE FROM user_locations WHERE user_id=$1", [req.user.id]);
    res.json({ ok: true, message: "Shared location removed." });
  } catch (e) { console.error("Delete student location:", e); fail(res, 500, "Could not remove location."); }
});
app.get("/api/admin/locations", auth, adminOnly, async (_req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.id,u.name,u.email,l.latitude,l.longitude,l.accuracy,
       l.updated_at AS "updatedAt"
       FROM users u LEFT JOIN user_locations l ON l.user_id=u.id
       WHERE u.role='student' ORDER BY lower(u.name)`
    );
    res.json({ locations: r.rows });
  } catch (e) { console.error("Load student locations:", e); fail(res, 500, "Could not load student locations."); }
});

app.get("/api/admin/overview", auth, adminOnly, async (_req, res) => {
  try {
    const r = await pool.query(`SELECT
      (SELECT COUNT(*)::int FROM users WHERE role='student') AS students,
      (SELECT COUNT(*)::int FROM classes) AS classes,
      (SELECT COUNT(*)::int FROM join_requests WHERE status='pending') AS pending`);
    res.json(r.rows[0]);
  } catch (e) { console.error(e); fail(res, 500, "Could not load admin overview."); }
});
app.use((err, _req, res, _next) => {
  console.error("Unhandled error:", err);
  if (!res.headersSent) res.status(500).json({ error: "Internal server error." });
});

async function start() {
  await initDatabase();
  app.listen(PORT, "0.0.0.0", () => console.log(`CreativeNest 2 listening on ${PORT}; PostgreSQL connected; LiveKit configured: ${LIVEKIT_READY}; Cloudinary configured: ${CLOUDINARY_READY}`));
}
start().catch(err => { console.error("Startup failed:", err); process.exit(1); });
