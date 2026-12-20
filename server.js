
/**
 * CreativeNest 2 — Single File Backend
 * Node.js 20+
 * Express + SQLite + LiveKit
 *
 * Required Environment:
 * JWT_SECRET
 * ADMIN_EMAIL
 *
 * Optional Environment:
 * PORT
 * CLIENT_ORIGIN
 * DB_PATH
 * UPLOAD_DIR
 * MAX_UPLOAD_MB
 * LIVEKIT_URL
 * LIVEKIT_API_KEY
 * LIVEKIT_API_SECRET
 */

require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const { AccessToken } = require("livekit-server-sdk");

// ===============================
// CONFIGURATION
// ===============================

const app = express();

const PORT = Number(process.env.PORT || 3000);

const JWT_SECRET = process.env.JWT_SECRET;

const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "")
  .trim()
  .toLowerCase();

const DB_PATH =
  process.env.DB_PATH ||
  path.join(__dirname, "data", "creativenest.db");

const UPLOAD_DIR =
  process.env.UPLOAD_DIR ||
  path.join(__dirname, "uploads");

const MAX_UPLOAD_MB = Math.max(
  1,
  Number(process.env.MAX_UPLOAD_MB || 500)
);

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error(
    "Set JWT_SECRET to a random string of at least 32 characters."
  );
  process.exit(1);
}

// ===============================
// DIRECTORIES
// ===============================

fs.mkdirSync(path.dirname(DB_PATH), {
  recursive: true,
});

fs.mkdirSync(UPLOAD_DIR, {
  recursive: true,
});

// ===============================
// SECURITY
// ===============================

app.disable("x-powered-by");

app.set("trust proxy", 1);

app.use(
  helmet({
    crossOriginResourcePolicy: {
      policy: "cross-origin",
    },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],

        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          "https://cdn.jsdelivr.net",
        ],

        styleSrc: [
          "'self'",
          "'unsafe-inline'",
        ],

        connectSrc: [
          "'self'",
          "https:",
          "wss:",
        ],

        frameSrc: ["'self'"],

        imgSrc: [
          "'self'",
          "data:",
          "https:",
        ],

        mediaSrc: [
          "'self'",
          "blob:",
        ],
      },
    },
  })
);

app.use(
  cors({
    origin(origin, callback) {
      const allowed = String(
        process.env.CLIENT_ORIGIN || ""
      )
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);

      if (
        !origin ||
        !allowed.length ||
        allowed.includes(origin)
      ) {
        return callback(null, true);
      }

      return callback(new Error("Origin not allowed"));
    },

    credentials: false,
  })
);

app.use(express.json({ limit: "1mb" }));

app.use(
  express.urlencoded({
    extended: false,
    limit: "1mb",
  })
);

app.use(express.static("public"));

app.use(
  "/api",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: true,
    legacyHeaders: false,
  })
);

// ===============================
// DATABASE
// ===============================

const db = new Database(DB_PATH);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student'
    CHECK(role IN ('student','admin')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS courses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price_paise INTEGER NOT NULL DEFAULT 0
    CHECK(price_paise >= 0),
  video_file TEXT,
  live_room TEXT,
  published INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS enrollments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL
    REFERENCES users(id) ON DELETE CASCADE,
  course_id INTEGER NOT NULL
    REFERENCES courses(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(user_id, course_id)
);

CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

// ===============================
// LIVEKIT
// ===============================

const liveEnabled = Boolean(
  process.env.LIVEKIT_URL &&
  process.env.LIVEKIT_API_KEY &&
  process.env.LIVEKIT_API_SECRET
);

// ===============================
// HELPERS
// ===============================

const clean = (value) =>
  String(value ?? "").trim();

const fail = (res, status, message) =>
  res.status(status).json({
    error: message,
  });

const validEmail = (email) =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

const safeUser = (user) => ({
  id: user.id,
  name: user.name,
  email: user.email,
  role: user.role,
});

function publicCourse(course) {
  return {
    id: course.id,
    title: course.title,
    description: course.description,
    pricePaise: course.price_paise,
    hasVideo: Boolean(course.video_file),
    liveRoom: course.live_room,
    published: Boolean(course.published),
    createdAt: course.created_at,
  };
}

// ===============================
// JWT
// ===============================

function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      role: user.role,
    },
    JWT_SECRET,
    {
      expiresIn: "7d",
      issuer: "creativenest2",
    }
  );
}

// ===============================
// AUTH MIDDLEWARE
// ===============================

function auth(req, res, next) {
  const token = clean(
    req.headers.authorization
  ).replace(/^Bearer\s+/i, "");

  if (!token) {
    return fail(res, 401, "Please log in.");
  }

  try {
    const payload = jwt.verify(
      token,
      JWT_SECRET,
      {
        issuer: "creativenest2",
      }
    );

    const user = db
      .prepare(
        "SELECT id,name,email,role FROM users WHERE id=?"
      )
      .get(payload.sub);

    if (!user) {
      return fail(res, 401, "Account not found.");
    }

    req.user = user;

    next();
  } catch {
    return fail(
      res,
      401,
      "Session expired. Please log in again."
    );
  }
}

// ===============================
// ADMIN MIDDLEWARE
// ===============================

function adminOnly(req, res, next) {
  if (req.user?.role === "admin") {
    return next();
  }

  return fail(res, 403, "Admin access required.");
}

// ===============================
// COURSE ACCESS
// ===============================

function enrolledOrAdmin(req, res, next) {
  const courseId = Number(
    req.params.id || req.body.courseId
  );

  if (!Number.isInteger(courseId) || courseId < 1) {
    return fail(res, 400, "Invalid course ID.");
  }

  const enrolled = db
    .prepare(
      "SELECT 1 FROM enrollments WHERE user_id=? AND course_id=?"
    )
    .get(req.user.id, courseId);

  if (req.user.role === "admin" || enrolled) {
    return next();
  }

  return fail(
    res,
    403,
    "Enroll in this course to access its content."
  );
}

// ===============================
// HEALTH CHECK
// ===============================

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    app: "CreativeNest 2",
    version: "2.0.0",
    payments: false,
    livekit: liveEnabled,
  });
});

// ===============================
// SIGNUP
// ===============================

app.post(
  "/api/auth/signup",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 8,
  }),
  async (req, res) => {
    try {
      const name = clean(req.body.name);

      const email = clean(
        req.body.email
      ).toLowerCase();

      const password = String(
        req.body.password || ""
      );

      if (name.length < 2 || name.length > 80) {
        return fail(
          res,
          400,
          "Name must be 2–80 characters."
        );
      }

      if (!validEmail(email) || email.length > 180) {
        return fail(
          res,
          400,
          "Enter a valid email address."
        );
      }

      if (
        password.length < 8 ||
        password.length > 128
      ) {
        return fail(
          res,
          400,
          "Password must be at least 8 characters."
        );
      }

      const role =
        ADMIN_EMAIL && email === ADMIN_EMAIL
          ? "admin"
          : "student";

      const hash = await bcrypt.hash(password, 12);

      const result = db
        .prepare(
          `INSERT INTO users
          (name,email,password_hash,role)
          VALUES(?,?,?,?)`
        )
        .run(name, email, hash, role);

      const user = db
        .prepare(
          "SELECT id,name,email,role FROM users WHERE id=?"
        )
        .get(result.lastInsertRowid);

      res.status(201).json({
        token: signToken(user),
        user: safeUser(user),
      });
    } catch (error) {
      if (
        String(error.code || "").startsWith(
          "SQLITE_CONSTRAINT"
        )
      ) {
        return fail(
          res,
          409,
          "An account with this email already exists."
        );
      }

      console.error(error);

      return fail(
        res,
        500,
        "Could not create account."
      );
    }
  }
);

// ===============================
// LOGIN
// ===============================

app.post(
  "/api/auth/login",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 12,
  }),
  async (req, res) => {
    const email = clean(
      req.body.email
    ).toLowerCase();

    const password = String(
      req.body.password || ""
    );

    const user = db
      .prepare("SELECT * FROM users WHERE email=?")
      .get(email);

    if (
      !user ||
      !(await bcrypt.compare(
        password,
        user.password_hash
      ))
    ) {
      return fail(
        res,
        401,
        "Email or password is incorrect."
      );
    }

    res.json({
      token: signToken(user),
      user: safeUser(user),
    });
  }
);

// ===============================
// CURRENT USER
// ===============================

app.get("/api/me", auth, (req, res) => {
  res.json({
    user: safeUser(req.user),
  });
});

// ===============================
// ALL PUBLIC COURSES
// ===============================

app.get("/api/courses", (_req, res) => {
  const rows = db
    .prepare(
      `SELECT * FROM courses
       WHERE published=1
       ORDER BY created_at DESC`
    )
    .all();

  res.json({
    courses: rows.map(publicCourse),
  });
});

// ===============================
// MY COURSES
// ===============================

app.get("/api/my-courses", auth, (req, res) => {
  const rows = db
    .prepare(
      `SELECT c.*
       FROM courses c
       JOIN enrollments e ON e.course_id=c.id
       WHERE e.user_id=?
       ORDER BY e.created_at DESC`
    )
    .all(req.user.id);

  res.json({
    courses: rows.map(publicCourse),
  });
});

// ===============================
// CREATE COURSE (ADMIN)
// ===============================

app.post(
  "/api/courses",
  auth,
  adminOnly,
  (req, res) => {
    const title = clean(req.body.title);

    const description = clean(
      req.body.description
    );

    const price = Number(
      req.body.price || 0
    );

    const room = clean(
      req.body.liveRoom
    );

    if (
      title.length < 3 ||
      title.length > 120
    ) {
      return fail(
        res,
        400,
        "Course title must be 3–120 characters."
      );
    }

    if (
      !Number.isFinite(price) ||
      price < 0 ||
      price > 1000000
    ) {
      return fail(
        res,
        400,
        "Enter a valid course price."
      );
    }

    const result = db
      .prepare(
        `INSERT INTO courses
        (title,description,price_paise,live_room)
        VALUES(?,?,?,?)`
      )
      .run(
        title,
        description.slice(0, 4000),
        Math.round(price * 100),
        room.slice(0, 100) || null
      );

    const course = db
      .prepare(
        "SELECT * FROM courses WHERE id=?"
      )
      .get(result.lastInsertRowid);

    res.status(201).json({
      course: publicCourse(course),
    });
  }
);

// ===============================
// DELETE COURSE (ADMIN)
// ===============================

app.delete(
  "/api/courses/:id",
  auth,
  adminOnly,
  (req, res) => {
    const id = Number(req.params.id);

    const course = db
      .prepare(
        "SELECT video_file FROM courses WHERE id=?"
      )
      .get(id);

    if (!course) {
      return fail(res, 404, "Course not found.");
    }

    db.prepare(
      "DELETE FROM courses WHERE id=?"
    ).run(id);

    if (course.video_file) {
      fs.promises
        .unlink(
          path.join(
            UPLOAD_DIR,
            path.basename(course.video_file)
          )
        )
        .catch(() => {});
    }

    res.json({
      ok: true,
      message: "Course deleted.",
    });
  }
);

// ===============================
// VIDEO UPLOAD
// ===============================

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, UPLOAD_DIR);
  },

  filename: (_req, file, cb) => {
    const ext = path.extname(
      file.originalname
    ).toLowerCase();

    cb(
      null,
      `${crypto.randomUUID()}${ext}`
    );
  },
});

const upload = multer({
  storage,

  limits: {
    fileSize: MAX_UPLOAD_MB * 1024 * 1024,
  },

  fileFilter: (_req, file, cb) => {
    const allowed = new Set([
      "video/mp4",
      "video/webm",
      "video/quicktime",
    ]);

    if (!allowed.has(file.mimetype)) {
      return cb(
        new Error(
          "Only MP4, WebM and MOV videos are allowed."
        )
      );
    }

    cb(null, true);
  },
});

// ===============================
// ADMIN VIDEO UPLOAD
// ===============================

app.post(
  "/api/courses/:id/video",
  auth,
  adminOnly,
  (req, res) => {
    upload.single("video")(
      req,
      res,
      (error) => {
        if (error) {
          return fail(
            res,
            error.code === "LIMIT_FILE_SIZE"
              ? 413
              : 400,
            error.message
          );
        }

        if (!req.file) {
          return fail(
            res,
            400,
            "Choose a video file."
          );
        }

        const id = Number(req.params.id);

        const course = db
          .prepare(
            "SELECT video_file FROM courses WHERE id=?"
          )
          .get(id);

        if (!course) {
          fs.unlink(req.file.path, () => {});

          return fail(
            res,
            404,
            "Course not found."
          );
        }

        db.prepare(
          "UPDATE courses SET video_file=? WHERE id=?"
        ).run(req.file.filename, id);

        if (course.video_file) {
          fs.promises
            .unlink(
              path.join(
                UPLOAD_DIR,
                path.basename(course.video_file)
              )
            )
            .catch(() => {});
        }

        res.json({
          ok: true,
          message: "Video uploaded.",
        });
      }
    );
  }
);

// ===============================
// ACCESS COURSE VIDEO
// ===============================

app.get(
  "/api/courses/:id/video",
  auth,
  enrolledOrAdmin,
  (req, res) => {
    const course = db
      .prepare(
        "SELECT video_file FROM courses WHERE id=?"
      )
      .get(Number(req.params.id));

    if (!course?.video_file) {
      return fail(
        res,
        404,
        "No video uploaded for this course."
      );
    }

    const file = path.join(
      UPLOAD_DIR,
      path.basename(course.video_file)
    );

    if (!fs.existsSync(file)) {
      return fail(
        res,
        404,
        "Video file is unavailable on this server."
      );
    }

    res.sendFile(file);
  }
);

// ===============================
// FREE COURSE ENROLLMENT
// PAYMENT NOT REQUIRED
// ===============================

app.post(
  "/api/courses/:id/enroll-free",
  auth,
  (req, res) => {
    const course = db
      .prepare(
        `SELECT * FROM courses
         WHERE id=? AND published=1`
      )
      .get(Number(req.params.id));

    if (!course) {
      return fail(
        res,
        404,
        "Course not found."
      );
    }

    db.prepare(
      `INSERT OR IGNORE INTO enrollments
       (user_id,course_id)
       VALUES(?,?)`
    ).run(req.user.id, course.id);

    res.json({
      ok: true,
      message: "Successfully enrolled.",
    });
  }
);

// ===============================
// LIVEKIT TOKEN
// ===============================

app.post(
  "/api/live/token",
  auth,
  async (req, res) => {
    if (!liveEnabled) {
      return fail(
        res,
        503,
        "Live streaming is not configured yet."
      );
    }

    const room = clean(req.body.room);

    const courseId = Number(
      req.body.courseId
    );

    if (!room || room.length > 100) {
      return fail(
        res,
        400,
        "Invalid live room."
      );
    }

    const course = db
      .prepare(
        "SELECT * FROM courses WHERE id=?"
      )
      .get(courseId);

    if (!course || course.live_room !== room) {
      return fail(
        res,
        404,
        "Live class not found."
      );
    }

    const enrolled = db
      .prepare(
        `SELECT 1 FROM enrollments
         WHERE user_id=? AND course_id=?`
      )
      .get(req.user.id, courseId);

    if (
      req.user.role !== "admin" &&
      !enrolled
    ) {
      return fail(
        res,
        403,
        "Enroll in this course to join the live class."
      );
    }

    try {
      const identity = `user-${req.user.id}`;

      const token = new AccessToken(
        process.env.LIVEKIT_API_KEY,
        process.env.LIVEKIT_API_SECRET,
        {
          identity,
          name: req.user.name,
          ttl: "2h",
        }
      );

      token.addGrant({
        roomJoin: true,
        room,
        canPublish: req.user.role === "admin",
        canSubscribe: true,
      });

      res.json({
        url: process.env.LIVEKIT_URL,
        token: await token.toJwt(),
      });
    } catch (error) {
      console.error(error);

      return fail(
        res,
        500,
        "Could not create live session."
      );
    }
  }
);

// ===============================
// CONTACT FORM
// ===============================

app.post(
  "/api/contact",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 8,
  }),
  (req, res) => {
    const name = clean(req.body.name);

    const email = clean(
      req.body.email
    ).toLowerCase();

    const message = clean(
      req.body.message
    );

    if (
      name.length < 2 ||
      !validEmail(email) ||
      message.length < 10 ||
      message.length > 3000
    ) {
      return fail(
        res,
        400,
        "Please enter a valid name, email and message (10–3000 characters)."
      );
    }

    db.prepare(
      `INSERT INTO contacts
       (name,email,message)
       VALUES(?,?,?)`
    ).run(
      name.slice(0, 80),
      email.slice(0, 180),
      message
    );

    res.status(201).json({
      ok: true,
      message: "Message sent. Thank you!",
    });
  }
);


// ===============================
// ADMIN OVERVIEW
// ===============================

app.get(
  "/api/admin/overview",
  auth,
  adminOnly,
  (_req, res) => {
    const stats = {
      students: db
        .prepare(
          "SELECT COUNT(*) n FROM users WHERE role='student'"
        )
        .get().n,

      courses: db
        .prepare(
          "SELECT COUNT(*) n FROM courses"
        )
        .get().n,

      enrollments: db
        .prepare(
          "SELECT COUNT(*) n FROM enrollments"
        )
        .get().n,

      messages: db
        .prepare(
          "SELECT COUNT(*) n FROM contacts"
        )
        .get().n,
    };

    const messages = db
      .prepare(
        `SELECT
          id,
          name,
          email,
          message,
          created_at AS createdAt
         FROM contacts
         ORDER BY id DESC
         LIMIT 50`
      )
      .all();

    res.json({
      stats,
      messages,
    });
  }
);

// ===============================
// FRONTEND
// ===============================

app.get("/", (_req, res) => {
  res.sendFile(
    path.join(__dirname, "index.html")
  );
});

// ===============================
// 404 HANDLER
// ===============================

app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({
      error: "API endpoint not found."
    });
  }

  res.sendFile(
    path.join(__dirname, "index.html")
  );
});

// ===============================
// ERROR HANDLER
// ===============================

app.use((error, _req, res, _next) => {
  console.error("Server Error:", error);

  if (res.headersSent) return;

  res.status(500).json({
    error: "Unexpected server error."
  });
});

// ===============================
// START SERVER
// ===============================

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log("================================");
  console.log("CreativeNest 2 Started");
  console.log("Port:", PORT);
  console.log("Admin configured:", Boolean(ADMIN_EMAIL));
  console.log("Payments: Disabled");
  console.log("LiveKit:", liveEnabled ? "Enabled" : "Disabled");
  console.log("================================");
});

server.on("error", (error) => {
  console.error("Server startup failed:", error);
  process.exit(1);
});

