require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";

if (isProduction && !process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET must be set in production.");
}
const sessionSecret = process.env.SESSION_SECRET || "dev-only-change-this-secret";

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

const db = new Database(process.env.DB_FILE || "cyber_cafe.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    mobile TEXT NOT NULL UNIQUE,
    shop_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    user_type TEXT NOT NULL CHECK(user_type IN ('Shop Owner','Staff / Employee','Customer')),
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const SQLiteStore = SQLiteStoreFactory(session);
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: process.env.SESSION_DIR || "." }),
  name: "scc.sid",
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: isProduction,
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Bahut zyada koshish hui. 15 minute baad dobara try karein." }
});
const allowedTypes = new Set(["Shop Owner", "Retail", "Public user"]);
const clean = value => typeof value === "string" ? value.trim() : "";

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Pehle login karein." });
  next();
}
function publicUser(row) {
  return {
    id: row.id, firstName: row.first_name, lastName: row.last_name,
    mobile: row.mobile, shopName: row.shop_name, email: row.email,
    userType: row.user_type
  };
}

app.post("/api/register", authLimiter, async (req, res) => {
  try {
    const firstName = clean(req.body.firstName);
    const lastName = clean(req.body.lastName);
    const mobile = clean(req.body.mobile);
    const shopName = clean(req.body.shopName);
    const email = clean(req.body.email).toLowerCase();
    const userType = clean(req.body.userType);
    const password = typeof req.body.password === "string" ? req.body.password : "";

    if (!firstName || !lastName || !shopName || !/^[0-9]{10}$/.test(mobile) ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !allowedTypes.has(userType) ||
        password.length < 8 || password.length > 72) {
      return res.status(400).json({ error: "Details check karein. Password 8-72 characters ka hona chahiye." });
    }

    const existing = db.prepare("SELECT id FROM users WHERE email = ? OR mobile = ?").get(email, mobile);
    if (existing) return res.status(409).json({ error: "Ye email ya mobile number pehle se registered hai." });

    const passwordHash = await bcrypt.hash(password, 12);
    const result = db.prepare(`
      INSERT INTO users (first_name,last_name,mobile,shop_name,email,user_type,password_hash)
      VALUES (?,?,?,?,?,?,?)
    `).run(firstName, lastName, mobile, shopName, email, userType, passwordHash);

    req.session.userId = Number(result.lastInsertRowid);
    const row = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
    res.status(201).json({ message: "Registration successful.", user: publicUser(row) });
  } catch (err) {
    console.error("Registration error:", err.message);
    res.status(500).json({ error: "Server par dikkat hui. Baad mein try karein." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  try {
    const identifier = clean(req.body.identifier).toLowerCase();
    const password = typeof req.body.password === "string" ? req.body.password : "";
    if (!identifier || !password) return res.status(400).json({ error: "Email/mobile aur password enter karein." });

    const row = db.prepare("SELECT * FROM users WHERE email = ? OR mobile = ?").get(identifier, identifier);
    if (!row || !(await bcrypt.compare(password, row.password_hash))) {
      return res.status(401).json({ error: "Login details sahi nahi hain." });
    }
    req.session.userId = row.id;
    res.json({ message: "Login successful.", user: publicUser(row) });
  } catch (err) {
    console.error("Login error:", err.message);
    res.status(500).json({ error: "Server par dikkat hui. Baad mein try karein." });
  }
});

app.get("/api/me", requireAuth, (req, res) => {
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(req.session.userId);
  if (!row) return req.session.destroy(() => res.status(401).json({ error: "Session expire ho gaya." }));
  res.json({ user: publicUser(row) });
});

app.post("/api/logout", requireAuth, (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Logout nahi ho paya." });
    res.clearCookie("scc.sid", { httpOnly: true, sameSite: "lax", secure: isProduction });
    res.json({ message: "Logout successful." });
  });
});

app.use(express.static("public"));
app.listen(PORT, () => console.log(`Sushil Cyber Cafe Tool running on http://localhost:${PORT}`));
