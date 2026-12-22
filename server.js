require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const path = require("path");

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is missing. Add it to your hosting environment variables.");
  process.exit(1);
}
const production = process.env.NODE_ENV === "production";
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === "false" ? false : (production ? { rejectUnauthorized: false } : undefined)
});
const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      first_name VARCHAR(80) NOT NULL,
      last_name VARCHAR(80) NOT NULL,
      mobile VARCHAR(10) UNIQUE NOT NULL,
      shop_name VARCHAR(120) NOT NULL,
      email VARCHAR(254) UNIQUE NOT NULL,
      user_type VARCHAR(30) NOT NULL CHECK (user_type IN ('Super Admin','Shop Owner','Retail','Public user')),
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });

app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: production, maxAge: 1000 * 60 * 60 * 8 }
}));

app.use("/api", (req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});
app.get("/api/health", (req, res) => res.json({ ok: true }));
app.post("/api/register", authLimit, async (req, res) => {
  try {
    const { firstName, lastName, mobile, shopName, email, userType, password, confirmPassword } = req.body || {};
    if (!firstName || !lastName || !shopName || !email || !/^[6-9]\d{9}$/.test(String(mobile || ""))) {
      return res.status(400).json({ error: "Please enter valid registration details." });
    }
    if (!["Shop Owner", "Retail", "Public user"].includes(userType)) {
      return res.status(400).json({ error: "This account type cannot be registered publicly." });
    }
    if (typeof password !== "string" || password.length < 12 || password.length > 72 || password !== confirmPassword) {
      return res.status(400).json({ error: "Password must be 12-72 characters and both password fields must match." });
    }
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users(first_name,last_name,mobile,shop_name,email,user_type,password_hash)
       VALUES($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, first_name, last_name, user_type`,
      [String(firstName).trim(), String(lastName).trim(), String(mobile), String(shopName).trim(),
       String(email).trim().toLowerCase(), userType, hash]
    );
    req.session.user = { id: result.rows[0].id, firstName: result.rows[0].first_name,
      lastName: result.rows[0].last_name, userType: result.rows[0].user_type };
    res.status(201).json({ ok: true, user: req.session.user });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Mobile number or email is already registered." });
    console.error("Registration error:", e.message);
    res.status(500).json({ error: "Registration could not be completed." });
  }
});
app.post("/api/login", authLimit, async (req, res) => {
  try {
    const { identifier, password } = req.body || {};
    if (typeof identifier !== "string" || typeof password !== "string") {
      return res.status(400).json({ error: "Enter your email/mobile and password." });
    }
    const result = await pool.query(
      `SELECT id, first_name, last_name, user_type, password_hash
       FROM users WHERE lower(email)=lower($1) OR mobile=$1 LIMIT 1`, [identifier.trim()]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Invalid login details." });
    }
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: "Login could not be completed." });
      req.session.user = { id: user.id, firstName: user.first_name, lastName: user.last_name, userType: user.user_type };
      res.json({ ok: true, user: req.session.user });
    });
  } catch (e) {
    console.error("Login error:", e.message);
    res.status(500).json({ error: "Login could not be completed." });
  }
});
app.get("/api/me", (req, res) => res.json({ user: req.session.user || null }));
app.post("/api/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({
        error: "Logout nahi ho paya."
      });
    }

    res.clearCookie("connect.sid", {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/"
    });

    return res.json({ ok: true });
  });
});
app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

const port = Number(process.env.PORT || 3000);
initDb().then(() => app.listen(port, "0.0.0.0", () => console.log(`Server listening on ${port}`)))
  .catch((e) => { console.error("Database initialization failed:", e.message); process.exit(1); });
