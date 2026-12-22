require("dotenv").config();
const readline = require("readline");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");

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
    user_type TEXT NOT NULL CHECK(user_type IN ('Super Admin','Shop Owner','Retail','Public user')),
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = q => new Promise(resolve => rl.question(q, resolve));

(async () => {
  try {
    const firstName = (await ask("Super Admin first name: ")).trim();
    const lastName = (await ask("Last name: ")).trim();
    const mobile = (await ask("10-digit mobile: ")).trim();
    const shopName = (await ask("Shop/Organization name: ")).trim();
    const email = (await ask("Admin email: ")).trim().toLowerCase();
    const password = await ask("Strong password (minimum 12 characters): ");

    if (!firstName || !lastName || !shopName ||
        !/^[0-9]{10}$/.test(mobile) ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        password.length < 12 || password.length > 72) {
      throw new Error("Invalid details. Password must be 12-72 characters.");
    }

    const count = db.prepare("SELECT COUNT(*) AS n FROM users WHERE user_type='Super Admin'").get().n;
    if (count > 0) throw new Error("A Super Admin already exists. Use a separately audited admin-management process.");

    const hash = await bcrypt.hash(password, 12);
    db.prepare(`INSERT INTO users
      (first_name,last_name,mobile,shop_name,email,user_type,password_hash)
      VALUES (?,?,?,?,?,'Super Admin',?)`)
      .run(firstName,lastName,mobile,shopName,email,hash);

    console.log("Super Admin account created. Keep access details private.");
  } catch (err) {
    console.error("Could not create Super Admin:", err.message);
    process.exitCode = 1;
  } finally {
    rl.close();
    db.close();
  }
})();
