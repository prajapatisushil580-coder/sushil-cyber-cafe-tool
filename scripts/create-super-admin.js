require("dotenv").config();
const readline = require("readline");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL is missing."); process.exit(1); }
const pool = new Pool({ connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === "false" ? false : (process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined) });
const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise(resolve => rl.question(q, resolve));
(async () => {
 try {
  const firstName=(await ask("Super Admin first name: ")).trim();
  const lastName=(await ask("Super Admin last name: ")).trim();
  const mobile=(await ask("10-digit mobile: ")).trim();
  const shopName=(await ask("Organization name: ")).trim();
  const email=(await ask("Admin email: ")).trim().toLowerCase();
  const password=await ask("Strong password (12-72 characters): ");
  if(!firstName||!lastName||!/^[6-9]\d{9}$/.test(mobile)||!shopName||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<12||password.length>72)
    throw new Error("Invalid details. Check mobile, email, and password length.");
  const count=await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE user_type='Super Admin'");
  if(count.rows[0].n>0) throw new Error("A Super Admin already exists.");
  const hash=await bcrypt.hash(password,12);
  await pool.query(`INSERT INTO users(first_name,last_name,mobile,shop_name,email,user_type,password_hash)
    VALUES($1,$2,$3,$4,$5,'Super Admin',$6)`,[firstName,lastName,mobile,shopName,email,hash]);
  console.log("Super Admin created. Keep credentials private.");
 } catch(e) { console.error("Could not create Super Admin:",e.message); process.exitCode=1; }
 finally { rl.close(); await pool.end(); }
})();
