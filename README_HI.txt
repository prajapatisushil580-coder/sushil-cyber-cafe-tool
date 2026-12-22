SUSHIL CYBER CAFE TOOL — BACKEND STARTER

Is package mein:
- Registration aur login API
- SQLite database (users table)
- Password bcrypt hash ke roop mein save hota hai, plain text mein nahi
- Login session cookie (HttpOnly, SameSite)
- Basic login/register rate limiting
- Mobile-friendly purple frontend

LOCAL COMPUTER PAR RUN:
1. Node.js 20 ya newer install karein.
2. Is folder ko terminal mein open karein.
3. npm install
4. .env.example ko copy karke .env banayein.
5. .env ke SESSION_SECRET ko ek lambi random secret value se replace karein.
6. npm start
7. Browser mein http://localhost:3000 kholein.

DATABASE:
First run par cyber_cafe.sqlite aur sessions.sqlite files create hongi.
In files ko public website folder mein upload/share na karein.
Regular secure backup rakhein.

IMPORTANT DEPLOYMENT:
- Internet par live karne se pehle HTTPS-enabled hosting use karein.
- Production mein NODE_ENV=production aur strong unique SESSION_SECRET set karein.
- Persistent disk/volume zaroori hai, warna SQLite data deployment ke baad mit sakta hai.
- Server logs mein passwords ya form data print na karein.
- Aadhaar/ID scans, OTP, bank details ya customer documents is starter database mein store NA karein.
- Public launch se pehle CSRF protection, email/mobile verification, account recovery,
  admin/staff permissions, privacy notice, consent, backups aur security review add karein.
- User Type dropdown abhi sirf account profile value hai; isse admin privileges nahi milte.
- Yeh starter production security audit ka replacement nahi hai.

Yeh backend source code hai; ise hosting par deploy kiye bina internet par kaam nahi karega.

USER TYPES: Super Admin, Shop Owner, Retail, Public user.
Note: Is starter mein user type registration ke waqt profile label hota hai. Super Admin privilege automatic nahi milta; production deployment mein trusted admin provisioning aur role-based authorization implement karna zaroori hai.


SUPER ADMIN ACCOUNT — IMPORTANT SECURITY UPDATE
- Public Registration Form mein Super Admin option nahi hai.
- Public registration API bhi Super Admin role ko reject karti hai.
- Pehla Super Admin sirf trusted server terminal se banaya ja sakta hai:
    npm run create-super-admin
- Script first/last name, mobile, shop, email aur password terminal par poochti hai.
- Strong, unique password use karein; kisi ke saath share na karein.
- Is starter mein sirf ek Super Admin create karne ka bootstrap guard hai.
- User type ka naam akela permission system nahi hai. Production launch se pehle har protected
  admin/shop route par server-side role authorization, CSRF protection, verification,
  recovery flow aur security review zaroori hai.
- Admin creation script ko public website ya browser se kabhi expose na karein.
