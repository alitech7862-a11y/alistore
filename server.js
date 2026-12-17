// alistore.pk — server code
// Chalane ke liye:  npm install   phir   npm start
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.VERCEL ? "/tmp/data.json" : path.join(__dirname, "data.json");
const UPLOAD_DIR = process.env.VERCEL ? "/tmp/uploads" : path.join(__dirname, "public", "uploads");

app.use(express.json({ limit: "20mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/uploads", express.static(UPLOAD_DIR));

// ---------- Database (simple JSON file) ----------
function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      fs.copyFileSync(path.join(__dirname, "data.json"), DB_FILE);
    }
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch (e) {
    return JSON.parse(fs.readFileSync(path.join(__dirname, "data.json"), "utf8"));
  }
}
function saveDb(db) {
  try {
    const tmp = DB_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) { console.error("saveDb error", e.message); }
}
let db = loadDb();
db.orders = db.orders || [];
db.sessions = db.sessions || [];
db.admin = db.admin || { salt: null, hash: null };

// ---------- Password / session helpers ----------
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}
function makeSession(res) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  db.sessions = db.sessions.filter((s) => s.expires > Date.now());
  db.sessions.push({ tokenHash, expires: Date.now() + 30 * 24 * 3600 * 1000 });
  saveDb(db);
  res.setHeader("Set-Cookie",
    `awd_admin=${token}; HttpOnly; Path=/; Max-Age=${30 * 24 * 3600}; SameSite=Lax`);
}
function isAdmin(req) {
  const cookie = req.headers.cookie || "";
  const m = cookie.match(/awd_admin=([a-f0-9]+)/);
  if (!m) return false;
  const tokenHash = crypto.createHash("sha256").update(m[1]).digest("hex");
  return db.sessions.some((s) => s.tokenHash === tokenHash && s.expires > Date.now());
}
function requireAdmin(req, res, next) {
  if (!isAdmin(req)) return res.status(401).json({ error: "Login karo pehle." });
  next();
}
const clean = (v, max = 500) => String(v ?? "").trim().slice(0, max);

// ---------- Public API ----------
app.get("/api/site", (req, res) => {
  res.json({
    settings: db.settings,
    types: db.types.filter((t) => t.isActive !== false),
    passwordSet: Boolean(db.admin.hash),
  });
});

// Order place karo — order server par save hota hai
app.post("/api/orders", (req, res) => {
  const name = clean(req.body.name, 80);
  const whatsapp = clean(req.body.whatsapp, 30);
  const typeName = clean(req.body.typeName, 120);
  const details = clean(req.body.details, 1000);
  if (!name || whatsapp.replace(/\D/g, "").length < 10 || !typeName) {
    return res.status(400).json({ error: "Naam aur sahi WhatsApp number likho." });
  }
  const type = db.types.find((t) => t.name === typeName);
  const order = {
    id: Date.now(),
    code: "ALS-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
    name, whatsapp, typeName,
    priceText: type ? type.priceText : "",
    details, status: "new", createdAt: new Date().toISOString(),
  };
  db.orders.unshift(order);
  saveDb(db);
  res.json({ ok: true, order });
});

// ---------- Admin login ----------
// Pehli dafa: jo password likhoge wahi admin password ban jayega.
app.post("/api/admin/login", (req, res) => {
  const password = String(req.body.password || "");
  if (password.length < 4) {
    return res.status(400).json({ error: "Password kam se kam 4 harf ka rakho." });
  }
  if (!db.admin.hash) {
    db.admin.salt = crypto.randomBytes(16).toString("hex");
    db.admin.hash = hashPassword(password, db.admin.salt);
    saveDb(db);
    makeSession(res);
    return res.json({ ok: true, firstTime: true });
  }
  const attempt = hashPassword(password, db.admin.salt);
  const ok = crypto.timingSafeEqual(
    Buffer.from(attempt, "hex"), Buffer.from(db.admin.hash, "hex"));
  if (!ok) return res.status(401).json({ error: "Password ghalat hai." });
  makeSession(res);
  res.json({ ok: true });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  res.setHeader("Set-Cookie", "awd_admin=; HttpOnly; Path=/; Max-Age=0");
  res.json({ ok: true });
});

// ---------- Admin API ----------
app.get("/api/admin/data", requireAdmin, (req, res) => {
  res.json({ settings: db.settings, types: db.types, orders: db.orders });
});

// "Save Karo" button — settings + types sab ek saath save
app.put("/api/admin/site", requireAdmin, (req, res) => {
  const s = req.body.settings || {};
  db.settings = {
    studioName: clean(s.studioName, 80) || "alistore.pk",
    whatsappNumber: clean(s.whatsappNumber, 30),
    heroKicker: clean(s.heroKicker, 120),
    heroTitle: clean(s.heroTitle, 200),
    heroSubtitle: clean(s.heroSubtitle, 500),
    typesHeading: clean(s.typesHeading, 120),
    footerText: clean(s.footerText, 300),
    heroImageUrl: clean(s.heroImageUrl, 500),
  };
  if (Array.isArray(req.body.types)) {
    db.types = req.body.types.slice(0, 50).map((t, i) => ({
      id: t.id || Date.now() + i,
      name: clean(t.name, 120),
      priceText: clean(t.priceText, 80),
      includes: clean(t.includes, 1000),
      imageUrl: clean(t.imageUrl, 500),
      videoUrl: clean(t.videoUrl, 500),
      isActive: t.isActive !== false,
    })).filter((t) => t.name);
  }
  saveDb(db);
  res.json({ ok: true });
});

app.patch("/api/admin/orders/:id", requireAdmin, (req, res) => {
  const order = db.orders.find((o) => o.id === Number(req.params.id));
  if (!order) return res.status(404).json({ error: "Order nahi mila." });
  if (["new", "in_progress", "delivered"].includes(req.body.status)) {
    order.status = req.body.status;
  }
  saveDb(db);
  res.json({ ok: true });
});

app.delete("/api/admin/orders/:id", requireAdmin, (req, res) => {
  db.orders = db.orders.filter((o) => o.id !== Number(req.params.id));
  saveDb(db);
  res.json({ ok: true });
});

// Picture / video upload (admin) — file public/uploads mein save hoti hai
app.post("/api/admin/upload", requireAdmin, (req, res) => {
  const { fileName, dataUrl } = req.body || {};
  const m = String(dataUrl || "").match(/^data:([\w/+.-]+);base64,(.+)$/);
  if (!m) return res.status(400).json({ error: "File sahi nahi hai." });
  const ext = (path.extname(String(fileName || "")).toLowerCase() || ".bin")
    .replace(/[^.a-z0-9]/g, "");
  if (![".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".webm"].includes(ext)) {
    return res.status(400).json({ error: "Sirf picture ya mp4/webm video lagao." });
  }
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  const name = Date.now() + "-" + crypto.randomBytes(3).toString("hex") + ext;
  fs.writeFileSync(path.join(UPLOAD_DIR, name), Buffer.from(m[2], "base64"));
  res.json({ ok: true, url: "/uploads/" + name });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`alistore.pk chal raha hai: http://localhost:${PORT}`);
  });
}
module.exports = app;
