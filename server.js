import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const E = process.env;
const ADMIN = (E.ADMIN_EMAIL || "nzaralrbyy47@gmail.com").toLowerCase();
const PAY_NUMBER = E.PAY_NUMBER || "0912311694";
// الخطط والأسعار (بالدينار الليبي). عدّل الأرقام هنا بسهولة.
const PLANS = {
  pro_m:  { tier: "pro",  price: 35,  days: 30,  name: "Pro شهري" },
  pro_y:  { tier: "pro",  price: 120, days: 365, name: "Pro سنوي" },
  plus_m: { tier: "plus", price: 60,  days: 30,  name: "Pro Plus شهري" },
  plus_y: { tier: "plus", price: 200, days: 365, name: "Pro Plus سنوي" }
};
// chat = أقصى عدد رسائلك في الدردشة الواحدة، zips = مرات توليد مشروع ZIP، daily = رسائل في اليوم
// (المجاني: 4 مرات ZIP فقط بالمجموع. المدفوع: بالشهر)
const TIERS = {
  free: { name: "مجاني",    chat: 30,  zips: 4,   images: 5,   daily: 60 },
  pro:  { name: "Pro",      chat: 100, zips: 30,  images: 60,  daily: 300 },
  plus: { name: "Pro Plus", chat: 300, zips: 100, images: 200, daily: 1000 }
};
const ZIPSYS = "\n\nالمستخدم يبي مشروع كامل للتحميل كملف ZIP. اكتب كل ملف في كتلة تبدأ بـ ```file:المسار/الاسم (مثال: ```file:src/app.js) ثم المحتوى الكامل للملف وتنتهي بـ ```. استعمل مسارات نسبية فقط، وزيد ملف README.txt. اكتب شرح قصير قبل الملفات وما تحط الملفات داخل كتل ثانية.";
const SECRET = E.SECRET || crypto.randomBytes(32).toString("hex");
const SYS = "إنت «AI ليبيا»، مساعد ذكي. جاوب بنفس لغة المستخدم؛ إذا كتب بالليبي جاوبه بلهجة ليبية بسيطة ومحترمة، وإذا كتب فصحى أو إنجليزي جاوبه بيها. للأكواد استعمل كتل ``` مع اسم اللغة. وإذا طلب صورة أو رسم أو شعار، ارسمه كـ SVG كامل داخل كتلة ```svg (مع viewBox وألوان جميلة) وزيد جملة قصيرة تشرحه. كون مختصر ومفيد.";

// ---- تخزين بسيط في ملف JSON ----
const DIR = E.DATA_DIR || "./data";
fs.mkdirSync(DIR + "/proofs", { recursive: true });
const F = DIR + "/db.json";
const db = fs.existsSync(F) ? JSON.parse(fs.readFileSync(F, "utf8")) : { users: {}, reqs: [] };
const save = () => { fs.writeFileSync(F + ".tmp", JSON.stringify(db)); fs.renameSync(F + ".tmp", F); };

const IMGSYS = "\n\nالمستخدم يبي تصميم صورة. ارسمها كـ SVG واحد كامل في كتلة ```svg، مع viewBox مناسب (مثلاً 0 0 1024 1024)، وتصميم احترافي: تدرجات لونية، أشكال واضحة، وتكوين متوازن. ممنوع أي سكربت أو صور خارجية أو خطوط خارجية (استعمل font-family: sans-serif فقط). النص العربي حطه مع direction ومحاذاة صحيحة. زيد سطر واحد يشرح التصميم.";

// ---- تسجيل الدخول ----
const hash = (p, s) => crypto.scryptSync(p, s, 32).toString("hex");
const mac = b => crypto.createHmac("sha256", SECRET).update(b).digest("base64url");
const sign = e => { const b = Buffer.from(JSON.stringify({ e, x: Date.now() + 30 * 864e5 })).toString("base64url"); return b + "." + mac(b); };
const verify = t => {
  try {
    const [b, s] = t.split(".");
    if (!crypto.timingSafeEqual(Buffer.from(s), Buffer.from(mac(b)))) return null;
    const p = JSON.parse(Buffer.from(b, "base64url"));
    return p.x > Date.now() ? p.e : null;
  } catch { return null; }
};
const hits = new Map();
const limited = (k, n) => { const now = Date.now(); const a = (hits.get(k) || []).filter(t => now - t < 60000); a.push(now); hits.set(k, a); return a.length > n; };
const today = () => new Date().toISOString().slice(0, 10);
const tierOf = u => (u.exp || 0) > Date.now() ? (u.tier || "pro") : "free";
function quota(req) {
  const u = req.user, t = req.admin ? "plus" : tierOf(u);
  const T = req.admin ? { chat: 1e9, zips: 1e9, images: 1e9, daily: 1e9 } : TIERS[t];
  const k = t === "free" ? "life" : new Date().toISOString().slice(0, 7);
  return { t, T, k, dUsed: u.used && u.used.d === today() ? u.used.n : 0, zUsed: u.zip && u.zip.k === k ? u.zip.n : 0, iUsed: u.img && u.img.k === k ? u.img.n : 0 };
}

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "6mb" }));
app.use(express.static("public"));
app.use((req, res, next) => {
  res.set("Access-Control-Allow-Origin", "*");
  res.set("Access-Control-Allow-Headers", "content-type,authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const auth = (req, res, next) => {
  const e = verify((req.headers.authorization || "").slice(7));
  const fail = () => res.status(401).json({ error: "سجّل دخولك" });
  if (!e) return fail();
  req.email = e; req.admin = e === ADMIN;
  req.user = db.users[e] || (req.admin ? {} : null);
  if (!req.user) return fail();
  next();
};
const adm = (req, res, next) => req.admin ? next() : res.status(403).json({ error: "للمالك فقط" });

app.post("/api/register", (req, res) => {
  if (limited("r" + req.ip, 10)) return res.status(429).json({ error: "محاولات كثيرة" });
  const email = String(req.body.email || "").trim().toLowerCase(), pw = String(req.body.password || "");
  if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 6) return res.status(400).json({ error: "بريد غير صحيح أو كلمة السر أقل من 6 أحرف" });
  if (email === ADMIN || db.users[email]) return res.status(400).json({ error: "البريد مستخدم" });
  const salt = crypto.randomBytes(16).toString("hex");
  db.users[email] = { salt, h: hash(pw, salt), exp: 0, used: { d: "", n: 0 } };
  save(); res.json({ token: sign(email) });
});

app.post("/api/login", (req, res) => {
  if (limited("l" + req.ip, 10)) return res.status(429).json({ error: "محاولات كثيرة، استنى دقيقة" });
  const email = String(req.body.email || "").trim().toLowerCase(), pw = String(req.body.password || "");
  let ok = false;
  if (email === ADMIN) ok = !!E.ADMIN_PASSWORD && pw === E.ADMIN_PASSWORD;
  else { const u = db.users[email]; ok = !!u && hash(pw, u.salt) === u.h; }
  if (!ok) return res.status(400).json({ error: "بيانات الدخول غلط" });
  res.json({ token: sign(email) });
});

app.get("/api/me", auth, (req, res) => {
  const Q = quota(req), u = req.user;
  res.json({
    email: req.email, admin: req.admin, tier: Q.t, exp: u.exp || 0, sub: req.admin || Q.t !== "free",
    chatCap: Q.T.chat, dailyLeft: Math.max(0, Q.T.daily - Q.dUsed), zipLeft: Math.max(0, Q.T.zips - Q.zUsed), imgLeft: Math.max(0, Q.T.images - Q.iUsed),
    tiers: TIERS, plans: PLANS, payNumber: PAY_NUMBER,
    pending: db.reqs.some(r => r.email === req.email && r.status === "pending")
  });
});

async function claude(body) {
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": E.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01" },
    body: JSON.stringify({ model: E.MODEL || "claude-sonnet-5-5", max_tokens: 4000, ...body })
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error?.message || "خطأ من الـ API");
  return d.content.filter(c => c.type === "text").map(c => c.text).join("");
}

// ---- الدردشة ----
app.post("/api/chat", auth, async (req, res) => {
  if (limited("c" + req.email, 20)) return res.status(429).json({ error: "رسائل كثيرة، استنى شوية" });
  const u = req.user, Q = quota(req), zip = !!req.body.zip, img = !zip && !!req.body.image;
  const all = Array.isArray(req.body.messages) ? req.body.messages : [];
  if (all.filter(m => m.role !== "assistant").length > Q.T.chat) return res.status(409).json({ error: "انتهت الدردشة" });
  if (Q.dUsed >= Q.T.daily) return res.status(402).json({ error: "وصلت حد رسايلك لليوم. رقّي اشتراكك أو ارجع بكرة." });
  if (zip && Q.zUsed >= Q.T.zips) return res.status(402).json({ error: "خلصت مرات تحميل ZIP." + (Q.t === "free" ? " اشترك للمزيد." : "") });
  if (img && Q.iUsed >= Q.T.images) return res.status(402).json({ error: "خلصت مرات تصميم الصور." + (Q.t === "free" ? " اشترك للمزيد." : "") });
  const messages = all.slice(-20).map(m => ({
    role: m.role === "assistant" ? "assistant" : "user", content: String(m.content).slice(0, 8000)
  }));
  try {
    const text = await claude({ system: SYS + (zip ? ZIPSYS : "") + (img ? IMGSYS : ""), max_tokens: zip ? 8000 : img ? 6000 : 4000, messages });
    u.used = { d: today(), n: Q.dUsed + 1 };
    const hasFiles = zip && /```file:/.test(text);
    if (hasFiles) u.zip = { k: Q.k, n: Q.zUsed + 1 };
    if (img && /```svg[\s\S]*?```/.test(text)) u.img = { k: Q.k, n: Q.iUsed + 1 };
    if (!req.admin) save();
    res.json({ text });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---- الاشتراك: طلب دفع عبر مدار ----
function grant(r) {
  const u = db.users[r.email], p = PLANS[r.plan];
  u.exp = Math.max(u.exp || 0, Date.now()) + p.days * 864e5;
  u.tier = p.tier; r.status = "approved";
}
app.post("/api/pay", auth, async (req, res) => {
  const plan = PLANS[req.body.plan];
  if (!plan || req.admin) return res.status(400).json({ error: "خطة غير صحيحة" });
  const ref = String(req.body.ref || "").trim().slice(0, 60), img = String(req.body.image || "");
  if (!ref && !img) return res.status(400).json({ error: "اكتب رقم العملية أو ارفع صورة الإيصال" });
  if (db.reqs.some(r => r.email === req.email && r.status === "pending")) return res.status(400).json({ error: "عندك طلب قيد المراجعة" });
  const id = crypto.randomUUID();
  const m = img.match(/^data:(image\/(?:jpeg|png|webp));base64,(.+)$/);
  let ai = null;
  if (m && m[2].length < 4e6) {
    fs.writeFileSync(`${DIR}/proofs/${id}`, Buffer.from(m[2], "base64"));
    try {
      const t = await claude({
        max_tokens: 300,
        messages: [{ role: "user", content: [
          { type: "image", source: { type: "base64", media_type: m[1], data: m[2] } },
          { type: "text", text: 'هذه صورة إيصال تحويل رصيد مدار. أرجع JSON فقط بدون شرح: {"amount":رقم أو null,"receiver":"رقم المستلم أو null","reference":"رقم العملية أو null","is_receipt":true أو false}' }
        ] }]
      });
      ai = JSON.parse(t.replace(/```json|```/g, "").trim());
    } catch { ai = null; }
  }
  const checks = {
    amount: !!ai && Number(ai.amount) === plan.price,
    receiver: !!ai && String(ai.receiver || "").replace(/\D/g, "").endsWith(PAY_NUMBER.slice(-7)),
    dup: db.reqs.some(r => r.status !== "rejected" && ((ref && r.ref === ref) || (ai?.reference && r.aiRef === ai.reference)))
  };
  const r = { id, email: req.email, plan: req.body.plan, ref, aiRef: ai?.reference || null, hasImg: !!m, ai, checks, status: "pending", at: Date.now() };
  db.reqs.push(r);
  if (E.AUTO_APPROVE === "true" && ai?.is_receipt && checks.amount && checks.receiver && !checks.dup) grant(r);
  save(); res.json({ ok: true, status: r.status });
});

// ---- لوحة المالك ----
app.get("/api/admin/requests", auth, adm, (req, res) => res.json(db.reqs.filter(r => r.status === "pending")));
app.post("/api/admin/decide", auth, adm, (req, res) => {
  const r = db.reqs.find(x => x.id === req.body.id && x.status === "pending");
  if (!r) return res.status(404).json({ error: "الطلب غير موجود" });
  if (req.body.approve) grant(r); else r.status = "rejected";
  save(); res.json({ ok: true });
});
app.get("/api/admin/proof/:id", auth, adm, (req, res) => {
  const f = path.resolve(DIR, "proofs", path.basename(req.params.id));
  fs.existsSync(f) ? res.type("image/jpeg").sendFile(f) : res.sendStatus(404);
});

app.listen(E.PORT || 3000, () => console.log("AI Libya running"));
