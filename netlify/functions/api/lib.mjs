// Bangalore Rush account API. Storage is injected (Netlify Blobs in production).
import { randomBytes, scrypt as _scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(_scrypt);
export const BIKE_IDS = ["std","electric","high","loud"];
export const BAG_IDS = ["swiggy","blinkit","bigbasket","zepto","amazon"];
export const SKIN_IDS = ["red","blue","green","black","pink","lime","cyan","violet","gold","chrome","rainbow"];
const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;
const MIN = 60000, DAY = 86400000;
const SESSION_MS = 60 * DAY;

const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const int = (v, lo, hi) => { v = Math.floor(Number(v)); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : lo; };

export function cleanSave(s) {
  s = s && typeof s === "object" ? s : {};
  const up = s.up && typeof s.up === "object" ? s.up : {};
  const owned = ["red"];
  if (Array.isArray(s.owned)) for (const id of s.owned) if (SKIN_IDS.includes(id) && !owned.includes(id)) owned.push(id);
  const bikes = ["std"];
  if (Array.isArray(s.bikes)) for (const id of s.bikes) if (BIKE_IDS.includes(id) && !bikes.includes(id)) bikes.push(id);
  const bags = ["swiggy"];
  if (Array.isArray(s.bags)) for (const id of s.bags) if (BAG_IDS.includes(id) && !bags.includes(id)) bags.push(id);
  return {
    beli: int(s.beli, 0, 1e9),
    owned,
    skin: owned.includes(s.skin) ? s.skin : "red",
    bikes,
    bike: bikes.includes(s.bike) ? s.bike : "std",
    bags,
    bag: bags.includes(s.bag) ? s.bag : "swiggy",
    up: { cd: int(up.cd, 0, 3), rng: int(up.rng, 0, 3), pot: int(up.pot, 0, 3) },
    best: int(s.best, 0, 1e9),
  };
}

async function hashPw(pw, saltHex) {
  return (await scrypt(pw, Buffer.from(saltHex, "hex"), 32)).toString("hex");
}
function same(a, b) {
  const x = Buffer.from(a, "hex"), y = Buffer.from(b, "hex");
  return x.length === y.length && timingSafeEqual(x, y);
}

export function makeHandler(getStore) {
  return async (req, context = {}) => {
    const url = new URL(req.url);
    const route = url.pathname.replace(/^\/api/, "").replace(/\/+$/, "") || "/";
    const method = req.method;
    if (route === "/ping") return json({ ok: true });

    const users = getStore({ name: "users", consistency: "strong" });
    const sessions = getStore({ name: "sessions", consistency: "strong" });
    const rl = getStore({ name: "ratelimit", consistency: "strong" });
    const ip = String(context.ip || req.headers.get("x-nf-client-connection-ip") || "x").slice(0, 64);

    const blocked = async (key, max, win) => {
      const r = await rl.get(key, { type: "json" });
      return !!r && Date.now() - r.t < win && r.n >= max;
    };
    const bump = async (key, win) => {
      const r = await rl.get(key, { type: "json" });
      const fresh = r && Date.now() - r.t < win;
      await rl.setJSON(key, { n: fresh ? r.n + 1 : 1, t: fresh ? r.t : Date.now() });
    };
    const readBody = async () => {
      if (Number(req.headers.get("content-length") || 0) > 20000) return null;
      try { const b = await req.json(); return b && typeof b === "object" ? b : null; } catch { return null; }
    };
    const newSession = async (key) => {
      const token = randomBytes(32).toString("hex");
      await sessions.setJSON(token, { u: key, exp: Date.now() + SESSION_MS });
      return token;
    };
    const authed = async () => {
      const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.get("authorization") || "");
      if (!m) return null;
      const s = await sessions.get(m[1], { type: "json" });
      if (!s || s.exp < Date.now()) return null;
      return { token: m[1], key: s.u };
    };

    try {
      if (route === "/signup" && method === "POST") {
        const b = await readBody();
        if (!b) return json({ error: "Bad request" }, 400);
        const name = String(b.username || "").trim(), pw = String(b.password || "");
        if (!NAME_RE.test(name)) return json({ error: "Username: 3-16 letters, numbers or _" }, 400);
        if (pw.length < 6 || pw.length > 64) return json({ error: "Password must be 6 to 64 characters" }, 400);
        if (await blocked("su:" + ip, 20, 60 * MIN)) return json({ error: "Too many sign-ups from this network. Try later." }, 429);
        await bump("su:" + ip, 60 * MIN);
        const key = name.toLowerCase();
        if (await users.get("u:" + key, { type: "json" })) return json({ error: "That username is taken" }, 409);
        const salt = randomBytes(16).toString("hex");
        const rec = { name, salt, hash: await hashPw(pw, salt), created: Date.now(), save: cleanSave(b.save) };
        await users.setJSON("u:" + key, rec);
        const back = await users.get("u:" + key, { type: "json" });
        if (!back || back.salt !== salt) return json({ error: "That username is taken" }, 409);
        return json({ token: await newSession(key), name, save: rec.save });
      }

      if (route === "/login" && method === "POST") {
        const b = await readBody();
        if (!b) return json({ error: "Bad request" }, 400);
        const name = String(b.username || "").trim(), pw = String(b.password || "");
        const key = name.toLowerCase();
        const bad = () => json({ error: "Wrong username or password" }, 401);
        if (!NAME_RE.test(name) || !pw || pw.length > 64) return bad();
        if ((await blocked("lu:" + key, 10, 15 * MIN)) || (await blocked("li:" + ip, 40, 15 * MIN)))
          return json({ error: "Too many attempts. Try again in a few minutes." }, 429);
        const rec = await users.get("u:" + key, { type: "json" });
        const ok = rec && same(await hashPw(pw, rec.salt), rec.hash);
        if (!ok) { await bump("lu:" + key, 15 * MIN); await bump("li:" + ip, 15 * MIN); return bad(); }
        return json({ token: await newSession(key), name: rec.name, save: cleanSave(rec.save) });
      }

      if (route === "/save" && (method === "GET" || method === "PUT")) {
        const a = await authed();
        if (!a) return json({ error: "Not signed in" }, 401);
        const rec = await users.get("u:" + a.key, { type: "json" });
        if (!rec) return json({ error: "Not signed in" }, 401);
        if (method === "GET") return json({ name: rec.name, save: cleanSave(rec.save) });
        const b = await readBody();
        if (!b) return json({ error: "Bad request" }, 400);
        rec.save = cleanSave(b.save);
        rec.updated = Date.now();
        await users.setJSON("u:" + a.key, rec);
        return json({ ok: true });
      }

      if (route === "/logout" && method === "POST") {
        const a = await authed();
        if (a) await sessions.delete(a.token);
        return json({ ok: true });
      }

      return json({ error: "Not found" }, 404);
    } catch (e) {
      console.error("api error", e && e.message);
      return json({ error: "Server error" }, 500);
    }
  };
}
