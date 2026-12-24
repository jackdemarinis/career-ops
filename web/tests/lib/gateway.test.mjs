import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { signInLink } from "../../gateway/claude-login.mjs";
import { hashPassword, verifyPassword } from "../../gateway/passwords.mjs";
import { createGateway, safeNext, splitCookies } from "../../gateway/server.mjs";
import { Store } from "../../gateway/store.mjs";
import { Throttle } from "../../gateway/throttle.mjs";

const PUBLIC = "https://jobs.example.com";
const PASSWORD = "correct-horse-battery";
let dir, store, server, base, users, upstreams;

const listen = (s) => new Promise((resolve) => s.listen(0, "127.0.0.1", () => resolve(s.address().port)));

/** fetch() refuses to set Host and Origin freely, so speak HTTP directly. */
function call(pathname, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(base);
    const req = http.request({ host: url.hostname, port: url.port, path: pathname, method, headers: { ...(method === "GET" ? {} : { origin: base }), ...headers } }, (res) => {
      let text = "";
      res.on("data", (d) => { text += d; }).on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end(body);
  });
}
const post = (pathname, fields, headers = {}) => call(pathname, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(fields).toString() });
async function signIn(email, password = PASSWORD, headers = {}) {
  const res = await post("/_account/login", { email, password }, headers);
  return { res, cookie: res.headers["set-cookie"]?.[0].split(";")[0] };
}

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "gateway-test-"));
  store = new Store(dir);
  const hash = await hashPassword(PASSWORD);
  users = { ann: store.addUser({ email: "Ann@example.com", hash, role: "admin" }), bob: store.addUser({ email: "bob@example.com", hash, role: "member" }) };
  upstreams = [];
  for (const [name, user] of Object.entries(users)) {
    const upstream = http.createServer((req, res) => {
      let body = "";
      req.on("data", (d) => { body += d; }).on("end", () => {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "public, max-age=999", "set-cookie": ["pref=1", "__Host-career_ops_session=evil"] });
        res.end(JSON.stringify({ name, url: req.url, headers: req.headers, body }));
      });
    });
    const port = await listen(upstream);
    store.update((s) => { s.users.find((u) => u.id === user.id).port = port; });
    upstreams.push(upstream);
  }
  const instances = { start() {}, async stop() {}, async restart() {}, async up() { return true; }, prepare() {}, startAll() {} };
  const claude = { async status() { return { connected: false, email: null }; }, link() { return null; }, async begin() {}, async finish() {}, async disconnect() {}, cancel() {} };
  server = createGateway({ store, instances, claude, publicOrigin: PUBLIC });
  base = `http://localhost:${await listen(server)}`;
});
after(() => {
  for (const s of [server, ...upstreams]) { s.closeAllConnections(); s.close(); }
  fs.rmSync(dir, { recursive: true, force: true });
});

test("nothing reaches a dashboard without a session", async () => {
  const html = await call("/cv?x=1", { headers: { accept: "text/html" } });
  assert.equal(html.status, 303);
  assert.equal(html.headers.location, "/_account/login?next=%2Fcv%3Fx%3D1");
  for (const cookie of [undefined, "__Host-career_ops_session=guess"]) {
    assert.equal((await call("/api/cv", { headers: cookie ? { cookie } : {} })).status, 401);
    assert.equal((await call("/_next/static/a.js", { headers: cookie ? { cookie } : {} })).status, 401);
  }
});

test("each person reaches only their own dashboard, also at the same time", async () => {
  const [a, b] = await Promise.all([signIn("ann@example.com"), signIn("BOB@example.com")]);
  const replies = await Promise.all(Array.from({ length: 40 }, (_, i) => call(`/api/x?${i}`, { headers: { cookie: (i % 2 ? a : b).cookie } })));
  replies.forEach((r, i) => {
    const seen = JSON.parse(r.text);
    assert.equal(seen.name, i % 2 ? "ann" : "bob");
    assert.equal(seen.url, `/api/x?${i}`);
  });
});

test("the dashboard never sees the session, and its replies are never cacheable", async () => {
  const { cookie, res } = await signIn("ann@example.com");
  assert.match(res.headers["set-cookie"][0], /; Secure; HttpOnly; SameSite=Lax/);
  const reply = await call("/output/cv.pdf", { method: "POST", body: "hello", headers: { cookie: `theme=dark; ${cookie}`, "x-forwarded-for": "1.2.3.4", "cf-ray": "x" } });
  const seen = JSON.parse(reply.text);
  assert.equal(seen.body, "hello");
  assert.equal(seen.headers.cookie, "theme=dark");
  assert.match(seen.headers.host, /^127\.0\.0\.1:/);
  assert.equal(seen.headers.origin, `http://${seen.headers.host}`);
  assert.equal(seen.headers["x-forwarded-for"], undefined);
  assert.equal(reply.headers["cache-control"], "private, no-store");
  assert.deepEqual(reply.headers["set-cookie"], ["pref=1"]);
});

test("cross-site writes and unknown hosts are refused", async () => {
  const { cookie } = await signIn("ann@example.com");
  for (const origin of ["https://evil.example", "null", ""]) {
    assert.equal((await call("/api/x", { method: "POST", headers: { cookie, origin } })).status, 403);
  }
  assert.equal((await call("/", { headers: { cookie, host: "evil.example" } })).status, 421);
  const viaTunnel = await call("/api/x", { method: "POST", headers: { cookie, host: "jobs.example.com", origin: PUBLIC } });
  assert.equal(viaTunnel.status, 200);
});

test("only an admin who re-enters their password can manage accounts", async () => {
  const bob = await signIn("bob@example.com");
  assert.equal((await call("/_account/admin", { headers: { cookie: bob.cookie } })).status, 404);
  assert.equal((await post("/_account/admin/user", { id: users.ann.id, action: "disable", confirm: PASSWORD }, { cookie: bob.cookie })).status, 404);

  const ann = await signIn("ann@example.com");
  const headers = { cookie: ann.cookie };
  assert.equal((await post("/_account/admin/user", { id: users.bob.id, action: "disable", confirm: "wrong" }, headers)).status, 400);
  assert.equal(store.user(users.bob.id).disabled, false);
  assert.equal((await post("/_account/admin/user", { id: users.ann.id, action: "delete", confirm: PASSWORD }, headers)).status, 400);

  assert.equal((await post("/_account/admin/user", { id: users.bob.id, action: "disable", confirm: PASSWORD }, headers)).status, 200);
  assert.equal((await call("/api/x", { headers: { cookie: bob.cookie } })).status, 401);
  assert.equal((await signIn("bob@example.com")).res.status, 401);
  await post("/_account/admin/user", { id: users.bob.id, action: "enable", confirm: PASSWORD }, headers);
  assert.equal((await signIn("bob@example.com")).res.status, 303);
});

test("a password change signs out every other device", async () => {
  const [one, two] = [await signIn("bob@example.com"), await signIn("bob@example.com")];
  const next = "another-long-password";
  assert.equal((await post("/_account/password", { current: PASSWORD, password: "short" }, { cookie: one.cookie })).status, 400);
  const changed = await post("/_account/password", { current: PASSWORD, password: next }, { cookie: one.cookie });
  assert.equal(changed.status, 303);
  assert.equal((await call("/api/x", { headers: { cookie: two.cookie } })).status, 401);
  assert.equal((await call("/api/x", { headers: { cookie: changed.headers["set-cookie"][0].split(";")[0] } })).status, 200);
  store.patchUser(users.bob.id, { hash: await hashPassword(PASSWORD) });
});

test("guessing one account is limited across addresses, and an admin can lift it", async () => {
  for (let i = 0; i < 10; i += 1) assert.equal((await signIn("bob@example.com", "wrong", { "cf-connecting-ip": `10.0.0.${i}` })).res.status, 401);
  assert.equal((await signIn("bob@example.com", PASSWORD, { "cf-connecting-ip": "10.0.1.1" })).res.status, 429);
  const { cookie } = await signIn("ann@example.com");
  await post("/_account/admin/user", { id: users.bob.id, action: "unlock", confirm: PASSWORD }, { cookie });
  assert.equal((await signIn("bob@example.com", PASSWORD, { "cf-connecting-ip": "10.0.1.1" })).res.status, 303);
});

test("page output escapes what people type", async () => {
  const { res } = await signIn('"><script>alert(1)</script>', "x", { "cf-connecting-ip": "10.9.9.9" });
  assert.equal(res.status, 401);
  assert.doesNotMatch(res.text, /<script/);
});

test("a throttle window expires", () => {
  let now = 0;
  const t = new Throttle({ limit: 2, windowMs: 100, now: () => now });
  t.hit(["a"]); t.hit(["a"]);
  assert.equal(t.blocked(["a"]), true);
  now = 101;
  assert.equal(t.blocked(["a"]), false);
});

test("stored secrets are digests, in files only the owner can read", async () => {
  const token = store.createSession(users.ann.id);
  const text = fs.readFileSync(store.file, "utf8");
  assert.ok(!text.includes(token) && !text.includes(PASSWORD));
  if (process.platform !== "win32") assert.equal(fs.statSync(store.file).mode & 0o777, 0o600);
  assert.equal(await verifyPassword(PASSWORD, undefined), false);
});

test("a damaged accounts file is an error, not an empty list", () => {
  const broken = new Store(path.join(dir, "broken"));
  fs.writeFileSync(broken.file, "{");
  assert.throws(() => broken.users());
});

test("the last active admin cannot be removed", () => {
  assert.throws(() => store.removeUser(users.ann.id), /admin/);
  assert.ok(store.user(users.ann.id));
});

test("redirect targets and sign-in links stay on known sites", () => {
  assert.equal(safeNext("/cv?a=1"), "/cv?a=1");
  for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example", "javascript:alert(1)", ""]) assert.equal(safeNext(bad), "");
  assert.equal(signInLink("visit:\nhttps://claude.ai/oauth/authorize?x=1\nPaste"), "https://claude.ai/oauth/authorize?x=1");
  assert.equal(signInLink("https://claude.ai/oauth/autho"), null);
  assert.equal(signInLink("https://claude.ai.evil.example/x\n"), null);
  assert.deepEqual(splitCookies("a=1; __Host-career_ops_session=t; b=2"), { token: "t", rest: "a=1; b=2" });
});
