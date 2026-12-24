// @ts-check
// The front door: signs people in, then forwards each one to their own dashboard.
//
// Listens on loopback only and is meant to sit behind a tunnel that provides HTTPS.
// The dashboards behind it have no login of their own, so every request that is not
// for the gateway itself needs a valid session before it is forwarded.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { hashPassword, passwordProblem, verifyPassword } from "./passwords.mjs";
import { accountPage, adminPage, loginPage, page, startingPage } from "./pages.mjs";
import { normalizeEmail } from "./store.mjs";
import { Throttle } from "./throttle.mjs";

const COOKIE = "__Host-career_ops_session";
const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);

class HttpError extends Error {
  /** @param {number} status @param {string} message */
  constructor(status, message) { super(message); this.status = status; }
}

/** Only a path on this site; anything else could send a new sign-in elsewhere. @param {string} value */
export function safeNext(value) {
  try {
    const url = new URL(value, "http://gateway.invalid");
    return value.startsWith("/") && url.origin === "http://gateway.invalid" ? url.pathname + url.search : "";
  } catch { return ""; }
}

/** @param {string | undefined} header @returns {{ token: string | undefined, rest: string }} */
export function splitCookies(header) {
  let token;
  const rest = (header ?? "").split(";").map((c) => c.trim()).filter((c) => {
    if (!c.startsWith(`${COOKIE}=`)) return c !== "";
    token = c.slice(COOKIE.length + 1);
    return false;
  });
  return { token, rest: rest.join("; ") };
}

/**
 * @param {{ store: import("./store.mjs").Store, instances: Pick<import("./instances.mjs").Instances, "start" | "stop" | "restart" | "up" | "prepare" | "startAll">,
 *   claude: Pick<import("./claude-login.mjs").ClaudeLogin, "status" | "link" | "begin" | "finish" | "disconnect" | "cancel">, publicOrigin: string, throttle?: Throttle }} deps
 */
export function createGateway({ store, instances, claude, publicOrigin, throttle = new Throttle() }) {
  const publicUrl = new URL(publicOrigin);

  /** @param {http.IncomingMessage} req @returns {string | null} this request's own origin when its Host is one we serve */
  const ownOrigin = (req) => {
    const host = String(req.headers.host ?? "").toLowerCase();
    if (host === publicUrl.host) return publicUrl.origin;
    const port = req.socket.localPort;
    return host === `localhost:${port}` || host === `127.0.0.1:${port}` ? `http://${host}` : null;
  };
  /** @param {http.IncomingMessage} req */
  const address = (req) => String(req.headers["cf-connecting-ip"] ?? req.socket.remoteAddress ?? "").slice(0, 64);

  /** @param {http.ServerResponse} res @param {number} status @param {string} html @param {http.OutgoingHttpHeaders} [headers] */
  const send = (res, status, html, headers = {}) => {
    res.writeHead(status, {
      "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      // Not no-referrer: that makes browsers send "Origin: null" with our own forms.
      "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff", ...headers,
    });
    res.end(html);
  };
  /** @param {http.ServerResponse} res @param {string} to @param {http.OutgoingHttpHeaders} [headers] */
  const redirect = (res, to, headers = {}) => { res.writeHead(303, { Location: to, "Cache-Control": "no-store", ...headers }); res.end(); };
  const cookie = (/** @type {string} */ token, maxAge = 30 * 86_400) => ({ "Set-Cookie": `${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}` });

  /** @param {http.IncomingMessage} req */
  const form = async (req) => {
    let size = 0;
    const chunks = [];
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 16_384) throw new HttpError(413, "That form is too large.");
      chunks.push(chunk);
    }
    const data = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
    return (/** @type {string} */ key) => data.get(key) ?? "";
  };

  /** Password check with limits. @param {http.IncomingMessage} req @param {string} email @param {string} password */
  const authenticate = async (req, email, password) => {
    const keys = [`ip:${address(req)}`, `account:${normalizeEmail(email)}`];
    if (throttle.blocked(keys)) throw new HttpError(429, "Too many failed attempts. Wait 15 minutes and try again.");
    throttle.hit(keys);
    const user = store.byEmail(email);
    const ok = await verifyPassword(password.slice(0, 1_000), user?.hash);
    if (!ok || !user || user.disabled) {
      store.audit("password refused", { email: normalizeEmail(email).slice(0, 200), ip: address(req) });
      throw new HttpError(401, "Wrong email or password.");
    }
    throttle.clear(keys);
    return user;
  };

  /** @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {string} route @param {URL} url */
  async function own(req, res, route, url) {
    const post = req.method === "POST";
    const { token } = splitCookies(req.headers.cookie);
    const user = store.sessionUser(token);

    if (route === "/login") {
      if (!post) {
        if (user) return redirect(res, "/_account");
        return send(res, 200, loginPage({ next: safeNext(url.searchParams.get("next") ?? "") }));
      }
      const field = await form(req);
      try {
        const signedIn = await authenticate(req, field("email"), field("password"));
        store.patchUser(signedIn.id, { lastLoginAt: Date.now() });
        store.audit("signed in", { email: signedIn.email, ip: address(req) });
        instances.start(signedIn);
        return redirect(res, safeNext(field("next")) || "/_account", cookie(store.createSession(signedIn.id)));
      } catch (err) {
        if (!(err instanceof HttpError)) throw err;
        return send(res, err.status, loginPage({ error: err.message, next: safeNext(field("next")), email: field("email") }));
      }
    }
    if (!user || !token) return redirect(res, "/_account/login");
    if (route === "/logout" && post) {
      store.endSession(token);
      // Two people may share a browser; the dashboard keeps preferences and chats in it.
      return redirect(res, "/_account/login", { ...cookie("", 0), "Clear-Site-Data": '"storage"' });
    }

    /** @param {{ message?: string, error?: string }} [note] */
    const showAccount = async (note = {}) => send(res, note.error ? 400 : 200, accountPage({ user, claude: await claude.status(user), link: claude.link(user.id), ...note }));
    /** @param {{ message?: string, error?: string }} [note] */
    const showAdmin = async (note = {}) => {
      const state = store.read();
      const rows = await Promise.all(state.users.map(async (u) => ({
        user: u, up: await instances.up(u), connected: (await claude.status(u)).connected,
        sessions: state.sessions.filter((s) => s.userId === u.id && s.expiresAt > Date.now()).length,
      })));
      const current = state.users.find((u) => u.id === user.id) ?? user;
      return send(res, note.error ? 400 : 200, adminPage({ user: current, rows, audit: store.recentAudit(), ...note }));
    };

    if (!post) {
      if (route === "") return showAccount();
      if (route === "/admin" && user.role === "admin") return showAdmin();
      throw new HttpError(404, "Page not found.");
    }

    const field = await form(req);
    if (route.startsWith("/admin/")) {
      if (user.role !== "admin") throw new HttpError(404, "Page not found.");
      try {
        // The dashboards share this origin, so a session alone must not be enough
        // to manage accounts.
        await authenticate(req, user.email, field("confirm"));
        return await showAdmin({ message: await administer(route, field, user) });
      } catch (err) {
        if (err instanceof HttpError && err.status === 404) throw err;
        const message = err instanceof HttpError && err.status === 401 ? "Your password was wrong. Nothing changed." : /** @type {Error} */ (err).message;
        return showAdmin({ error: message });
      }
    }
    try {
      if (route === "/password") {
        await authenticate(req, user.email, field("current"));
        const problem = passwordProblem(field("password"));
        if (problem) throw new Error(problem);
        store.patchUser(user.id, { hash: await hashPassword(field("password")) });
        store.audit("changed password", { email: user.email, ip: address(req) });
        return redirect(res, "/_account", cookie(store.createSession(user.id)));
      }
      if (route === "/claude/begin") { await claude.begin(user); return redirect(res, "/_account"); }
      if (route === "/claude/finish") { await claude.finish(user, field("code").trim()); return await showAccount({ message: "Claude is connected." }); }
      if (route === "/claude/disconnect") { await claude.disconnect(user); return redirect(res, "/_account"); }
    } catch (err) {
      return showAccount({ error: /** @type {Error} */ (err).message });
    }
    throw new HttpError(404, "Page not found.");
  }

  /** @param {string} route @param {(key: string) => string} field @param {import("./store.mjs").User} admin @returns {Promise<string>} */
  async function administer(route, field, admin) {
    if (route === "/admin/add") {
      const problem = passwordProblem(field("password"));
      if (problem) throw new Error(problem);
      const added = store.addUser({ email: field("email"), hash: await hashPassword(field("password")), role: field("role") === "admin" ? "admin" : "member" });
      instances.start(added);
      store.audit("added account", { email: added.email, by: admin.email });
      return `Added ${added.email}.`;
    }
    const target = route === "/admin/user" ? store.user(field("id")) : undefined;
    if (!target) throw new HttpError(404, "Page not found.");
    const action = field("action");
    if (target.id === admin.id && ["disable", "demote", "delete"].includes(action)) throw new Error("You cannot do that to your own account.");
    switch (action) {
      case "restart": await instances.restart(target); break;
      case "signout": store.endAllSessions(target.id); break;
      case "unlock": throttle.clear([`account:${target.email}`]); break;
      case "password": {
        const problem = passwordProblem(field("password"));
        if (problem) throw new Error(problem);
        store.patchUser(target.id, { hash: await hashPassword(field("password")) });
        break;
      }
      case "disable": store.patchUser(target.id, { disabled: true }); claude.cancel(target.id); await instances.stop(target.id); break;
      case "enable": store.patchUser(target.id, { disabled: false }); instances.start({ ...target, disabled: false }); break;
      case "promote": store.patchUser(target.id, { role: "admin" }); break;
      case "demote": store.patchUser(target.id, { role: "member" }); break;
      case "delete": store.removeUser(target.id); claude.cancel(target.id); await instances.stop(target.id); break;
      default: throw new Error("Choose an action.");
    }
    store.audit(`admin: ${action}`, { email: target.email, by: admin.email });
    return `Done: ${action} for ${target.email}.`;
  }

  /** @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {import("./store.mjs").User} user */
  function forward(req, res, user) {
    const internal = `127.0.0.1:${user.port}`;
    /** @type {http.OutgoingHttpHeaders} */
    const headers = {};
    const named = new Set(String(req.headers.connection ?? "").toLowerCase().split(",").map((s) => s.trim()));
    for (const [key, value] of Object.entries(req.headers)) {
      if (!HOP.has(key) && !named.has(key) && !key.startsWith("cf-") && !key.startsWith("x-forwarded-")) headers[key] = value;
    }
    headers.host = internal;
    if (headers.origin) headers.origin = `http://${internal}`; // already checked against ours
    delete headers.referer;
    delete headers.cookie; // the dashboard must never see the session token
    const { rest } = splitCookies(req.headers.cookie);
    if (rest) headers.cookie = rest;
    if (req.headers["transfer-encoding"]) headers["transfer-encoding"] = "chunked";

    const upstream = http.request({ host: "127.0.0.1", port: user.port, method: req.method, path: req.url, headers }, (reply) => {
      /** @type {http.OutgoingHttpHeaders} */
      const out = {};
      for (const [key, value] of Object.entries(reply.headers)) if (!HOP.has(key)) out[key] = value;
      if (typeof out.location === "string") out.location = out.location.replace(`http://${internal}`, "") || "/";
      if (reply.headers["set-cookie"]) out["set-cookie"] = reply.headers["set-cookie"].filter((c) => !c.trim().startsWith(COOKIE));
      // A CDN may cache by file extension, which would serve one person's PDF to anyone.
      if (!req.url?.startsWith("/_next/static/")) out["cache-control"] = "private, no-store";
      out["x-robots-tag"] = "noindex";
      res.writeHead(reply.statusCode ?? 502, out);
      reply.on("error", () => res.destroy());
      reply.pipe(res);
    });
    upstream.on("error", () => {
      if (res.headersSent) return res.destroy();
      instances.start(user);
      if (String(req.headers.accept ?? "").includes("text/html")) return send(res, 503, startingPage(), { "Retry-After": "3" });
      res.writeHead(503, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end('{"error":"Your career-ops is starting. Try again in a moment."}');
    });
    res.on("close", () => { if (!res.writableFinished) upstream.destroy(); });
    req.on("error", () => upstream.destroy());
    req.pipe(upstream);
  }

  return http.createServer(async (req, res) => {
    try {
      const origin = ownOrigin(req);
      if (!origin) throw new HttpError(421, "This address is not served here.");
      if (!req.url?.startsWith("/") || req.url.startsWith("//")) throw new HttpError(400, "Bad request.");
      if (!["GET", "HEAD"].includes(req.method ?? "") && req.headers.origin !== origin) throw new HttpError(403, "Cross-site request refused.");
      const url = new URL(req.url, origin);
      if (url.pathname === "/_account" || url.pathname.startsWith("/_account/")) {
        return await own(req, res, url.pathname.slice("/_account".length).replace(/\/$/, ""), url);
      }
      const user = store.sessionUser(splitCookies(req.headers.cookie).token);
      if (user) return forward(req, res, user);
      if (req.method === "GET" && String(req.headers.accept ?? "").includes("text/html")) return redirect(res, `/_account/login?next=${encodeURIComponent(req.url)}`);
      res.writeHead(401, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end('{"error":"Sign in first."}');
    } catch (err) {
      if (!(err instanceof HttpError)) console.error(err);
      if (res.headersSent) return res.destroy();
      send(res, err instanceof HttpError ? err.status : 500, page("Problem", `<h1>${err instanceof HttpError ? err.message : "Something went wrong."}</h1><p><a href="/_account">Account</a></p>`, true));
    }
  });
}

/** @param {string} dir @returns {{ publicOrigin: string, port: number }} */
export function readConfig(dir) {
  const config = JSON.parse(fs.readFileSync(path.join(dir, "config.json"), "utf8"));
  const url = new URL(config.publicOrigin);
  if (url.origin !== config.publicOrigin) throw new Error("publicOrigin must look like https://jobs.example.com");
  return config;
}
