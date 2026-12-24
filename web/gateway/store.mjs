// @ts-check
// Accounts and sessions, in one owner-only JSON file outside the checkout.
//
// Every operation re-reads the file and writes it back synchronously, so the
// server and the command-line tool can both change it without a stale copy in
// memory undoing the other's edit.
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const FIRST_PORT = 41001;

/**
 * @typedef {{ id: string, email: string, hash: string, role: "admin" | "member",
 *   disabled: boolean, port: number, createdAt: number, lastLoginAt: number | null }} User
 * @typedef {{ tokenHash: string, userId: string, expiresAt: number }} Session
 * @typedef {{ users: User[], sessions: Session[] }} State
 */

/** @param {string} value */
export const normalizeEmail = (value) => String(value ?? "").trim().toLowerCase();
/** @param {string} token */
const digest = (token) => createHash("sha256").update(token).digest("hex");

export class Store {
  /** @param {string} dir */
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir, "accounts.json");
    this.auditFile = path.join(dir, "audit.jsonl");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
  }

  /** @returns {State} */
  read() {
    let text;
    try {
      text = fs.readFileSync(this.file, "utf8");
    } catch (err) {
      // Only a missing file means "no accounts yet". A damaged one must surface.
      if (/** @type {NodeJS.ErrnoException} */ (err).code === "ENOENT") return { users: [], sessions: [] };
      throw err;
    }
    return JSON.parse(text);
  }

  /** @template T @param {(state: State) => T} change @returns {T} */
  update(change) {
    const state = this.read();
    const result = change(state);
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    return result;
  }

  users() { return this.read().users; }
  /** @param {string} id */
  user(id) { return this.users().find((u) => u.id === id); }
  /** @param {string} email */
  byEmail(email) { return this.users().find((u) => u.email === normalizeEmail(email)); }

  /** @param {{ email: string, hash: string, role: "admin" | "member" }} input */
  addUser({ email, hash, role }) {
    const address = normalizeEmail(email);
    if (!/^[^\s@<>"]+@[^\s@<>"]+$/.test(address)) throw new Error("Enter a valid email address.");
    return this.update((s) => {
      if (s.users.some((u) => u.email === address)) throw new Error("That email already has an account.");
      const taken = new Set(s.users.map((u) => u.port));
      let port = FIRST_PORT;
      while (taken.has(port)) port += 1;
      /** @type {User} */
      const user = {
        id: `u_${randomBytes(6).toString("hex")}`, email: address, hash, role,
        disabled: false, port, createdAt: Date.now(), lastLoginAt: null,
      };
      s.users.push(user);
      return user;
    });
  }

  /**
   * Change an account. A new password or a disable signs it out everywhere.
   * @param {string} id
   * @param {Partial<Pick<User, "hash" | "role" | "disabled" | "lastLoginAt">>} patch
   */
  patchUser(id, patch) {
    this.update((s) => {
      const user = s.users.find((u) => u.id === id);
      if (!user) throw new Error("No such account.");
      Object.assign(user, patch);
      requireAdmin(s);
      if (patch.hash || patch.disabled) s.sessions = s.sessions.filter((x) => x.userId !== id);
    });
  }

  /** @param {string} id */
  removeUser(id) {
    this.update((s) => {
      s.users = s.users.filter((u) => u.id !== id);
      s.sessions = s.sessions.filter((x) => x.userId !== id);
      requireAdmin(s);
    });
  }

  /** @param {string} userId @returns {string} the token; only its digest is stored */
  createSession(userId) {
    const token = randomBytes(32).toString("base64url");
    this.update((s) => {
      s.sessions = s.sessions.filter((x) => x.expiresAt > Date.now());
      s.sessions.push({ tokenHash: digest(token), userId, expiresAt: Date.now() + SESSION_MS });
    });
    return token;
  }

  /** @param {string | undefined} token @returns {User | null} */
  sessionUser(token) {
    if (!token) return null;
    const state = this.read();
    const hash = digest(token);
    const session = state.sessions.find((x) => x.tokenHash === hash && x.expiresAt > Date.now());
    const user = session && state.users.find((u) => u.id === session.userId);
    return user && !user.disabled ? user : null;
  }

  /** @param {string} token */
  endSession(token) {
    const hash = digest(token);
    this.update((s) => { s.sessions = s.sessions.filter((x) => x.tokenHash !== hash); });
  }

  /** @param {string} userId */
  endAllSessions(userId) {
    this.update((s) => { s.sessions = s.sessions.filter((x) => x.userId !== userId); });
  }

  /** @param {string} event @param {Record<string, unknown>} [detail] */
  audit(event, detail = {}) {
    fs.appendFileSync(this.auditFile, `${JSON.stringify({ at: new Date().toISOString(), event, ...detail })}\n`, { mode: 0o600 });
  }

  /** @returns {Array<Record<string, string>>} newest first */
  recentAudit(count = 40) {
    let text = "";
    try { text = fs.readFileSync(this.auditFile, "utf8"); } catch { return []; }
    return text.trimEnd().split("\n").slice(-count).reverse().flatMap((line) => {
      try { return [JSON.parse(line)]; } catch { return []; }
    });
  }
}

/** @param {State} state */
function requireAdmin(state) {
  if (!state.users.some((u) => u.role === "admin" && !u.disabled)) {
    throw new Error("At least one active admin has to remain.");
  }
}
