// @ts-check
// Connects each account to its own Claude login by driving `claude auth login`
// inside that account's sandbox: show the sign-in link, then pass back the code.
import fs from "node:fs";
import path from "node:path";

const LINK_HOSTS = new Set(["claude.ai", "claude.com", "platform.claude.com", "console.anthropic.com"]);
const LOGIN_MS = 10 * 60_000;

/** @param {string} output @returns {string | null} */
export function signInLink(output) {
  // Wait for the end of the line, so half a link is never shown.
  const match = output.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").match(/https:\/\/[^\s\x07\x1b]+(?=[\s\x07\x1b])/);
  if (!match) return null;
  try { return LINK_HOSTS.has(new URL(match[0]).hostname) ? match[0] : null; } catch { return null; }
}

export class ClaudeLogin {
  /** @param {import("./instances.mjs").Instances} instances */
  constructor(instances) {
    this.instances = instances;
    /** @type {Map<string, { child: import("node:child_process").ChildProcess, link: string, output: string, done: Promise<number | null> }>} */
    this.pending = new Map();
  }

  bin() {
    if (!this.instances.options.claudeBin) throw new Error("Claude Code is not installed on this computer.");
    return this.instances.options.claudeBin;
  }

  /** @param {import("./store.mjs").User} user @param {string[]} args @returns {Promise<string>} */
  capture(user, args) {
    return new Promise((resolve, reject) => {
      const child = this.instances.spawn(user, this.bin(), args, { stdio: ["ignore", "pipe", "ignore"] });
      let out = "";
      const timer = setTimeout(() => child.kill("SIGKILL"), 20_000);
      child.stdout?.on("data", (d) => { out += d; });
      child.once("error", reject);
      child.once("close", () => { clearTimeout(timer); resolve(out); });
    });
  }

  /** @param {import("./store.mjs").User} user @returns {Promise<{ connected: boolean, email: string | null }>} */
  async status(user) {
    try {
      const s = JSON.parse(await this.capture(user, ["auth", "status"]));
      return { connected: s.loggedIn === true, email: typeof s.email === "string" ? s.email : null };
    } catch {
      return { connected: false, email: null };
    }
  }

  /** @param {string} userId */
  link(userId) { return this.pending.get(userId)?.link || null; }

  /** @param {import("./store.mjs").User} user @returns {Promise<string>} the link to open */
  async begin(user) {
    this.cancel(user.id);
    const child = this.instances.spawn(user, this.bin(), ["auth", "login", "--claudeai"], { stdio: ["pipe", "pipe", "pipe"] });
    const timer = setTimeout(() => child.kill("SIGKILL"), LOGIN_MS);
    const entry = {
      child, link: "", output: "",
      done: /** @type {Promise<number | null>} */ (new Promise((resolve) => {
        const end = (/** @type {number | null} */ code) => {
          clearTimeout(timer);
          if (this.pending.get(user.id) === entry) this.pending.delete(user.id);
          resolve(code);
        };
        child.once("close", end);
        child.once("error", () => end(null));
      })),
    };
    this.pending.set(user.id, entry);
    child.stdin?.on("error", () => {});
    await Promise.race([
      entry.done,
      new Promise((resolve) => setTimeout(resolve, 20_000)),
      new Promise((resolve) => {
        const read = (/** @type {Buffer} */ d) => {
          entry.output = (entry.output + d).slice(-20_000);
          entry.link ||= signInLink(entry.output) ?? "";
          if (entry.link) resolve(undefined);
        };
        child.stdout?.on("data", read);
        child.stderr?.on("data", read);
      }),
    ]);
    if (!entry.link) {
      child.kill("SIGKILL");
      throw new Error("Claude did not return a sign-in link. Try again.");
    }
    return entry.link;
  }

  /** @param {import("./store.mjs").User} user @param {string} code */
  async finish(user, code) {
    const entry = this.pending.get(user.id);
    if (!entry) throw new Error("That sign-in expired. Start again.");
    if (!/^[\w#.~-]{8,2000}$/.test(code)) throw new Error("That does not look like a Claude sign-in code.");
    entry.child.stdin?.write(`${code}\n`);
    await Promise.race([entry.done, new Promise((resolve) => setTimeout(resolve, 45_000))]);
    this.cancel(user.id);
    // Ask Claude itself instead of trusting the exit status.
    if (!(await this.status(user)).connected) throw new Error("Claude did not accept that code. Start again to get a new link.");
    const file = path.join(this.instances.paths(user).home, ".claude", ".credentials.json");
    if (fs.existsSync(file)) fs.chmodSync(file, 0o600);
  }

  /** @param {import("./store.mjs").User} user */
  async disconnect(user) { this.cancel(user.id); await this.capture(user, ["auth", "logout"]); }

  /** @param {string} userId */
  cancel(userId) {
    const entry = this.pending.get(userId);
    this.pending.delete(userId);
    entry?.child.kill("SIGKILL");
  }
}
