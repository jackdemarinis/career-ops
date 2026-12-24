// @ts-check
// One dashboard process per account: its own data folder, home folder, AI login,
// port and sandbox. Nothing is shared but the read-only code.
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { sandboxProfile } from "./sandbox.mjs";

const RESTART_MS = [1_000, 5_000, 15_000, 60_000];

/**
 * @typedef {import("./store.mjs").User} User
 * @typedef {{ dir: string, codeRoot: string, home: string, claudeBin: string | null, gatewayPort: number }} Options
 */

export class Instances {
  /** @param {Options} options @param {() => User[]} users */
  constructor(options, users) {
    this.options = options;
    this.users = users;
    /** @type {Map<string, { child: import("node:child_process").ChildProcess | null, failures: number, timer?: NodeJS.Timeout, startedAt: number }>} */
    this.running = new Map();
  }

  /** @param {User} user */
  paths(user) {
    const root = path.join(this.options.dir, "users", user.id);
    return { root, home: path.join(root, "home"), data: path.join(root, "data"), tmp: path.join(root, "tmp"), profile: path.join(this.options.dir, "sandbox", `${user.id}.sb`) };
  }

  /** The complete environment: nothing is inherited, so the owner's API keys never leak in. @param {User} user @returns {NodeJS.ProcessEnv} */
  env(user) {
    const { claudeBin, home, codeRoot } = this.options;
    const p = this.paths(user);
    return {
      HOME: p.home,
      TMPDIR: p.tmp,
      USER: process.env.USER ?? "", LOGNAME: process.env.USER ?? "",
      LANG: process.env.LANG ?? "en_US.UTF-8",
      SHELL: "/bin/zsh",
      PATH: [claudeBin && path.dirname(claudeBin), path.dirname(process.execPath), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"].filter(Boolean).join(":"),
      CLAUDE_CONFIG_DIR: path.join(p.home, ".claude"),
      DISABLE_AUTOUPDATER: "1",
      BROWSER: "/usr/bin/true",
      PLAYWRIGHT_BROWSERS_PATH: path.join(home, "Library/Caches/ms-playwright"),
      CAREER_OPS_CLI: "claude",
      CAREER_OPS_ROOT: p.data,
      CAREER_OPS_CODE_ROOT: codeRoot,
      NEXT_TELEMETRY_DISABLED: "1",
      NODE_ENV: "production",
    };
  }

  /** Create the account's folders and write its sandbox profile. @param {User} user */
  prepare(user) {
    const p = this.paths(user);
    for (const dir of [p.home, p.data, p.tmp, path.dirname(p.profile)]) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const { claudeBin, home, codeRoot, gatewayPort } = this.options;
    fs.writeFileSync(p.profile, sandboxProfile({
      home, codeRoot, accountDir: p.root,
      // The whole Claude install folder: the launcher is a chain of links into it, and
      // an update adds a version while this profile is in use. It holds no login.
      readable: [...(claudeBin ? [claudeBin, path.join(home, ".local/share/claude")] : []), path.join(home, "Library/Caches/ms-playwright")],
      blockedPorts: [gatewayPort, ...this.users().filter((u) => u.id !== user.id).map((u) => u.port)],
    }), { mode: 0o600 });
    return p;
  }

  /**
   * Run a command as this account, sandboxed.
   * @param {User} user @param {string} bin @param {string[]} args
   * @param {import("node:child_process").SpawnOptions} [options]
   */
  spawn(user, bin, args, options = {}) {
    if (process.platform !== "darwin") throw new Error("The account gateway needs the macOS sandbox.");
    const p = this.prepare(user);
    return spawn("/usr/bin/sandbox-exec", ["-f", p.profile, bin, ...args], { cwd: p.data, ...options, env: this.env(user) });
  }

  /** @param {User} user */
  start(user) {
    const current = this.running.get(user.id);
    // A pending timer is the crash back-off; a page request must not cut it short.
    if (current?.child || current?.timer || user.disabled) return;
    const p = this.prepare(user);
    const entry = { child: /** @type {import("node:child_process").ChildProcess | null} */ (null), failures: current?.failures ?? 0, startedAt: Date.now(), timer: /** @type {NodeJS.Timeout | undefined} */ (undefined) };
    this.running.set(user.id, entry);
    const log = fs.openSync(path.join(p.root, "server.log"), "a", 0o600);
    const web = path.join(this.options.codeRoot, "web");
    const child = this.spawn(user, process.execPath, [path.join(web, "node_modules/next/dist/bin/next"), "start", "-H", "127.0.0.1", "-p", String(user.port)], { cwd: web, stdio: ["ignore", log, log] });
    fs.closeSync(log);
    entry.child = child;
    let ended = false;
    const onEnd = () => {
      if (ended) return;
      ended = true;
      entry.child = null;
      if (this.running.get(user.id) !== entry) return; // stopped on purpose
      if (Date.now() - entry.startedAt > 60_000) entry.failures = 0;
      const wait = RESTART_MS[Math.min(entry.failures, RESTART_MS.length - 1)];
      entry.failures += 1;
      entry.timer = setTimeout(() => {
        entry.timer = undefined;
        const latest = this.users().find((u) => u.id === user.id);
        if (latest) this.start(latest);
      }, wait);
    };
    child.once("exit", onEnd);
    child.once("error", onEnd);
  }

  /** @param {string} userId */
  async stop(userId) {
    const entry = this.running.get(userId);
    this.running.delete(userId);
    if (!entry) return;
    clearTimeout(entry.timer);
    const child = entry.child;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise((resolve) => {
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      child.once("exit", () => { clearTimeout(force); resolve(undefined); });
      child.kill("SIGTERM");
    });
  }

  /** @param {User} user */
  async restart(user) { await this.stop(user.id); this.start(user); }
  startAll() { for (const user of this.users()) this.start(user); }
  async stopAll() { await Promise.all([...this.running.keys()].map((id) => this.stop(id))); }

  /** @param {User} user @returns {Promise<boolean>} */
  up(user) {
    return new Promise((resolve) => {
      const socket = net.connect({ host: "127.0.0.1", port: user.port, timeout: 1_000 });
      const done = (/** @type {boolean} */ ok) => { socket.destroy(); resolve(ok); };
      socket.once("connect", () => done(true)).once("error", () => done(false)).once("timeout", () => done(false));
    });
  }
}
