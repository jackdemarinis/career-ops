#!/usr/bin/env node
// @ts-check
// Command line for the account gateway. `node gateway/cli.mjs help` lists commands.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ClaudeLogin } from "./claude-login.mjs";
import { Instances } from "./instances.mjs";
import { hashPassword, passwordProblem } from "./passwords.mjs";
import { createGateway, readConfig } from "./server.mjs";
import { Store } from "./store.mjs";

const HELP = `Usage: node gateway/cli.mjs <command>   (from web/)

  init --origin https://jobs.example.com [--port 41000]
  add-user <email> [--admin] [--allow-weak]    password on stdin
  set-password <email> [--allow-weak]          password on stdin
  list
  data-dir <email>       print the account's career-ops data folder
  serve                  run in the foreground
  install-service        start at login and keep running (launchd)
  uninstall-service

Settings, accounts and each person's files live in ~/.career-ops-gateway
(CAREER_OPS_GATEWAY_DIR changes it).`;

const LABEL = "io.career-ops.gateway";
const self = fileURLToPath(import.meta.url);
const codeRoot = path.resolve(path.dirname(self), "../..");
const dir = path.resolve(process.env.CAREER_OPS_GATEWAY_DIR || path.join(os.homedir(), ".career-ops-gateway"));
const plist = path.join(os.homedir(), "Library/LaunchAgents", `${LABEL}.plist`);
const [command = "help", ...args] = process.argv.slice(2);
const flag = (/** @type {string} */ name) => args.includes(name);
const option = (/** @type {string} */ name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);

function readPassword() {
  if (process.stdin.isTTY) console.error("Type the password, press Return, then Ctrl+D:");
  const password = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
  const problem = passwordProblem(password);
  if (!password || (problem && !flag("--allow-weak"))) throw new Error(problem ?? "Password missing.");
  if (problem) console.error(`Warning: weak password on an internet-facing account. ${problem}`);
  return password;
}

function findClaude() {
  const candidates = [path.join(os.homedir(), ".local/bin/claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"];
  return candidates.find((p) => fs.existsSync(p)) ?? null;
}

/** @param {import("./store.mjs").Store} store */
function build(store, gatewayPort = 0) {
  return new Instances({ dir, codeRoot, home: os.homedir(), claudeBin: findClaude(), gatewayPort }, () => store.users());
}

async function serve() {
  const config = readConfig(dir);
  const store = new Store(dir);
  if (!fs.existsSync(path.join(codeRoot, "web/.next/BUILD_ID"))) throw new Error("Build the web app first: npm run build");
  const instances = build(store, config.port);
  const claude = new ClaudeLogin(instances);
  const server = createGateway({ store, instances, claude, publicOrigin: config.publicOrigin });
  server.listen(config.port, "127.0.0.1", () => {
    console.log(`career-ops gateway: http://localhost:${config.port} for ${config.publicOrigin}`);
    instances.startAll();
  });
  server.on("error", (err) => { console.error(err.message); process.exit(1); });
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    server.close();
    for (const id of claude.pending.keys()) claude.cancel(id);
    await instances.stopAll();
    process.exit(0);
  };
  process.on("SIGTERM", stop).on("SIGINT", stop);
}

function installService() {
  readConfig(dir);
  // Homebrew's stable link, not the versioned folder an upgrade deletes.
  const node = ["/opt/homebrew/bin/node", "/usr/local/bin/node"].find((p) => fs.existsSync(p) && fs.realpathSync(p) === fs.realpathSync(process.execPath)) ?? process.execPath;
  const xml = (/** @type {string} */ v) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const log = path.join(dir, "gateway.log");
  fs.mkdirSync(path.dirname(plist), { recursive: true });
  fs.writeFileSync(plist, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>${LABEL}</string>
<key>ProgramArguments</key><array>${[node, self, "serve"].map((v) => `<string>${xml(v)}</string>`).join("")}</array>
<key>EnvironmentVariables</key><dict><key>CAREER_OPS_GATEWAY_DIR</key><string>${xml(dir)}</string></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>${xml(log)}</string><key>StandardErrorPath</key><string>${xml(log)}</string>
</dict></plist>
`);
  uninstall(false);
  execFileSync("launchctl", ["bootstrap", `gui/${process.getuid?.()}`, plist], { stdio: "inherit" });
  console.log(`Installed. Log: ${log}`);
}

function uninstall(removeFile = true) {
  try { execFileSync("launchctl", ["bootout", "--wait", `gui/${process.getuid?.()}/${LABEL}`], { stdio: "ignore" }); } catch { /* not loaded */ }
  if (removeFile) fs.rmSync(plist, { force: true });
}

/** @param {Store} store */
function account(store) {
  const user = store.byEmail(args[0] ?? "");
  if (!user) throw new Error("No account with that email.");
  return user;
}

try {
  switch (command) {
    case "init": {
      const url = new URL(option("--origin") ?? "");
      if (url.protocol !== "https:" && url.hostname !== "localhost") throw new Error("--origin has to be an https:// address.");
      new Store(dir);
      fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ publicOrigin: url.origin, port: Number(option("--port") ?? 41000) }, null, 2), { mode: 0o600 });
      console.log(`Saved in ${dir}`);
      break;
    }
    case "add-user": {
      const store = new Store(dir);
      const user = store.addUser({ email: args[0] ?? "", hash: await hashPassword(readPassword()), role: flag("--admin") ? "admin" : "member" });
      build(store).prepare(user);
      store.audit("added account", { email: user.email, by: "command line" });
      console.log(`Added ${user.email} (${user.role})`);
      break;
    }
    case "set-password": {
      const store = new Store(dir);
      const user = account(store);
      store.patchUser(user.id, { hash: await hashPassword(readPassword()) });
      store.audit("set password", { email: user.email, by: "command line" });
      console.log("Password changed; signed out everywhere.");
      break;
    }
    case "list":
      for (const u of new Store(dir).users()) console.log(`${u.email}\t${u.role}\t${u.disabled ? "disabled" : "active"}`);
      break;
    case "data-dir": {
      const store = new Store(dir);
      console.log(build(store).paths(account(store)).data);
      break;
    }
    case "serve": await serve(); break;
    case "install-service": installService(); break;
    case "uninstall-service": uninstall(); break;
    default: console.log(HELP);
  }
} catch (err) {
  console.error(/** @type {Error} */ (err).message);
  process.exit(1);
}
