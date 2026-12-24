// @ts-check
// The macOS sandbox each account's dashboard and AI CLI run inside.
//
// Accounts share one OS user, so file permissions cannot separate them. The
// profile does: a process may read the career-ops code, and may read and write
// only its own account folder. It cannot open the rest of the home folder, another
// account's folder, the accounts file, the login Keychain, or the loopback ports
// that belong to the gateway and to other accounts.
//
// This is a guardrail, not a virtual machine: the internet, the LAN and unrelated
// loopback services stay reachable. See README.md.
import fs from "node:fs";
import path from "node:path";

/** Personal files a checkout may hold when it doubles as someone's data root. */
const CHECKOUT_PRIVATE = [
  ".env", "cv.md", "article-digest.md", "portals.yml", "voice-dna.md", "data", "documents", "reports", "output",
  "jds", "interview-prep", "writing-samples", "config/profile.yml", "config/cv-facts.json",
  "modes/_profile.md", "modes/_custom.md", "modes/_brief.md", "batch/tracker-additions",
];
/** Programs that act through another process, which would not be sandboxed. */
const ESCAPES = ["/bin/launchctl", "/usr/bin/open", "/usr/bin/osascript", "/usr/bin/security", "/usr/bin/crontab", "/usr/bin/at"];

/** @param {string} value */
const quote = (value) => {
  if (/["\\\n\r\0]/.test(value)) throw new Error(`Unsupported character in path: ${value}`);
  return `"${value}"`;
};
/** @param {string} p */
const real = (p) => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
/** @param {string} p @returns {string[]} */
const ancestors = (p) => (path.dirname(p) === p ? [p] : [p, ...ancestors(path.dirname(p))]);

/**
 * @param {{ home: string, codeRoot: string, accountDir: string, readable: string[], blockedPorts: number[] }} input
 *   `readable`: extra paths under the home folder to allow (the AI CLI, browsers)
 */
export function sandboxProfile({ home, codeRoot, accountDir, readable, blockedPorts }) {
  const code = real(codeRoot);
  const account = real(accountDir);
  const extra = [...new Set(readable.flatMap((p) => [path.resolve(p), real(p)]))];
  const sub = (/** @type {string[]} */ paths) => paths.map((p) => `(subpath ${quote(p)})`).join(" ");
  const lit = (/** @type {string[]} */ paths) => paths.map((p) => `(literal ${quote(p)})`).join(" ");
  const parents = [...new Set([code, account, ...extra].flatMap((p) => ancestors(p)))];
  // Later rules win. Chromium ignores TMPDIR for its own scratch files, so those
  // names, and nothing else, are allowed in the shared temporary folder.
  return `(version 1)
(allow default)
(deny file-read* ${sub(["/Users", real(home), "/Volumes", "/private/tmp"])} (regex #"^/private/var/folders/[^/]+/[^/]+/T/"))
(allow file-read-metadata ${lit(parents)})
(allow file-read* ${sub([code, ...extra])})
(deny file-read* ${sub(CHECKOUT_PRIVATE.map((p) => path.join(code, p)))})
(deny file-write* (subpath "/"))
(allow file-write* (subpath "/dev"))
(allow file-read* file-write* (regex #"^/private/var/folders/[^/]+/[^/]+/T/\\.?(org\\.chromium|com\\.google\\.Chrome)\\."))
(allow file-read* file-write* ${sub([account])})
(deny network-outbound (remote unix-socket))
(allow network-outbound (literal "/private/var/run/mDNSResponder") ${sub([account])})
${blockedPorts.map((port) => `(deny network-outbound (remote ip "localhost:${Number(port)}"))`).join("\n")}
(deny process-exec ${lit(ESCAPES)})
(deny appleevent-send)
`;
}
