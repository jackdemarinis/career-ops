// @ts-check
// The gateway's own pages: plain server-rendered HTML with no scripts, so the
// policy sent with them can forbid scripts entirely.
import { MIN_PASSWORD_LENGTH } from "./passwords.mjs";

/** @param {unknown} v */
export const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const CSS = `:root{color-scheme:light dark;--bg:light-dark(#f6f6f4,#161716);--card:light-dark(#fff,#1f2120);--line:light-dark(#dcdcd6,#383b39);--ink:light-dark(#1c1e1d,#eceeec);--dim:light-dark(#5d625f,#a3a9a5);--go:light-dark(#1f6b4a,#7fd0a8);--bad:light-dark(#a32a20,#ff9d93)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:46rem;margin:0 auto;padding:2.5rem 1rem;display:grid;gap:1.25rem}main.narrow{max-width:24rem;padding-top:14vh}
h1{font-size:1.5rem;margin:0}h2{font-size:1.05rem;margin:0 0 .6rem}p{margin:.4rem 0}.dim{color:var(--dim)}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.1rem}
label{display:block;margin:.6rem 0;font-size:.92rem}input,select{display:block;width:100%;margin-top:.25rem;padding:.55rem;font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:6px}
button,.button{display:inline-block;margin:.4rem .4rem 0 0;padding:.5rem .9rem;font:inherit;border-radius:6px;border:1px solid var(--line);background:transparent;color:inherit;cursor:pointer;text-decoration:none}
.go{background:var(--go);border-color:var(--go);color:var(--card)}.ok{color:var(--go)}.bad{color:var(--bad)}a{color:var(--go)}
nav{display:flex;flex-wrap:wrap;gap:1rem;align-items:center}nav form{margin-left:auto}nav button{margin:0}
.log{font-size:.85rem;overflow-x:auto}.log td{padding:.15rem .8rem .15rem 0;white-space:nowrap}h2,.wrap{overflow-wrap:anywhere}`;

/** @param {string} title @param {string} body */
export function page(title, body, narrow = false) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title><style>${CSS}</style></head><body><main${narrow ? ' class="narrow"' : ""}>${body}</main></body></html>`;
}

/** @param {string} [text] @param {boolean} [bad] */
const notice = (text, bad) => (text ? `<p role="status" class="${bad ? "bad" : "ok"}">${esc(text)}</p>` : "");

/** @param {import("./store.mjs").User} user */
const nav = (user) => `<nav><a class="button go" href="/">Open career-ops</a><a href="/_account">Account</a>${user.role === "admin" ? '<a href="/_account/admin">Admin</a>' : ""}<form method="post" action="/_account/logout"><button>Sign out</button></form></nav>`;

/** @param {{ error?: string, next?: string, email?: string }} v */
export const loginPage = ({ error, next = "", email = "" }) => page("Sign in", `<h1>Sign in to career-ops</h1><section>${notice(error, true)}
<form method="post" action="/_account/login"><input type="hidden" name="next" value="${esc(next)}">
<label>Email<input name="email" type="email" autocomplete="username" required autofocus value="${esc(email)}"></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button class="go">Sign in</button></form></section>`, true);

/** @param {{ user: import("./store.mjs").User, claude: { connected: boolean, email: string | null }, link: string | null, message?: string, error?: string }} v */
export const accountPage = ({ user, claude, link, message, error }) => page("Your account", `${nav(user)}<h1>Your account</h1><p class="dim wrap">${esc(user.email)}</p>${notice(message)}${notice(error, true)}
<section><h2>Claude</h2>${claude.connected
  ? `<p class="ok wrap">Connected${claude.email ? ` as ${esc(claude.email)}` : ""}</p><p class="dim">AI features on this account use this Claude login only.</p><form method="post" action="/_account/claude/disconnect"><button>Disconnect</button></form>`
  : link
    ? `<ol><li><a href="${esc(link)}" target="_blank" rel="noopener noreferrer">Sign in to Claude</a> with your own Claude account (opens a new tab).</li><li>Copy the code Claude shows you and paste it here within 10 minutes.</li></ol><form method="post" action="/_account/claude/finish"><label>Code<input name="code" required autocomplete="off" spellcheck="false"></label><button class="go">Connect</button></form><form method="post" action="/_account/claude/begin"><button>Get a new link</button></form>`
    : `<p>Not connected. AI features need your own Claude account.</p><form method="post" action="/_account/claude/begin"><button class="go">Connect Claude</button></form>`}</section>
<section><h2>Change password</h2><form method="post" action="/_account/password">
<label>Current password<input name="current" type="password" autocomplete="current-password" required></label>
<label>New password (at least ${MIN_PASSWORD_LENGTH} characters)<input name="password" type="password" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" required></label>
<button>Change password</button></form><p class="dim">This signs you out on every other device.</p></section>`);

const when = (/** @type {number | null} */ t) => (t ? new Date(t).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" }) : "never");

/** @param {{ user: import("./store.mjs").User, rows: Array<{ user: import("./store.mjs").User, up: boolean, connected: boolean, sessions: number }>, audit: Array<Record<string, string>>, message?: string, error?: string }} v */
export const adminPage = ({ user, rows, audit, message, error }) => page("Admin", `${nav(user)}<h1>Accounts</h1>${notice(message)}${notice(error, true)}
<p class="dim">Every change here asks for your own password.</p>
${rows.map(({ user: u, up, connected, sessions }) => {
  const self = u.id === user.id;
  const actions = [
    ["restart", "Restart their career-ops"], ["signout", "Sign out everywhere"], ["unlock", "Clear failed sign-ins"], ["password", "Set new password"],
    ...(self ? [] : [[u.disabled ? "enable" : "disable", u.disabled ? "Enable account" : "Disable account"], u.role === "admin" ? ["demote", "Remove admin"] : ["promote", "Make admin"], ["delete", "Delete account (files are kept)"]]),
  ];
  return `<section><h2>${esc(u.email)}</h2><p>${u.role === "admin" ? "Admin" : "Member"} · ${u.disabled ? '<span class="bad">Disabled</span>' : up ? '<span class="ok">Running</span>' : '<span class="bad">Not running</span>'} · Claude ${connected ? "connected" : "not connected"} · ${sessions} signed-in ${sessions === 1 ? "device" : "devices"}</p><p class="dim">Last sign-in: ${esc(when(u.lastLoginAt))}</p>
<details><summary>Manage</summary><form method="post" action="/_account/admin/user"><input type="hidden" name="id" value="${esc(u.id)}">
<label>Action<select name="action">${actions.map(([v, t]) => `<option value="${v}">${esc(t)}</option>`).join("")}</select></label>
<label>New password (only for “Set new password”)<input name="password" type="password" autocomplete="new-password"></label>
<label>Your password<input name="confirm" type="password" autocomplete="current-password" required></label><button>Apply</button></form></details></section>`;
}).join("")}
<section><h2>Add an account</h2><form method="post" action="/_account/admin/add"><label>Email<input name="email" type="email" autocomplete="off" required></label>
<label>Password (at least ${MIN_PASSWORD_LENGTH} characters)<input name="password" type="password" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" required></label>
<label>Role<select name="role"><option value="member">Member</option><option value="admin">Admin</option></select></label>
<label>Your password<input name="confirm" type="password" autocomplete="current-password" required></label><button class="go">Add account</button></form></section>
<section><h2>Recent activity</h2><div class="log"><table>${audit.map((a) => `<tr><td>${esc(a.at?.replace("T", " ").slice(0, 19))} UTC</td><td>${esc(a.event)}</td><td>${esc(a.email)}</td><td>${esc(a.ip ?? a.by)}</td></tr>`).join("")}</table></div></section>`);

export const startingPage = () => page("Starting", `<meta http-equiv="refresh" content="3"><h1>Starting your career-ops…</h1><p class="dim">This page reloads by itself. If it stays here, ask the admin to restart your account.</p><p><a href="/_account">Account</a></p>`, true);
