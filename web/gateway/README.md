# Account gateway

Puts career-ops behind a sign-in page so a few people you trust can use one Mac
from anywhere. Each account gets its own dashboard process, data folder and Claude
login. macOS only: it relies on the system sandbox.

If you only use career-ops on your own computer, you do not need this; `npm start`
is unchanged.

## Set up

Keep the checkout that serves the site outside `~/Documents`, `~/Desktop` and
`~/Downloads`. macOS blocks background services from those folders until someone
answers a prompt on the Mac's own screen. A separate clone, such as
`~/career-ops-live`, also keeps the site up while you work in another checkout.

Run `npm install` in the checkout's root, then from `web/`, after its own install
and `npm run build`:

```bash
node gateway/cli.mjs init --origin https://jobs.example.com
node gateway/cli.mjs add-user you@example.com --admin   # asks for a password
node gateway/cli.mjs add-user friend@example.com
node gateway/cli.mjs install-service                    # starts at login, restarts on a crash
```

The gateway listens on `127.0.0.1:41000` only. Point a tunnel that provides HTTPS
at `http://localhost:41000`; with Cloudflare Tunnel that is the public hostname's
service URL. Do not forward a router port to it.

Then each person signs in and selects **Connect Claude** on `/_account`. Admins
manage accounts at `/_account/admin`: add, disable, delete, set a password, sign
out everywhere, restart, and recent activity.

To use an account's data from a terminal too, put its folder in the checkout's
`.career-ops-data` marker:

```bash
node gateway/cli.mjs data-dir you@example.com > ../.career-ops-data
```

After updating career-ops, run `npm run build` and `node gateway/cli.mjs install-service`.

## What keeps accounts apart

Everything lives in `~/.career-ops-gateway`, outside the checkout, readable only by
your macOS user. Each account's processes start with a clean environment inside a
sandbox that lets them read the career-ops code and read and write their own
folder. They cannot open the rest of your home folder, another account's files, the
Keychain, the accounts file, or another account's port.

Know the limits before you share a link:

- It is a guardrail, not a virtual machine. An account can still reach the internet,
  your local network and other services on this Mac. Only add people you trust.
- A password is the only factor. Use long ones, or add a second check in front, such
  as Cloudflare Access. Ten failed attempts pause an account for 15 minutes.
- The Mac's owner can read every account's files.
- **Apply** opens its browser window on the Mac itself, not on the visitor's device.
- Updating career-ops from the web page is blocked; update from a terminal.
- The scheduled-scan worker (`install-scan-schedule.sh`) serves one data folder: the
  one in the marker.
