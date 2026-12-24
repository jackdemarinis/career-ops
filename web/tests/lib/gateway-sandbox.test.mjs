import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { sandboxProfile } from "../../gateway/sandbox.mjs";

test("paths that could break out of the profile are refused", () => {
  assert.throws(() => sandboxProfile({ home: '/h"', codeRoot: "/c", accountDir: "/a", readable: [], blockedPorts: [] }), /Unsupported/);
});

// sandbox-exec cannot nest, so skip where this suite is itself sandboxed.
const usable = process.platform === "darwin" && spawnSync("/usr/bin/sandbox-exec", ["-p", "(version 1)(allow default)", "/usr/bin/true"]).status === 0;

test("an account is held to its own folder and ports", { skip: !usable }, async () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "sandbox-test-")));
  const make = (name, text = "x") => {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
    return file;
  };
  const files = { mine: make("home/gw/users/a/f"), other: make("home/gw/users/b/f"), accounts: make("home/gw/accounts.json"), key: make("home/.ssh/id"), code: make("home/code/scan.mjs"), cv: make("home/code/cv.md") };
  const server = http.createServer((_, res) => res.end("hi"));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const profile = path.join(root, "a.sb");
  fs.writeFileSync(profile, sandboxProfile({ home: path.join(root, "home"), codeRoot: path.join(root, "home/code"), accountDir: path.join(root, "home/gw/users/a"), readable: [], blockedPorts: [port] }));
  const ok = (...cmd) => spawnSync("/usr/bin/sandbox-exec", ["-f", profile, ...cmd], { cwd: "/" }).status === 0;
  try {
    assert.ok(ok("/bin/cat", files.mine));
    assert.ok(ok("/usr/bin/touch", files.mine));
    assert.ok(ok("/bin/cat", files.code));
    assert.ok(!ok("/usr/bin/touch", files.code), "code is read-only");
    for (const name of ["other", "accounts", "key", "cv"]) assert.ok(!ok("/bin/cat", files[name]), `${name} must be unreadable`);
    assert.ok(!ok("/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", String(port)), "blocked port must be unreachable");
    assert.ok(!ok("/bin/launchctl", "version"));
  } finally {
    server.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
