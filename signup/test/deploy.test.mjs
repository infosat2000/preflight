// deploy.sh のテスト。偽の npx を使い、Cloudflare には接続しない。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SIGNUP = fileURLToPath(new URL("..", import.meta.url));

// 渡された --var を覚えておき、読み返しのときにその値を返す。STALE があれば、その値で上書きして返す
const FAKE_NPX = `#!/usr/bin/env node
const fs = require("fs");
const args = process.argv.slice(2);
const log = process.env.FAKE_LOG;
if (args[1] === "deploy") {
  fs.writeFileSync(log, JSON.stringify({ args, mode: process.env.PREFLIGHT_DEPLOY }));
} else if (args[1] === "deployments") {
  console.log(JSON.stringify({ versions: [{ version_id: "v-new", percentage: 100 }] }));
} else if (args[1] === "versions" && args[3] === "v-new") {
  const sent = JSON.parse(fs.readFileSync(log, "utf8")).args.filter((a, i, all) => all[i - 1] === "--var");
  const vars = Object.fromEntries(sent.map((v) => [v.slice(0, v.indexOf(":")), v.slice(v.indexOf(":") + 1)]));
  Object.assign(vars, JSON.parse(process.env.STALE || "{}"));
  const bindings = Object.entries(vars).map(([name, text]) => ({ type: "plain_text", name, text }));
  console.log(JSON.stringify({ resources: { bindings: [...bindings, { type: "secret_text", name: "TOKEN_SECRET" }] } }));
} else process.exit(9);
`;

function run(t, args, { toml = (s) => s, worker = "", env = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "deploy-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const f of ["deploy.sh", "src"]) cpSync(join(SIGNUP, f), join(dir, f), { recursive: true });
  writeFileSync(join(dir, "wrangler.toml"), toml(readFileSync(join(SIGNUP, "wrangler.toml"), "utf8")));
  mkdirSync(join(dir, "test"));
  writeFileSync(join(dir, "test/worker.test.mjs"), worker);
  mkdirSync(join(dir, "bin"));
  writeFileSync(join(dir, "bin/npx"), FAKE_NPX, { mode: 0o755 });
  const log = join(dir, "deploy.json");
  const base = { ...process.env, PATH: `${join(dir, "bin")}:${process.env.PATH}`, FAKE_LOG: log, DEPLOY_WAIT: "0" };
  for (const k of ["NODE_TEST_CONTEXT", "PREFLIGHT_DEPLOY", "WRANGLER_COMMAND"]) delete base[k];
  const r = spawnSync("sh", [join(dir, "deploy.sh"), ...args], { cwd: tmpdir(), env: { ...base, ...env }, encoding: "utf8" });
  const deployed = existsSync(log) ? JSON.parse(readFileSync(log, "utf8")) : null;
  return { code: r.status, out: r.stdout + r.stderr, deployed, vars: deployed?.args.filter((a, i, all) => all[i - 1] === "--var") };
}
const setVar = (name, value) => (s) => s.replace(new RegExp(`^${name} *= *"[^"]*"`, "m"), `${name} = "${value}"`);

test("live passes every production value and confirms what is running", (t) => {
  const r = run(t, ["live"], { toml: setVar("NEWS", "1.2.0") });
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(r.vars, [
    "SEND_MODE:live", "SOURCE_URL:https://github.com/infosat2000/preflight",
    "ALLOWED_ORIGINS:https://blackboxblast.com", "NEWS:1.2.0", "TEST_ADDRESS:",
  ]);
  assert.equal(r.deployed.mode, "live");
  assert.match(r.out, /確かめました: live/);
});

test("live works with news turned off", (t) => {
  const r = run(t, ["live"], { toml: setVar("NEWS", "") });
  assert.equal(r.code, 0, r.out);
  assert.ok(r.vars.includes("NEWS:"));
});

test("check never deploys for real", (t) => {
  const r = run(t, ["check"]);
  assert.equal(r.code, 0, r.out);
  assert.ok(r.deployed.args.includes("--dry-run"));
});

test("dry-run turns sending off and confirms it", (t) => {
  const r = run(t, ["dry-run"]);
  assert.equal(r.code, 0, r.out);
  assert.deepEqual(r.vars, ["SEND_MODE:dry-run"]);
  assert.match(r.out, /確かめました: dry-run/);
});

test("stops before deploying when the mode is missing or something is wrong", (t) => {
  for (const [args, opts] of [
    [[], {}],
    [["prod"], {}],
    [["live"], { toml: setVar("TEST_ADDRESS", "me@example.com") }],
    [["live"], { toml: setVar("NEWS", "9.9.9") }],
    [["live"], { worker: "throw new Error('broken')" }],
  ]) {
    const r = run(t, args, opts);
    assert.notEqual(r.code, 0, r.out);
    assert.equal(r.deployed, null, `deployed with ${JSON.stringify(args)}`);
  }
});

test("fails when the running values differ from what was asked", (t) => {
  const r = run(t, ["live"], { env: { STALE: '{"SEND_MODE":"dry-run"}' } });
  assert.equal(r.code, 1);
  assert.match(r.out, /違う値: SEND_MODE/);
});

test("guard blocks a bare wrangler deploy, and wrangler.toml calls it", (t) => {
  const guard = (env) => run(t, ["guard"], { env }).code;
  assert.equal(guard({ WRANGLER_COMMAND: "deploy" }), 1);
  assert.equal(guard({ WRANGLER_COMMAND: "versions upload" }), 1);
  assert.equal(guard({}), 1);
  assert.equal(guard({ WRANGLER_COMMAND: "dev" }), 0);
  assert.equal(guard({ WRANGLER_COMMAND: "deploy", PREFLIGHT_DEPLOY: "live" }), 0);
  assert.match(readFileSync(join(SIGNUP, "wrangler.toml"), "utf8"), /^\[build\]\ncommand = "sh \.\/deploy\.sh guard"/m);
});
