import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';

async function plugin(t, name, script) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'guard-start-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const binaryPath = path.join(dir, 'backend');
  await writeFile(binaryPath, `#!${process.execPath}\nprocess.stdin.resume().on('end',()=>process.exit());\n${script}`, { mode: 0o700 });
  // Each import has its own backend state.
  const { default: entry } = await import(`../plugin/index.mjs?${name}`);
  return entry.server({}, { binaryPath, dataDir: dir });
}

async function consoleServer(t, name) {
  const server = createServer((_, res) => res.end(JSON.stringify({ url: `http://${name}/open` })));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

test('a slow first start does not use up the time Magpie gives a plugin', async (t) => {
  const hooks = await plugin(t, 'slow', 'setTimeout(()=>{},60000)');
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const cfg = {};
  let settled = false;
  const done = hooks.config(cfg).then(() => { settled = true; });
  t.mock.timers.tick(9_999);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(settled, false);
  t.mock.timers.tick(1);
  await done;
  assert.equal(cfg.provider['magpie-codex-guard'].name, 'Codex Guard');
  process.emit('exit'); // stops the fake backend
});

test('a failed start is still reported', async (t) => {
  const hooks = await plugin(t, 'failed', 'process.exit(1)');
  await assert.rejects(hooks.config({}), /exit 1/);
});

test('the console follows the backend that took over', async (t) => {
  const [first, second] = [await consoleServer(t, 'first'), await consoleServer(t, 'second')];
  const line = (origin) => JSON.stringify(JSON.stringify({ origin, control: 'c' }) + '\n');
  const hooks = await plugin(t, 'takeover', `process.stdout.write(${line(first)});setTimeout(()=>process.stdout.write(${line(second)}),300)`);
  const local = hooks.auth.methods[1];
  assert.equal((await local.authorize()).url, 'http://first/open');
  await new Promise((resolve) => setTimeout(resolve, 800));
  assert.equal((await local.authorize()).url, 'http://second/open');
  process.emit('exit');
});
