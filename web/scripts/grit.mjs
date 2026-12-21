#!/usr/bin/env node
// Grit launcher: one command starts Grit (the C log watcher) and the web app, opens the
// browser, and stops both together (Ctrl+C, or when either one exits).
//   npm run app                      build what is missing, start, open http://127.0.0.1:3000/mentor
//   npm run app -- --rebuild         rebuild the web app first (after changing its code)
//   npm run app -- --install-desktop add "Grit" to the applications menu
// Env: GRIT_DIR (the Grit folder with CMakeLists.txt, default: the folder above this web app), PORT (default 3000), GRIT_NO_BROWSER=1,
// and GRIT_DB / GRIT_LOG / XDG_DATA_HOME as Grit itself reads them.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { dbPath, moveDbAside, staleDbReason } from '../lib/mentor/db.ts';

const WEB_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GRIT_DIR = resolve(process.env.GRIT_DIR || join(WEB_DIR, '..')); // web app lives in grit/web
const GRIT_BIN = join(GRIT_DIR, 'build', 'grit');
const PORT = process.env.PORT || '3000';
const URL_ = `http://127.0.0.1:${PORT}/mentor`;
const args = new Set(process.argv.slice(2));

const fail = (msg) => { console.error(`\n[grit] ${msg}`); process.exit(1); };
const say = (msg) => console.log(`[grit] ${msg}`);

function run(cmd, argv, cwd) {
  const r = spawnSync(cmd, argv, { cwd, stdio: 'inherit' });
  if (r.error) fail(`cannot run ${cmd}: ${r.error.message}`);
  if (r.status !== 0) fail(`${cmd} ${argv.join(' ')} failed (exit ${r.status}).`);
}

function installDesktop() {
  const appsDir = join(process.env.XDG_DATA_HOME || join(process.env.HOME, '.local/share'), 'applications');
  mkdirSync(appsDir, { recursive: true });
  const file = join(appsDir, 'grit.desktop');
  // Terminal=true: the window shows what is happening, asks about an old database, and closing it stops everything.
  writeFileSync(file, [
    '[Desktop Entry]', 'Type=Application', 'Name=Grit',
    'Comment=Offline cybersecurity mentor: live attack incidents from your logs',
    `Exec="${process.execPath}" --disable-warning=MODULE_TYPELESS_PACKAGE_JSON "${join(WEB_DIR, 'scripts', 'grit.mjs')}"`,
    `Path=${WEB_DIR}`, 'Terminal=true', 'Icon=utilities-terminal', 'Categories=Education;Security;', '',
  ].join('\n'));
  say(`added ${file}`);
}

async function checkOldDatabase() {
  const path = dbPath();
  const reason = staleDbReason(path);
  if (!reason) return;
  console.log(`\nGrit cannot use the existing database:\n  ${reason}\nIts data is not used by this version.`);
  if (!process.stdin.isTTY) fail(`Rename or move ${path} and start again.`);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const answer = (await rl.question('Rename it (nothing is deleted) and start with a new one? [y/N] ')).trim().toLowerCase();
  rl.close();
  if (answer !== 'y' && answer !== 'yes') fail(`Not changed. Move ${path} yourself, then start again.`);
  say(`renamed to ${moveDbAside(path)}`);
}

async function waitForHealth(children, ms = 60000) {
  for (const end = Date.now() + ms; Date.now() < end;) {
    if (children.some((c) => c.exitCode !== null)) return false;
    try {
      const r = await fetch(`http://127.0.0.1:${PORT}/api/health`);
      if (r.ok && (await r.json()).grit_alive) return true;
    } catch { /* not listening yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

async function main() {
  if (args.has('--install-desktop')) return installDesktop();

  if (!existsSync(join(GRIT_DIR, 'CMakeLists.txt'))) fail(`Grit not found at ${GRIT_DIR}. Set GRIT_DIR to your grit checkout.`);
  await checkOldDatabase(); // cheap and read-only: ask before the slow builds
  say('building Grit (cmake)…');
  // cmake --build re-runs the configure step by itself when CMakeLists.txt changes.
  if (!existsSync(join(GRIT_DIR, 'build', 'CMakeCache.txt'))) {
    run('cmake', ['-S', GRIT_DIR, '-B', join(GRIT_DIR, 'build'), '-DCMAKE_BUILD_TYPE=Release'], GRIT_DIR);
  }
  run('cmake', ['--build', join(GRIT_DIR, 'build'), '--target', 'grit'], GRIT_DIR);
  if (args.has('--rebuild') || !existsSync(join(WEB_DIR, '.next', 'BUILD_ID'))) {
    say('building the web app (next build)…');
    run('npm', ['run', 'build'], WEB_DIR);
  }

  const children = [];
  let stopping = false;
  const stopAll = (code) => {
    if (stopping) return;
    stopping = true;
    say('stopping Grit and the web app…');
    for (const c of children) if (c.exitCode === null) c.kill('SIGTERM');
    const force = setTimeout(() => { for (const c of children) if (c.exitCode === null) c.kill('SIGKILL'); }, 5000);
    Promise.all(children.map((c) => c.exitCode !== null ? null : new Promise((r) => c.once('exit', r))))
      .then(() => { clearTimeout(force); process.exit(code); });
  };
  const start = (name, cmd, argv) => {
    const c = spawn(cmd, argv, { cwd: WEB_DIR, stdio: ['ignore', 'inherit', 'inherit'] });
    c.on('error', (e) => { console.error(`[grit] cannot start ${name}: ${e.message}`); stopAll(1); });
    c.on('exit', (code, sig) => { if (!stopping) { console.error(`[grit] ${name} stopped (${sig ?? `exit ${code}`}).`); stopAll(code || 1); } });
    children.push(c);
  };
  process.on('SIGINT', () => stopAll(0));
  process.on('SIGTERM', () => stopAll(0));
  process.on('SIGHUP', () => stopAll(0)); // terminal window closed

  start('Grit', GRIT_BIN, []);
  start('web app', process.execPath, [join(WEB_DIR, 'node_modules', 'next', 'dist', 'bin', 'next'), 'start', '-H', '127.0.0.1', '-p', PORT]);

  if (!(await waitForHealth(children))) return stopAll(1);
  say(`ready: ${URL_}  (Ctrl+C or close this window to stop)`);
  if (process.env.GRIT_NO_BROWSER !== '1') spawn('xdg-open', [URL_], { stdio: 'ignore', detached: true }).on('error', () => {}).unref();
}

main().catch((e) => fail(e.stack || String(e)));
