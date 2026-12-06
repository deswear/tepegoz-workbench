'use strict';

/**
 * Cross-platform zero-dependency Node test runner for TEPEGÖZ.
 * Sets NODE_ENV=test and passes explicit sorted file paths (no shell globs).
 */

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const UNIT_DIR = path.join(ROOT_DIR, 'tests', 'unit');

const cliArgs = process.argv.slice(2);
const flagArgs = cliArgs.filter((a) => String(a).startsWith('-'));
const fileArgs = cliArgs.filter((a) => !String(a).startsWith('-'));
const resolvedFiles =
  fileArgs.length > 0
    ? fileArgs
    : fs
        .readdirSync(UNIT_DIR)
        .filter((name) => name.endsWith('.test.js'))
        .sort()
        .map((name) => path.join('tests', 'unit', name));

if (resolvedFiles.length === 0) {
  process.stderr.write('[run-tests] No unit test files found.\n');
  process.exit(1);
}

const hasConcurrencyFlag = flagArgs.some((a) => String(a).startsWith('--test-concurrency'));
const spawnArgs = [
  '--test',
  ...(hasConcurrencyFlag ? [] : ['--test-concurrency=1']),
  ...flagArgs,
  ...resolvedFiles,
];

process.env.NODE_ENV = 'test';

const res = spawnSync(process.execPath, spawnArgs, {
  cwd: ROOT_DIR,
  env: { ...process.env, NODE_ENV: 'test' },
  stdio: 'inherit',
});

if (res.error) {
  process.stderr.write(`[run-tests] Failed to spawn test runner: ${res.error.message}\n`);
  process.exit(1);
}

process.exit(res.status ?? 1);
