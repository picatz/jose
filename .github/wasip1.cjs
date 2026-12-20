// Go captures example output in /tmp on WebAssembly. Give each trusted
// test binary its own scratch directory and propagate its WASI exit code.
'use strict';

const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { WASI } = require('node:wasi');

const scratch = mkdtempSync(join(tmpdir(), 'jose-wasi-'));
try {
  const wasi = new WASI({
    version: 'preview1',
    args: process.argv.slice(2),
    preopens: { '/tmp': scratch },
    returnOnExit: true,
  });
  const mod = new WebAssembly.Module(readFileSync(process.argv[2]));
  const instance = new WebAssembly.Instance(mod, wasi.getImportObject());
  process.exitCode = wasi.start(instance);
} finally {
  rmSync(scratch, { recursive: true });
}
