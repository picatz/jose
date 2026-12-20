"""Run separately linked verification apps in Chromium workers and Node WASI."""
import argparse
import errno
import gzip
import json
import os
import subprocess
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIBS = ['picatz', 'golang-jwt', 'go-jose', 'jwx', 'bearer']
PAGE = b"""<!doctype html><script type="module">
const results = {};
for (const job of await (await fetch('jobs')).json()) {
  const worker = new Worker('worker.js');
  results[job.lib] = await new Promise(resolve => {
    worker.onmessage = e => resolve(e.data);
    worker.onerror = e => resolve('ERROR ' + e.message);
    worker.postMessage(job);
  });
  worker.terminate();
}
await fetch('results', {method:'POST', body:JSON.stringify(results)});
</script>"""


@contextmanager
def browser_profile():
    # Chromium helpers can finish writing after the parent has exited.
    profile = tempfile.TemporaryDirectory()
    try:
        yield profile.name
    finally:
        for attempt in range(6):
            try:
                profile.cleanup()
                break
            except OSError as err:
                if err.errno != errno.ENOTEMPTY or attempt == 5:
                    raise
                time.sleep(0.1 * (attempt + 1))


def browser(directory, fixtures, jobs):
    assets = {
        '/': ('text/html', PAGE),
        '/fixtures': ('text/plain', fixtures),
        '/jobs': ('application/json', json.dumps(jobs).encode()),
        '/worker.js': ('text/javascript', (HERE / 'worker.js').read_bytes()),
        '/wasm_exec.js': ('text/javascript', (directory / 'wasm_exec.js').read_bytes()),
    }
    for job in jobs:
        name = job['lib'] + '.wasm'
        assets['/' + name] = ('application/wasm', (directory / name).read_bytes())

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in assets:
                return self.send_error(404)
            mime, data = assets[self.path]
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            size = int(self.headers.get('Content-Length', 0))
            if self.path != '/results' or not 0 < size <= 1_000_000:
                return self.send_error(400)
            data = self.rfile.read(size)
            self.send_response(204)
            self.end_headers()
            self.server.results = json.loads(data)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server, browser_profile() as profile:
        server.timeout = 1
        server.results = None
        url = f'http://127.0.0.1:{server.server_port}/'
        cmd = [os.getenv('CHROME', 'chromium'), '--headless', '--disable-gpu',
               '--no-first-run', '--user-data-dir=' + profile, url]
        with subprocess.Popen(cmd) as process:
            try:
                deadline = time.monotonic() + 240
                while server.results is None:
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Chromium failed or timed out')
                    server.handle_request()
                return server.results
            finally:
                process.terminate()


def report(directory, name, text, samples):
    counts = Counter()
    data = (directory / (name + '.wasm')).read_bytes()
    target, lib = name.split('-', 1)
    print(f'BenchmarkSize/host={target}/lib={lib} 1 {len(data)} wasm-B '
          f'{len(gzip.compress(data, mtime=0))} gzip-B')
    for row in text.splitlines():
        if row.startswith('ERROR'):
            raise RuntimeError(name + ': ' + text)
        alg, kind, *numbers = row.split()
        size, n, ns, allocated, mallocs = map(int, numbers)
        counts[alg, kind] += 1
        print(f'BenchmarkVerify/host={target}/alg={alg}/case={kind}/lib={lib} '
              f'{n} {ns/n:.1f} ns/op {allocated/n:.1f} B/op '
              f'{mallocs/n:.2f} allocs/op {size} token-B')
    algorithms = ['ES256', 'RS256', 'EdDSA']
    if name.endswith(('-picatz', '-go-jose', '-bearer')):
        algorithms += ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
    expected = {(alg, kind): samples for alg in algorithms for kind in ('valid', 'expired')}
    if counts != expected:
        raise RuntimeError(f'{name}: unexpected samples {counts}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--reverse', action='store_true', help='reverse application order')
    parser.add_argument('--samples', type=int, default=7)
    parser.add_argument('--target', choices=['js', 'wasip1', 'both'], default='both')
    args = parser.parse_args()
    if args.samples < 1:
        parser.error('samples must be positive')
    directory = args.directory.resolve()
    libs = LIBS[::-1] if args.reverse else LIBS
    fixtures = subprocess.check_output([directory / 'fixture'])
    if args.target != 'js':
        for lib in libs:
            name = 'wasip1-' + lib
            cmd = ['node', '--stack-size=8192', HERE.parents[1] / '.github/wasip1.cjs',
                   directory / (name + '.wasm'), str(args.samples)]
            with tempfile.TemporaryFile() as source:
                source.write(fixtures)
                source.seek(0)
                text = subprocess.check_output(cmd, stdin=source, text=True)
            report(directory, name, text, args.samples)
    if args.target != 'wasip1':
        jobs = [dict(lib='js-' + lib, samples=args.samples) for lib in libs]
        results = browser(directory, fixtures, jobs)
        for job in jobs:
            name = job['lib']
            report(directory, name, results[name], args.samples)


if __name__ == '__main__':
    main()
