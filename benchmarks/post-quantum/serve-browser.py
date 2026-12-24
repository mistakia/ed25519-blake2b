#!/usr/bin/env python3
"""Serve the browser benchmark on the LAN and save each posted report.

    python3 benchmarks/post-quantum/serve-browser.py [--port 8173] [--out-dir DIR] [--bundle FILE]

Serves browser.html at / and the worker bundle at /worker.js, and accepts
POST /results, writing each report to DIR/browser-<time>.json. Open
http://<this host>:<port>/ on the device under test.

Without --bundle it runs `bun build` on browser-worker.mjs, which needs this
repo's node_modules. On a host without them, build the bundle elsewhere with
`bun build benchmarks/post-quantum/browser-worker.mjs --target browser --minify
--outfile worker.js` and pass it with --bundle.

Stdlib Python on purpose: a host firewall that allows Python incoming (the
MacBook's does) needs no change. Plain HTTP on purpose: the page needs no
secure-context API, and nothing secret crosses the wire.
"""

import argparse
import datetime
import json
import os
import shutil
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
MAXIMUM_REPORT_BYTES = 1 << 20

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=8173)
parser.add_argument("--out-dir", default=os.path.join(tempfile.gettempdir(), "pq-bench-browser"))
parser.add_argument("--bundle")
arguments = parser.parse_args()
os.makedirs(arguments.out_dir, exist_ok=True)

bundle = arguments.bundle
if not bundle:
    bun = shutil.which("bun") or os.path.expanduser("~/.bun/bin/bun")
    bundle = os.path.join(arguments.out_dir, "worker.js")
    subprocess.run(
        [bun, "build", os.path.join(HERE, "browser-worker.mjs"), "--target", "browser", "--minify", "--outfile", bundle],
        check=True,
    )


class Handler(BaseHTTPRequestHandler):
    def send_file(self, path, content_type):
        with open(path, "rb") as file:
            body = file.read()
        self.send_response(200)
        self.send_header("content-type", content_type)
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self.send_file(os.path.join(HERE, "browser.html"), "text/html; charset=utf-8")
        if path == "/worker.js":
            return self.send_file(bundle, "text/javascript")
        self.send_error(404)

    def do_POST(self):
        if self.path != "/results":
            return self.send_error(404)
        length = int(self.headers.get("content-length", 0))
        if length > MAXIMUM_REPORT_BYTES:
            return self.send_error(413)
        try:
            report = json.loads(self.rfile.read(length))
        except ValueError as error:
            return self.send_error(400, str(error))
        report["client_address"] = self.client_address[0]
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H-%M-%S-%fZ")
        file = os.path.join(arguments.out_dir, f"browser-{stamp}.json")
        with open(file, "w") as out:
            json.dump(report, out, indent=2)
        print(f"saved {file} from {report['client_address']}: {report.get('runtime')}", flush=True)
        self.send_response(204)
        self.end_headers()


print(f"serving on port {arguments.port}, reports to {arguments.out_dir}", flush=True)
ThreadingHTTPServer(("", arguments.port), Handler).serve_forever()
