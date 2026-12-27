"""Loopback demo inventory. Use a disposable REPORT_TOKEN for this example."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Inventory(BaseHTTPRequestHandler):
    warehouse = "north"
    trace_id = "local-stock"
    quantities = {"A1": 7, "B2": 13}

    def do_GET(self):
        prefix, _, sku = self.path.rpartition("/")
        if prefix not in ("/stock", "/report") or sku not in self.quantities:
            self.send_error(404)
            return
        if prefix == "/report" and (
            self.headers.get("Authorization") != "Bearer " + self.server.token
            or not self.headers.get("X-Report")
        ):
            self.send_error(403)
            return
        body = json.dumps({
            "sku": sku, "available": self.quantities[sku], "warehouse": self.warehouse
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Trace-ID", self.trace_id)
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 8088), Inventory) as server:
        server.token = os.environ["REPORT_TOKEN"]
        server.serve_forever()
