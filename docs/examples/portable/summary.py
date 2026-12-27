"""Read one JSON example through EOF and return one inventory summary."""

import json
import os
import sys
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path


def inventory(port, sku, reference):
    with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
        client.request("GET", f"/report/{sku}", headers={
            "Authorization": "Bearer " + os.environ["REPORT_TOKEN"],
            "X-Report": reference,
        })
        response = client.getresponse()
        if response.status != 200:
            raise SystemExit(f"Report request failed with status {response.status}")
        print(response.getheader("X-Trace-ID"), file=sys.stderr)
        data = response.read(4097)
        if len(data) > 4096:
            raise SystemExit("Inventory response too large")
        return json.loads(data)


report = json.load(sys.stdin)
options = report["options"]
port = int(Path("stock.port").read_text())
rows = [inventory(port, item["sku"], options["reference"]) for item in report["items"]]
summary = {"total": sum(row["available"] for row in rows), "warehouse": rows[0]["warehouse"]}
if options["include_location"]:
    summary["location"] = Path.cwd().name
print(json.dumps(summary))
