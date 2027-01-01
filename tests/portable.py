"""Exercise portable tools and reviewed editions with one Hub and two Nodes."""

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import HTTPServer
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "docs/examples/portable"
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(EXAMPLES))
from stock_server import Inventory
from profiles import check_profiles, check_projection, check_retention, digest, read, upstream_server

CLI = os.environ["EFFERIAN_CLI_BIN"]
HUB = os.environ["EFFERIAN_HUB_BIN"]
NODE = os.environ["EFFERIAN_NODE_BIN"]
ENV = {"PATH": "/usr/bin:/bin"}
HUB_DB = "hub/hub.sqlite3"
INPUT, OUTPUT, DIAGNOSTIC, SECRET, ROTATED = (secrets.token_hex(18) for _ in range(5))
JOBS_TOKEN, JOBS_ROTATED = (secrets.token_hex(18) for _ in range(2))


def private_markers():
    # The marker can start at any offset within a base64-encoded stream.
    for value in (INPUT, OUTPUT, DIAGNOSTIC, SECRET, ROTATED, JOBS_TOKEN, JOBS_ROTATED):
        raw = value.encode()
        yield raw
        for offset in range(3):
            yield base64.b64encode(raw[offset:offset + 30])


MARKERS = tuple(private_markers())


def check_private(data, location):
    assert not any(marker in data for marker in MARKERS), f"Private value found in {location}"


def check_disk():
    for path in Path().rglob("*"):
        # Inputs belong to the author. All service state, logs and prepared
        # artifacts are checked, including SQLite sidecars and ephemeral files.
        if path.parts[0] != "source" and path.is_file():
            check_private(path.read_bytes(), path)


class Probe(Inventory):
    warehouse = OUTPUT
    trace_id = DIAGNOSTIC

    def do_GET(self):
        self.server.calls.append(self.path)
        if self.path.startswith("/report/"):
            assert self.headers.get("X-Report") == INPUT
        if self.path == "/report/B2":
            # The first response has already produced stderr. Hold the second
            # response so the ephemeral script must still be present.
            [script] = Path().glob("node-*/ephemeral/scripts/*/script-*")
            assert script.stat().st_mode & 0o777 == 0o600
            assert script.read_bytes() == Path("source/summary.py").read_bytes()
            check_disk()
            self.server.inspections += 1
        super().do_GET()

    def log_message(self, *args):
        pass


def run(program, *args, data=None, env=ENV, reject=False):
    result = subprocess.run(
        [program, *args], input=data, capture_output=True, timeout=30, env=env
    )
    check_private(result.stderr, "diagnostics")
    check_projection(result.stderr)
    if data:
        assert data.strip() not in result.stderr, "Credential appeared in diagnostics"
    assert result.returncode == int(reject), (
        f"{Path(program).name} {args} exited {result.returncode}: {result.stderr.decode()}"
    )
    if reject:
        assert not result.stdout
        return result.stderr.decode()
    return result.stdout


def cli(*args, config="cli", reject=False, **kwargs):
    output = run(CLI, "--config-dir", config, "-o", "json", *args, reject=reject, **kwargs)
    if reject:
        return output
    if args[0] == "test" or "--sensitive" in args:
        assert all(value.encode() not in output for value in (
            INPUT, SECRET, ROTATED, JOBS_TOKEN, JOBS_ROTATED
        ))
    else:
        check_private(output, args[0])
        check_projection(output)
    return json.loads(output)


def wait_for(predicate, process=None):
    until = time.monotonic() + 15
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        assert process is None or process.poll() is None, "Service stopped unexpectedly"
        time.sleep(0.03)
    raise AssertionError("Timed out waiting for fixture state")


@contextmanager
def serve(binary, name, *options):
    service = "HUB" if binary == HUB else "NODE"
    env = {**ENV, f"EFFERIAN_{service}_ALLOWED_EGRESS_CIDRS": "127.0.0.1/32"}
    with open(f"{name}.log", "ab") as log:
        process = subprocess.Popen(
            [binary, "serve", "--state-dir", name, *options],
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            assert process.returncode == 0, f"{name} exited {process.returncode}"


def rows(db, sql, *params):
    with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        return conn.execute(sql, params).fetchall()


def snapshot(*exclude):
    with closing(sqlite3.connect(f"file:{HUB_DB}?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        return {
            table: conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()
            for (table,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
            if table not in exclude
        }


def example(slug):
    return read(f"source/{slug}.example.json")


class Hub:
    cli = staticmethod(cli)
    snapshot = staticmethod(snapshot)

    def __init__(self, process, token):
        listener = wait_for(
            lambda: re.search(r"Hub listening on (127\.0\.0\.1:\d+)", Path("hub.log").read_text()),
            process,
        )
        self.address = listener[1]
        self.token = token.decode().strip()
        cli("auth", "login", "--hub", f"http://{self.address}", "--token-stdin", data=token)
        status = cli("status")
        self.pins = {key: status["admin_status"][key] for key in ("hub_id", "history_id")}
        self.admin = status["identity"]["principal"]["principal_id"]

    @staticmethod
    def rows(sql, *params):
        return rows(HUB_DB, sql, *params)

    def api(self, method, path, body=None, *, status=200, token=None, discard=False):
        headers = {
            "Authorization": "Bearer " + (token or self.token),
            "X-Efferian-Contract": "2",
            "X-Efferian-Hub": self.pins["hub_id"],
            "X-Efferian-History": self.pins["history_id"],
            "Content-Type": "application/json",
        }
        with closing(HTTPConnection(self.address, timeout=15)) as conn:
            raw = json.dumps(body) if body is not None else None
            conn.request(method, "/v1/" + path, raw, headers)
            response = conn.getresponse()
            assert response.getheader("Cache-Control") == "no-store"
            allowed = status if isinstance(status, tuple) else (status,)
            assert response.status in allowed, (method, path, response.status, allowed)
            if discard:
                # The commit is durable, but the client never reads the edition ID.
                response.close()
                return
            data = response.read()
            if response.status >= 400:
                assert response.getheader("Content-Type").startswith("application/problem+json")
                check_private(data, "problem")
            if path.startswith(("profiles/", "upstreams/")):
                check_private(data, "publication and discovery APIs")
                check_projection(data)
            if isinstance(status, tuple):
                return response.status, json.loads(data)
            return json.loads(data)

    def enroll(self, label):
        ticket = run(CLI, "--config-dir", "cli", "node", "enroll", label, "--tag", "stock")
        registration = run(
            NODE, "enroll", "--state-dir", label, "--hub", f"http://{self.address}",
            "--hub-id", self.pins["hub_id"], "--history-id", self.pins["history_id"],
            "--token-stdin", data=ticket,
        )
        return dict(line.split("=", 1) for line in registration.decode().splitlines())["node_id"]


def validate_offline():
    shutil.copytree(EXAMPLES, "source")
    original = Path("source/summary.example.json")
    original.write_text(original.read_text().replace("demo-1", INPUT))
    deployment = Path("source/deployment.yaml")
    stock = Path("source/stock.yaml")
    # No HOME, config directory, credentials, running Hub or target interpreter.
    baseline = deployment.read_text()
    deployment.write_text(baseline.replace("/usr/bin/python3", "/missing/python"))
    output = run(CLI, "check", "-o", "json", "-f", deployment)
    check_private(output, "check")
    checked = json.loads(output)
    assert [entry["slug"] for entry in checked["operations"]] == ["stock", "summary"]
    assert checked["operations"][1]["summary"]["action"]["interpreter"] == "/missing/python"
    deployment.write_text(baseline)
    valid = stock.read_text()
    stock.write_text(valid.replace("name: sku", "name: item"))
    error = run(CLI, "check", "-f", deployment, reject=True)
    assert "stock" in error and "/candidate/definition/spec/path_segments/1/name" in error
    stock.write_text(valid)


def bind(label, node, python, port):
    work = Path(f"worker-{label}").absolute()
    work.mkdir()
    (work / "stock.port").write_text(f"{port}\n")
    deployment = Path(f"source/{label}.yaml")
    template = Path("source/deployment.yaml").read_text()
    deployment.write_text(
        template.replace("node_0123456789ab7def8123456789abcdef", node)
        .replace("/srv/worker-a", str(work))
        .replace("/usr/bin/python3", str(python))
        .replace(":8088", f":{port}")
    )
    return work


def put_secret(secret, *condition):
    payload = {"kind": "secret_kv", "entries": {"token": secret}}
    result = cli(
        "account", "put", "report-reader", "--shared", "--secret-from", "env:ACCOUNT",
        *condition, env={**ENV, "ACCOUNT": json.dumps(payload)},
    )
    assert result["account"] == cli("account", "get", "report-reader", "--shared")
    return result


def direct_candidate(port, node):
    return {
        "kind": "managed",
        "definition": {
            "description": "Read stock by SKU",
            "input_schema": read("source/stock.schema.json"),
            "spec": {
                "kind": "http", "method": "GET", "base_url": f"http://127.0.0.1:{port}",
                "path_segments": [{"kind": "literal", "value": "stock"}, {"kind": "arg", "name": "sku"}],
                "query": {}, "headers": {}, "target_selector": {"kind": "tag", "tag": "stock"},
                "runtime_ms": 10000, "max_output_bytes": 65536,
            },
        },
        "example": example("stock"),
        "pinned_node_ids": [node],
    }


def plan(label, name):
    before = snapshot()
    path = Path(f"{name}.plan.json")
    result = cli("plan", "-f", f"source/{label}.yaml", "--out", path)
    assert before == snapshot(), "Plan changed Hub state"
    assert result == read(path) and result["kind"] == "plan"
    assert path.stat().st_mode & 0o777 == 0o600
    return result["entries"]


def stage(label, name, suffix=""):
    path = Path(f"{name}{suffix}.json")
    result = cli(
        "stage", "-f", f"source/{label}.yaml", "--plan", f"{name}.plan.json", "--out", path
    )
    assert result == read(path) and result["kind"] == "prepared"
    assert result["prepared_digest"] == digest({
        key: value for key, value in result.items() if key != "prepared_digest"
    })
    assert path.stat().st_mode & 0o777 == 0o600
    assert [entry["slug"] for entry in result["entries"]] == ["stock", "summary"]
    for entry in result["entries"]:
        assert entry["summary"]["kind"] == entry["pins"]["kind"] == "managed"
        [(stored, version, raw)] = rows(
            HUB_DB,
            """SELECT r.definition_digest, t.last_version, r.definition_json
               FROM tools t JOIN tool_revisions r USING(tool_id)
               WHERE t.slug=? AND t.tool_id=? AND r.version=?""",
            entry["slug"], entry["tool_id"], entry["tool_version"],
        )
        definition = json.loads(raw)
        assert version == entry["tool_version"]
        assert stored == entry["definition_digest"] == digest(definition)
        assert entry["example_digest"] == digest(example(entry["slug"]))
        assert definition["spec"]["target_selector"] == {
            "kind": "fixed", "node_ids": entry["pins"]["node_ids"],
        }
        if entry["slug"] == "summary":
            code = Path("source/summary.py").read_bytes()
            assert definition["spec"]["code"].encode() == code
            assert entry["summary"]["action"]["code_sha256"] == hashlib.sha256(code).hexdigest()
    return result["entries"]


def prepare(hub, port, a, b, account):
    before = snapshot()
    # A bad example in the last operation invalidates the entire input.
    report = Path("source/summary.example.json")
    valid = report.read_bytes()
    report.write_text(json.dumps({"items": [{"sku": "A1"}]}))
    error = run(CLI, "--config-dir", "cli", "plan", "-f", "source/a.yaml",
                "--out", "bad.plan.json", reject=True)
    assert "summary" in error and not Path("bad.plan.json").exists()
    report.write_bytes(valid)

    candidate = direct_candidate(port, a)
    spec = candidate["definition"]["spec"]
    spec["path_segments"][1]["name"] = "item"
    conditions = {
        "expected": {"kind": "absent"}, "pins": {"kind": "managed", "node_ids": [a]},
        "proposed_version": 1,
    }
    for method, path, extra in [
        ("POST", "tools/stock/plan", {}), ("PUT", "tools/stock", conditions)
    ]:
        error = hub.api(method, path, {"candidate": candidate, **extra}, status=400)
        assert error["code"] == "invalid_input"
        assert error["extensions"]["path"] == "/candidate/definition/spec/path_segments/1/name"
    spec["path_segments"][1]["name"] = "sku"
    omitted_pin = {k: v for k, v in candidate.items() if k != "pinned_node_ids"}
    expanded = hub.api("POST", "tools/stock/plan", {"candidate": omitted_pin})
    assert expanded["pins"]["node_ids"] == sorted([a, b])
    spec["target_selector"]["tag"] = "other"
    error = hub.api("POST", "tools/stock/plan", {"candidate": candidate}, status=409)
    assert error["code"] == "revision_conflict"
    spec["target_selector"]["tag"] = "stock"
    untagged = {k: v for k, v in candidate.items() if k != "kind"}
    for body in [
        {"candidate": untagged, **conditions},
        {"candidate": candidate, **conditions, "pins": {"node_ids": [a]}},
        {"candidate": candidate, "expected": conditions["expected"], "pins": conditions["pins"]},
    ]:
        assert hub.api("PUT", "tools/stock", body, status=400)["code"] == "invalid_input"
    wrong_version = {"candidate": candidate, **conditions, "proposed_version": 2}
    assert hub.api("PUT", "tools/stock", wrong_version, status=409)["code"] == "revision_conflict"
    unknown = dict(candidate, pinned_node_ids=[f"node_{fresh_id()}"])
    error = hub.api("POST", "tools/stock/plan", {"candidate": unknown}, status=409)
    assert error["code"] == "revision_conflict"
    assert before == snapshot()

    unchanged = snapshot("tools", "tool_revisions")
    for number, (label, node) in enumerate([("a", a), ("b", b)], 1):
        reviewed = plan(label, label)
        assert [x["proposed_version"] for x in reviewed] == [number, number]
        assert [x["pins"]["node_ids"] for x in reviewed] == [[node], [node]]
        assert reviewed[1]["pins"]["account"] == {
            "account_id": account["account_id"], "kind": "secret_kv", "secret_version": 1,
        }
        if number == 1:
            # Commit only the first entry and discard its response. Retry the
            # whole set from the original absent expectations.
            hub.api("PUT", "tools/stock", {"candidate": candidate, **conditions}, status=201)
            assert rows(HUB_DB, "SELECT slug,last_version FROM tools") == [("stock", 1)]
        saved = stage(label, label)
        assert [x["definition_digest"] for x in saved] == [x["definition_digest"] for x in reviewed]
        assert [x["tool_version"] for x in saved] == [number, number]
        current = snapshot()
        assert stage(label, label, "-retry") == saved
        assert snapshot() == current, "A retry changed state or extended a revision's lifetime"
    assert unchanged == snapshot("tools", "tool_revisions")
    assert rows(HUB_DB, "SELECT count(*) FROM tool_revisions") == [(4,)]
    before = snapshot()
    # Revision 1 exists, but it is no longer the current body for either slug.
    run(CLI, "--config-dir", "cli", "stage", "-f", "source/a.yaml",
        "--plan", "a.plan.json", "--out", "stale.json", reject=True)
    assert not Path("stale.json").exists()
    error = run(CLI, "--config-dir", "cli", "test", "-f", "b.json",
                "--tool", "stock", "--node", b, reject=True)
    assert "node_offline" in error
    assert snapshot() == before


def fresh_id():
    # Keep the random UUID's RFC variant and replace its timestamp and version.
    return f"{time.time_ns() // 1_000_000:012x}7{uuid.uuid4().hex[13:]}"


def exercise(hub, label, node, other):
    for entry in read(f"{label}.json")["entries"]:
        slug = entry["slug"]
        detail = cli("test", "-f", f"{label}.json", "--tool", slug, "--node", node)
        execution = detail["execution_id"]
        assert detail["state"] == "succeeded" and detail["access"] == "available"
        assert detail["invoke_kind"] == "tool_test" and detail["public_name"] == slug
        assert detail["node_id"] == node and detail["caller_principal_id"] == hub.admin
        assert detail["origin_history_id"] == hub.pins["history_id"]
        assert not detail["preview_truncated"]
        for field in ("tool_id", "tool_version", "definition_digest"):
            assert detail[field] == entry[field]
        for field in ("runtime_ms", "max_output_bytes"):
            assert detail[field] == entry["summary"][field]
        assert detail["output_budget"] == {
            k: entry["summary"][k] for k in ("stdout_bytes", "stderr_bytes")
        }
        summary = detail["summary"]
        assert not any(summary[k] for k in ("truncated", "stdout_truncated", "stderr_truncated"))
        payload = detail["payload"]
        request = {
            **hub.pins, "node_id": node, "caller_principal_id": hub.admin,
            "request_id": detail["request_id"], "arguments": example(slug), "wait_ms": 0,
            **{k: entry[k] for k in ("tool_id", "tool_version", "definition_digest")},
        }
        if slug == "stock":
            assert summary["http_status"] == 200 and payload["kind"] == "http"
            assert json.loads(payload["body"]) == {"sku": "A1", "available": 7, "warehouse": OUTPUT}
            assert detail["output_budget"] == {"stdout_bytes": 65536, "stderr_bytes": 0}
            assert "account_id" not in detail
        else:
            request["account"] = entry["pins"]["account"]
            assert detail["account_id"] == request["account"]["account_id"]
            assert detail["credential_version"] == 1 and detail["account_kind"] == "secret_kv"
            assert summary["exit_code"] == 0
            assert detail["output_budget"] == {"stdout_bytes": 49152, "stderr_bytes": 16384}
            assert payload["kind"] == "json_value_and_stderr"
            assert payload["value"] == {"total": 20, "warehouse": OUTPUT, "location": f"worker-{label}"}
            assert payload["stderr"].splitlines() == [DIAGNOSTIC, DIAGNOSTIC]
        assert rows(
            HUB_DB,
            """SELECT tool_version, node_id, credential_version, profile_id, edition_id, result_status
               FROM executions WHERE execution_id=? AND sealed_result_blob IS NOT NULL""",
            execution,
        ) == [(entry["tool_version"], node, detail.get("credential_version"), None, None, "available")]
        wait_for(lambda: rows(
            f"node-{label}/node.sqlite3",
            "SELECT acked_by_hub FROM execution_receipts WHERE execution_id=?", execution,
        ) == [(1,)])
        assert not any(Path(f"node-{label}/ephemeral/scripts").iterdir())
        check_disk()
        withheld = dict(detail, access="withheld")
        del withheld["payload"]
        assert cli("execution", "get", execution) == withheld
        assert cli("execution", "get", execution, "--sensitive") == detail
        path = f"tools/{slug}/test"
        assert hub.api("POST", path, request) == detail
        conflict = hub.api("POST", path, dict(request, arguments={}), status=409)
        assert conflict["code"] == "request_id_conflict"
        stale = hub.api("POST", path, dict(request, history_id=f"hist_{fresh_id()}"), status=409)
        assert stale["code"] == "history_changed"
        wrong_node = dict(request, node_id=other, request_id=fresh_id())
        assert hub.api("POST", path, wrong_node, status=409)["code"] == "revision_conflict"
    return request, detail


def check_access(hub, request, execution):
    cli("principal", "put", "reader", "--kind", "member")
    member = cli("principal", "get", "reader")["principal_id"]
    reader_token = None
    for principal, scope in [(member, []), (hub.admin, ["--withhold-sensitive"])]:
        token = run(
            CLI, "--config-dir", "cli", "token", "create", principal,
            "--label", "limited", "--ttl", "15m", *scope,
        ).decode().strip()
        hub.api("GET", "accounts/report-reader?visibility=shared", status=403, token=token)
        hub.api("POST", "tools/summary/test", request, status=403, token=token)
        hub.api("GET", f"executions/{execution}?sensitive=true", status=403, token=token)
        events = hub.api("GET", "events?limit=100", token=token)
        assert "execution." not in json.dumps(events) and execution not in json.dumps(events)
        if principal == member:
            reader_token = token
    return reader_token


def check_private_profiles(hub, token):
    hub.api("GET", "profiles/reports", status=403, token=token)
    page = hub.api("GET", "events?limit=100&kinds=profile.published", token=token)
    assert page["items"] == []


def check_changes(hub, account, node, request, detail):
    # Only the program changes. The prepared entry from the new revision
    # cannot be combined with a header pointing to the original source.
    code = Path("source/summary.py")
    old_code = code.read_text()
    code.write_text(old_code + "\n# Revised report\n")
    reject = [CLI, "--config-dir", "cli", "test", "--tool", "summary", "--node", node, "-f"]
    run(*reject, "b.json", reject=True)
    plan("b", "code")
    changed = stage("b", "code")
    assert [entry["tool_version"] for entry in changed] == [2, 3]
    mixed = read("b.json")
    mixed["entries"][1] = dict(changed[1], summary=mixed["entries"][1]["summary"])
    Path("mixed.json").write_text(json.dumps(mixed))
    code.write_text(old_code)
    run(*reject, "mixed.json", reject=True)
    code.write_text(old_code + "\n# Revised report\n")

    # The next revision changes just the working directory.
    deployment = Path("source/b.yaml")
    deployment.write_text(deployment.read_text().replace("/worker-b", "/worker-b/new"))
    plan("b", "path")
    moved = stage("b", "path")
    assert [entry["tool_version"] for entry in moved] == [2, 4]
    new_example = example("summary")
    new_example["items"].reverse()
    Path("source/summary.example.json").write_text(json.dumps(new_example))
    plan("b", "example")
    updated = stage("b", "example")
    assert updated[1]["tool_version"] == 4
    assert updated[1]["example_digest"] != moved[1]["example_digest"]

    # Rotate the account of the last entry after reviewing a real change to
    # the first one. Stage must notice the stale pin before its first write.
    stock = Path("source/stock.yaml")
    original = stock.read_text()
    stock.write_text(original.replace("10000", "11000"))
    assert plan("b", "pending")[0]["change"] == "updated"
    rotation = put_secret(ROTATED, "--account-id", account["account_id"], "--secret-version", "1")
    assert rotation["outcome"] == "updated" and rotation["account"]["secret_version"] == 2
    before = snapshot()
    run(CLI, "--config-dir", "cli", "stage", "-f", "source/b.yaml",
        "--plan", "pending.plan.json", "--out", "pending.json", reject=True)
    assert snapshot() == before and not Path("pending.json").exists()
    stock.write_text(original)

    # A new launch with old credentials is stale. An already accepted
    # request remains readable under the same request key.
    run(*reject, "example.json", reject=True)
    stale = hub.api("POST", "tools/summary/test", dict(request, request_id=fresh_id()), status=409)
    assert stale["code"] == "revision_conflict"
    assert hub.api("POST", "tools/summary/test", request) == detail
    plan("b", "rotated")
    rotated = stage("b", "rotated")
    assert rotated[1]["pins"]["account"]["secret_version"] == 2
    assert rotated[1]["tool_version"] == 4


@contextmanager
def worker(label, node, work):
    with serve(NODE, f"node-{label}", "--allowed-cwd-root", work) as process:
        wait_for(lambda: cli("node", "get", node)["live_status"] == "ready", process)
        yield
    wait_for(lambda: cli("node", "get", node)["live_status"] == "offline")


def seed_reviewer():
    # Grant management is closed. Seed a second human administrator only
    # in this fresh offline fixture, then issue a token through the real API.
    principal = f"usr_{fresh_id()}"
    now = time.time_ns() // 1_000_000
    with closing(sqlite3.connect(HUB_DB)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(
            """INSERT INTO principals(principal_id, kind, name, created_at_ms, updated_at_ms)
               VALUES (?, 'admin', 'reviewer', ?, ?)""",
            (principal, now, now),
        )
        conn.execute(
            """INSERT INTO grants(grant_id, principal_id, capability, created_by, created_at_ms)
               VALUES (?, ?, 'admin', ?, ?)""",
            (f"grnt_{fresh_id()}", principal, principal, now),
        )
        conn.execute("UPDATE hub_meta SET access_revision = access_revision + 1")
    return principal


def expire_bodies(node):
    # Move only retention deadlines in the stopped fixture. All references,
    # credentials and IDs are real. No SQL writes compete with the Hub.
    with closing(sqlite3.connect(HUB_DB)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        profile, active = conn.execute(
            "SELECT profile_id, active_edition_id FROM profiles WHERE slug='reports'"
        ).fetchone()
        expired, = conn.execute(
            "SELECT edition_id FROM profile_editions WHERE profile_id=? AND version=1", (profile,)
        ).fetchone()
        reader, = conn.execute("SELECT principal_id FROM principals WHERE name='reader'").fetchone()
        actor, = conn.execute("SELECT principal_id FROM principals WHERE name='admin'").fetchone()
        upstream, = conn.execute("SELECT upstream_id FROM upstreams WHERE slug='ci'").fetchone()
        for edition, target, external in ((expired, node, None), (active, node, None), (None, None, upstream)):
            conn.execute(
                """INSERT INTO grants(grant_id,principal_id,profile_id,edition_id,follow,node_id,
                   upstream_id,capability,created_by,created_at_ms) VALUES (?,?,?,?,?,?,?,'invoke',?,?)""",
                (f"grnt_{fresh_id()}", reader, profile, edition, edition is None, target, external,
                 actor, time.time_ns() // 1_000_000),
            )
        limit = {
            "profile_id": profile, "edition": {"kind": "edition", "edition_id": expired},
            "target": {"kind": "node", "node_id": node}, "capability": "invoke",
        }
        conn.execute(
            "UPDATE auth_tokens SET limits_json=? WHERE principal_id=?",
            (json.dumps([limit]), reader),
        )
        conn.execute("UPDATE hub_meta SET access_revision = access_revision + 1")
        conn.execute("UPDATE profile_editions SET archive_expires_at_ms=0 WHERE archive_expires_at_ms IS NOT NULL")
        conn.execute("UPDATE tool_revisions SET stage_expires_at_ms=0")
        retained = set(conn.execute("SELECT tool_id, tool_version FROM executions"))
        for (bindings,) in conn.execute(
            "SELECT bindings_json FROM profile_editions WHERE archive_expires_at_ms IS NULL"
        ):
            retained.update((item["tool_id"], item["tool_version"]) for item in json.loads(bindings))
    return expired, active, retained, reader


def scenario(inventory):
    validate_offline()
    token = run(HUB, "init", "--state-dir", "hub")
    reviewer = seed_reviewer()
    with serve(HUB, "hub", "--listen", "127.0.0.1:0") as process:
        hub = Hub(process, token)
        grants = rows(HUB_DB, "SELECT * FROM grants")
        a, b = hub.enroll("node-a"), hub.enroll("node-b")
        port = inventory.server_port
        python = Path("/usr/bin/python3")
        alternate = python.resolve(strict=True)
        assert alternate != python
        work_a = bind("a", a, python, port)
        work_b = bind("b", b, alternate, port)
        creation = put_secret(SECRET)
        account = creation["account"]
        assert creation["outcome"] == "created" and account["secret_version"] == 1
        assert account["target"] == {"kind": "managed"}
        same = put_secret(SECRET, "--account-id", account["account_id"], "--secret-version", "1")
        assert same == {"outcome": "unchanged", "account": account}

        with worker("a", a, work_a):
            prepare(hub, port, a, b, account)
            assert inventory.calls == [] and rows(HUB_DB, "SELECT * FROM executions") == []
            # Exercise the committed docs/examples/portable/reports.yaml verbatim against a.json.
            before_example_plan = snapshot()
            example_plan = cli(
                "profile", "plan", "-f", "a.json", "--profile", "source/reports.yaml",
                "--out", "example-reports.release.json",
            )
            assert example_plan["outcome"] == "created"
            assert example_plan["publication"]["slug"] == "reports"
            assert example_plan["publication"]["expected"] == {"kind": "absent"}
            assert [b["public_name"] for b in example_plan["publication"]["ordered_bindings"]] == [
                "daily", "stock"
            ]
            assert snapshot() == before_example_plan
            for label in ("a", "b"):
                assert rows(f"node-{label}/node.sqlite3", "SELECT * FROM execution_receipts") == []
            check_disk()
            with worker("b", b, work_b):
                # Run A only after B is staged. It must still use revision 1.
                exercise(hub, "a", a, b)
                request, detail = exercise(hub, "b", b, a)
                reader_token = check_access(hub, request, detail["execution_id"])
                check_changes(hub, account, b, request, detail)
        assert hub.api("POST", "tools/summary/test", request) == detail
        with worker("b", b, work_b):
            assert cli("execution", "get", detail["execution_id"], "--sensitive") == detail
            check_disk()
        assert inventory.calls == ["/stock/A1", "/report/A1", "/report/B2"] * 2
        assert inventory.inspections == 2
        assert rows(HUB_DB, "SELECT count(DISTINCT execution_id) FROM executions") == [(4,)]
        assert rows(HUB_DB, "SELECT count(*) FROM events WHERE kind='execution.finished'") == [(4,)]
        assert rows(HUB_DB, "SELECT * FROM grants") == grants
        assert rows(HUB_DB, "SELECT * FROM profiles") == []
        assert rows(HUB_DB, "SELECT * FROM profile_editions") == []
        check_private(json.dumps(hub.api("GET", "events?limit=100")).encode(), "events")
        other = run(CLI, "--config-dir", "cli", "token", "create", reviewer,
                    "--label", "review", "--ttl", "15m")
        cli("auth", "login", "--hub", f"http://{hub.address}", "--token-stdin",
            config="reviewer", data=other)
        with worker("a", a, work_a), upstream_server(JOBS_TOKEN) as provider:
            requests = check_profiles(hub, provider, a, reviewer, other.decode().strip(),
                                      JOBS_ROTATED, direct_candidate(port, a))
        assert inventory.calls == ["/stock/A1", "/report/A1", "/report/B2"] * 2 + ["/stock/A1"]
        assert rows(HUB_DB, "SELECT count(*) FROM executions") == [(5,)]
        assert rows(HUB_DB, "SELECT * FROM grants") == grants
        check_private_profiles(hub, reader_token)
        check_disk()
    expired, active, retained, reader = expire_bodies(a)
    Path("hub.log").rename("hub.first.log")
    with serve(HUB, "hub", "--listen", "127.0.0.1:0") as process:
        hub = Hub(process, token)
        wait_for(lambda: set(hub.rows("SELECT tool_id, version FROM tool_revisions")) == retained, process)
        assert hub.rows("SELECT limits_json FROM auth_tokens WHERE principal_id=?", reader) == [("[]",)]
        assert hub.rows("SELECT count(*) FROM grants WHERE principal_id=?", reader) == [(2,)]
        check_retention(hub, requests, expired, active, b)
        check_private_profiles(hub, reader_token)
    check_disk()
    print(
        "Two authors, two Nodes, five explicit tests, five discoveries, nine publications and a GC restart passed",
        file=sys.stderr,
    )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work, HTTPServer(("127.0.0.1", 0), Probe) as server:
        os.chdir(work)
        server.token = SECRET
        server.calls = []
        server.inspections = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            scenario(server)
        finally:
            server.shutdown()
            thread.join()
