"""Review and publish exact editions. Use --serve for a local discovery fixture."""

import hashlib
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def digest(value):
    encoded = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def read(path):
    return json.loads(Path(path).read_bytes())


# The destination may contain non-secret header and query values. Operators
# should only see the path and the digest when they review it.
ROUTE = "/mcp?project=sample-tenant"
HEADER = "inventory-project"
ONE_DISCOVERY = ["server/discover", "tools/list", "tools/list"]


def check_projection(data):
    for marker in (b"sample-tenant", HEADER.encode(), b"stock.port", b"private-rpc-error"):
        assert marker not in data, "An operator response exposed a private value"


class Catalog(BaseHTTPRequestHandler):
    """Two deterministic pages. There is deliberately no execution method."""

    def log_message(self, *args):
        pass

    def send_json(self, status, message):
        body = json.dumps(message).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def unexpected(self):
        self.server.calls.append(self.command)
        self.send_json(405, {})

    do_GET = do_HEAD = do_PUT = do_DELETE = unexpected

    def do_POST(self):
        server = self.server
        if self.path != server.route or self.headers.get("X-Project") != server.project:
            server.calls.append("wrong-destination")
            return self.send_json(404, {})
        credentials = self.headers.get_all("Authorization", [])
        if credentials != [f"Bearer {server.token}"]:
            server.calls.append("unauthorized")
            return self.send_json(401, {"message": "private-rpc-error"})
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 262144:
            server.calls.append("bad-request")
            return self.send_json(400, {})
        request = json.loads(self.rfile.read(length))
        method = request["method"]
        server.calls.append(method)
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "server/discover":
            response["result"] = {
                "resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
            }
        elif method == "tools/list":
            cursor = request.get("params", {}).get("cursor")
            if cursor is None:
                response["result"] = {"tools": [server.jobs], "nextCursor": "queues"}
            elif cursor == "queues" and not server.fail_second:
                response["result"] = {"tools": [server.queues]}
            else:
                response["error"] = {"code": -32603, "message": "private-rpc-error"}
        else:
            response["error"] = {"code": -32601, "message": "Unexpected method"}
        self.send_json(200, response)


def catalog_server(port, token, route="/mcp", project=None):
    server = HTTPServer(("127.0.0.1", port), Catalog)
    server.calls = []
    server.token = token
    server.route = route
    server.project = project
    server.fail_second = False
    server.jobs, server.queues = [
        {
            "name": f"list_{kind}",
            "description": f"List {kind}",
            "inputSchema": {"type": "object", "properties": {}},
            "outputSchema": {"type": "object", "properties": {"count": {"type": "integer"}}},
            "annotations": {"readOnlyHint": True},
        }
        for kind in ("jobs", "queues")
    ]
    return server


@contextmanager
def upstream_server(token):
    with catalog_server(0, token, ROUTE, HEADER) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def put_account(hub, upstream_id, token, previous=None):
    secret = {"kind": "http_auth", "auth": {"kind": "bearer", "token": token}}
    conditions = [] if previous is None else [
        "--account-id", previous["account_id"], "--secret-version", str(previous["secret_version"]),
    ]
    result = hub.cli(
        "account", "put", "ci-reader", "--shared", "--upstream-id", upstream_id,
        "--secret-from", "env:ACCOUNT", *conditions, env={"ACCOUNT": json.dumps(secret)},
    )
    account = result["account"]
    assert account == hub.cli("account", "get", "ci-reader", "--shared")
    assert account["target"] == {"kind": "upstream", "upstream_id": upstream_id}
    assert account["secret_version"] == (2 if previous else 1)
    return account


def register(hub, server):
    registration = {
        "url": f"http://127.0.0.1:{server.server_port}{ROUTE}",
        "headers": {"X-Project": HEADER}, "registration_mode": "streamable_http",
        "context_approved": False,
    }
    source = Path("source/ci.json")
    source.write_text(json.dumps(registration))
    created = hub.cli("upstream", "add", "ci", "-f", source)
    assert created["outcome"] == "created"
    upstream = created["upstream"]
    assert upstream["config_version"] == 1 and not upstream["context_approved"]
    assert upstream["address"] == registration["url"].split("?")[0]
    assert hub.cli("upstream", "add", "ci", "-f", source) == {
        "outcome": "unchanged", "upstream": upstream,
    }
    expected = {"kind": "existing", "upstream_id": upstream["upstream_id"], "config_version": 1}
    before = hub.snapshot()
    for change in (
        {"url": registration["url"].replace("/mcp", "/other")},
        {"url": registration["url"] + "-other"},
        {"headers": {"X-Project": "different"}},
    ):
        error = hub.api("PUT", "upstreams/ci", {**registration, **change, "expected": expected}, status=409)
        assert error["code"] == "revision_conflict"
    assert hub.snapshot() == before
    replacement = hub.api("PUT", "upstreams/other", {
        **registration, "url": registration["url"] + "-other", "expected": {"kind": "absent"},
    }, status=201)["upstream"]
    assert replacement["upstream_id"] != upstream["upstream_id"]
    assert replacement["destination_digest"] != upstream["destination_digest"]
    account = put_account(hub, upstream["upstream_id"], server.token)
    pin = {key: account[key] for key in ("account_id", "secret_version", "kind")}
    bad = {"upstream_id": replacement["upstream_id"], "config_version": 1, "account": pin}
    assert hub.api("POST", "upstreams/other/discover", bad, status=409)["code"] == "revision_conflict"
    assert not server.calls
    return account, {"upstream_id": upstream["upstream_id"], "config_version": 1, "account": pin}


def discover(hub, server):
    before = len(server.calls)
    detail = hub.cli("upstream", "discover", "ci", "--account", "ci-reader")
    assert detail == hub.cli("upstream", "get", "ci")
    assert server.calls[before:] == ONE_DISCOVERY
    assert len(detail["tools"]) == 2
    contracts = {}
    for entry in detail["tools"]:
        tool = entry["tool"]
        method = server.jobs if tool["name"] == "list_jobs" else server.queues
        assert tool == {
            "name": method["name"], "description": method["description"],
            "input_schema": method["inputSchema"], "output_schema": method["outputSchema"],
            "annotations": method["annotations"],
        }
        assert entry["contract_digest"] == digest(tool)
        contracts[tool["name"]] = entry["contract_digest"]
    assert set(contracts) == {"list_jobs", "list_queues"}
    return contracts


def mixed_sources():
    for slug, mode in (("jobs", "shared_account"), ("queues", "none")):
        Path(f"source/{slug}.yaml").write_text(
            f"name: {slug}\nruntime_ms: 10000\n"
            f"upstream_ref: {{upstream: ci, tool_name: list_{slug}, account_mode: {mode}}}\n"
            + ("account: api_reader\n" if slug == "jobs" else "")
        )
    deployment = Path("source/a.yaml").read_text().replace(
        "[./stock.yaml, ./summary.yaml]", "[./jobs.yaml, ./queues.yaml, ./stock.yaml, ./summary.yaml]"
    )
    # Resolve the shared tag on both operations, including the offline Node.
    lines = [line for line in deployment.splitlines() if not line.startswith("node_ids:")]
    Path("source/catalog.yaml").write_text("\n".join(lines + ["  ci: ci", "  api_reader: ci-reader", ""]))


def stage(hub, name, deployment="source/catalog.yaml"):
    plan = f"{name}.plan.json"
    prepared = f"{name}.prepared.json"
    before = hub.snapshot()
    reviewed = hub.cli("plan", "-f", deployment, "--out", plan)
    assert hub.snapshot() == before
    result = hub.cli("stage", "-f", deployment, "--plan", plan, "--out", prepared)
    assert result == read(prepared) and reviewed == read(plan)
    assert result["prepared_digest"] == digest({k: v for k, v in result.items() if k != "prepared_digest"})
    assert [row["tool_version"] for row in result["entries"]] == [
        item["proposed_version"] for item in reviewed["entries"]
    ]
    assert [row["review_digest"] for row in result["entries"]] == [
        item["review_digest"] for item in reviewed["entries"]
    ]
    return result["entries"]


def check_discovery(hub, server, request):
    original = discover(hub, server)
    server.fail_second = True
    server.jobs["outputSchema"]["minProperties"] = 1
    before = hub.snapshot()
    failure = hub.api("POST", "upstreams/ci/discover", request, status=502)
    assert failure["code"] == "upstream_invalid_response"
    assert hub.snapshot() == before, "A failed page replaced the last successful catalog"
    server.fail_second = False
    del server.jobs["outputSchema"]["minProperties"]
    assert server.calls == ONE_DISCOVERY * 2
    mixed_sources()
    hub.cli("check", "-f", "source/catalog.yaml")
    jobs, queues, stock, summary = stage(hub, "catalog")
    assert not read("catalog.plan.json")["entries"][0]["context_approved"]
    for row in (jobs, queues):
        assert row["summary"]["kind"] == row["pins"]["kind"] == "upstream"
        assert "example_digest" not in row and "node_ids" not in row["pins"]
        assert row["pins"]["contract_digest"] == original[row["summary"]["tool_name"]]
    assert jobs["pins"]["account"] == request["account"]
    assert stock["pins"]["kind"] == summary["pins"]["kind"] == "managed"
    nodes = [node for (node,) in hub.rows("SELECT node_id FROM nodes ORDER BY node_id")]
    assert len(nodes) == 2 and stock["pins"]["node_ids"] == summary["pins"]["node_ids"] == nodes
    check = Path("source/blocked.yaml")
    check.write_text("slug: reports\ndiscovery_mode: full\nbindings: [{tool: jobs, public_name: jobs}]\n")
    blocked = hub.cli("profile", "plan", "-f", "catalog.prepared.json", "--profile", check,
                      "--out", "blocked.json", reject=True)
    assert "revision_conflict" in blocked and not Path("blocked.json").exists()
    source = Path("source/ci.json")
    source.write_text(json.dumps(dict(read(source), context_approved=True)))
    updated = hub.cli("upstream", "add", "ci", "-f", source, "--upstream-id", request["upstream_id"],
                      "--config-version", "1")
    assert updated["outcome"] == "updated" and updated["upstream"]["config_version"] == 2
    assert server.calls == ONE_DISCOVERY * 2, "Network access outside explicit discovery"
    # This operation is present in the prepared file, but unused by both authors.
    server.queues["description"] = "List work queues"
    neighbor = discover(hub, server)
    assert neighbor["list_jobs"] == original["list_jobs"]
    assert neighbor["list_queues"] != original["list_queues"]


BINDINGS = {
    "summary": {"tool": "summary", "public_name": "daily", "curated_featured": True},
    "jobs": {"tool": "jobs", "public_name": "builds", "execution_mode": "async"},
    "stock": {"tool": "stock", "public_name": "stock"},
}


class Review:
    """One local release, tied to the exact prepared file and profile input."""

    def __init__(self, hub, name, tools, *, config="cli", slug="reports", prepared="catalog"):
        self.config = config
        self.slug = slug
        self.prepared = Path(f"{prepared}.prepared.json")
        self.profile = Path(f"source/{name}.yaml")
        self.path = Path(f"{name}.release.json")
        self.profile.write_text(
            f"slug: {slug}\ndiscovery_mode: curated\nbindings:\n"
            + "".join(f"  - {json.dumps(BINDINGS[tool])}\n" for tool in tools)
        )
        self.args = ("profile", "plan", "-f", self.prepared, "--profile", self.profile)
        before = hub.snapshot()
        self.plan = hub.cli(*self.args, "--out", self.path, config=self.config)
        assert before == hub.snapshot()
        self.body = self.plan["publication"]
        release = read(self.path)
        assert self.path.stat().st_mode & 0o777 == 0o600
        assert set(release) == {
            "kind", "contract_version", "prepared", "prepared_digest",
            "profile", "profile_digest", "publication", "publication_digest",
        }
        assert release["kind"] == "publication_plan" and release["contract_version"] == 2
        assert release["publication"] == self.body
        document = read(self.prepared)
        assert release["prepared_digest"] == document["prepared_digest"]
        assert release["publication_digest"] == self.plan["publication_digest"] == digest(self.body)
        assert release["prepared"] == str(self.prepared) and release["profile"] == str(self.profile)
        assert release["profile_digest"] == hashlib.sha256(self.profile.read_bytes()).hexdigest()
        assert self.body["slug"] == slug
        entries = {item["slug"]: item for item in document["entries"]}
        reviews = {
            (row["tool_id"], row["tool_version"]): row for row in self.plan["diff"]["revisions"]
        }
        for binding, tool in zip(self.body["ordered_bindings"], tools, strict=True):
            assert binding["public_name"] == BINDINGS[tool]["public_name"]
            assert binding["curated_featured"] == BINDINGS[tool].get("curated_featured", False)
            for key in ("tool_id", "tool_version", "definition_digest"):
                assert binding[key] == entries[tool][key]
            row = reviews[binding["tool_id"], binding["tool_version"]]
            assert entries[tool]["review_digest"] == digest([
                row["input_schema_sha256"], row["runtime_ms"], row["max_output_bytes"],
                row["details"], row["field_digests"],
            ])
            if tool == "jobs":
                assert binding["execution_mode"] == "async" and "inline_wait_ms" not in binding
            else:
                assert binding["execution_mode"] == "auto" and binding["inline_wait_ms"] == 15000

    def publish(self, hub, reject=False):
        result = hub.cli("publish", "-f", self.prepared, "--plan", self.path,
                         config=self.config, reject=reject)
        if not reject:
            assert result["publication_digest"] == self.plan["publication_digest"]
        return result


def check_edits(hub, review):
    before = hub.snapshot()
    original = review.path.read_bytes()
    hub.cli(*review.args, "--out", review.path, reject=True)
    assert review.path.read_bytes() == original
    altered = read(review.path)
    altered["publication"]["ordered_bindings"].reverse()
    review.path.write_text(json.dumps(altered))
    review.publish(hub, reject=True)
    review.path.write_bytes(original)
    for path in (review.profile, Path("source/summary.py")):
        old = path.read_bytes()
        path.write_bytes(old + b"\n# Changed after review\n")
        review.publish(hub, reject=True)
        path.write_bytes(old)
    # Even an unselected item is protected by the local artifact digest.
    saved = review.prepared.read_bytes()
    for missing in (True, False):
        document = read(review.prepared)
        if missing:
            del document["prepared_digest"]
        else:
            document["entries"][1]["definition_digest"] = "0" * 64
        review.prepared.write_text(json.dumps(document))
        hub.cli(*review.args, "--out", "edited.json", reject=True)
        assert not Path("edited.json").exists()
        review.publish(hub, reject=True)
        review.prepared.write_bytes(saved)
    assert hub.snapshot() == before


def publications(hub):
    return hub.rows(
        """SELECT profile_id, edition_id, actor_id, payload_json
           FROM events WHERE kind='profile.published' ORDER BY seq"""
    )


def race(hub, authors, version):
    before = publications(hub)
    unmodified = hub.snapshot("profiles", "profile_editions", "hub_meta", "events")
    barrier = threading.Barrier(2, timeout=10)
    path = "profiles/reports/publish"

    def send(author):
        review, principal, token = author
        barrier.wait()
        status, response = hub.api("POST", path, review.body, token=token, status=(201, 409))
        return status, response, review, principal

    with ThreadPoolExecutor(max_workers=2) as clients:
        responses = sorted(clients.map(send, authors), key=lambda item: item[0])
    (created, change, winner, principal), (conflict, error, loser, _) = responses
    assert (created, conflict) == (201, 409) and error["code"] == "revision_conflict"
    assert change["outcome"] == ("created" if version == 1 else "updated")
    assert change["version"] == version and not change["impact"]
    profile = change["profile_id"]
    edition = change["edition_id"]
    assert publications(hub) == before + [(profile, edition, principal, "{}")]
    assert hub.snapshot("profiles", "profile_editions", "hub_meta", "events") == unmodified
    assert hub.rows("SELECT count(*) FROM profile_editions WHERE profile_id=?", profile) == [(version,)]
    current = hub.cli("profile", "get", "reports")
    assert current == hub.api("GET", "profiles/reports")
    assert current["active_edition_id"] == current["last_edition_id"] == edition
    assert current["edition"]["published_by"] == principal
    for field in ("ordered_bindings", "dependencies", "discovery_mode"):
        assert current["edition"][field] == winner.body[field]
    assert current["edition"]["ordered_bindings"] != loser.body["ordered_bindings"]
    committed = hub.snapshot()
    retried = winner.publish(hub)
    assert retried["outcome"] == "unchanged" and retried["edition_id"] == edition
    assert "revision_conflict" in loser.publish(hub, reject=True)
    assert hub.snapshot() == committed
    return current, winner


def check_races(hub, server, token, principal):
    # Two distinct authenticated authors, release files and profiles. A common
    # prepared snapshot is safe to copy between them within one installation.
    Path("second.prepared.json").write_bytes(Path("catalog.prepared.json").read_bytes())
    original = Review(hub, "first", ["summary", "jobs", "stock"])
    second = Review(hub, "second", ["jobs", "stock", "summary"], config="reviewer", prepared="second")
    for review in (original, second):
        assert review.body["expected"] == {"kind": "absent"}
        assert len(review.body["dependencies"]["selected_upstreams"]) == 1
        assert len(review.body["dependencies"]["static_accounts"]) == 2
        assert sorted(len(item["node_ids"]) for item in review.plan["diff"]["revisions"]) == [0, 2, 2]
    check_edits(hub, original)
    assert server.calls == ONE_DISCOVERY * 3
    # A second neighboring change after review cannot invalidate these plans.
    server.queues["description"] = "List scheduled queues"
    latest = discover(hub, server)
    prepared = read(original.prepared)["entries"]
    assert latest["list_jobs"] == prepared[0]["pins"]["contract_digest"]
    assert latest["list_queues"] != prepared[1]["pins"]["contract_digest"]
    first, creation = race(hub, [(original, hub.admin, None), (second, principal, token)], 1)
    # Another unrestricted administrator can retry the same composition.
    # Defaults and dependency order are normalized even on a direct POST.
    equal = deepcopy(creation.body)
    equal["dependencies"]["static_accounts"].reverse()
    for binding in equal["ordered_bindings"]:
        binding.pop("inline_wait_ms", None)
    before = hub.snapshot()
    path = "profiles/reports/publish"
    other = token if creation is original else hub.token
    retry = hub.api("POST", path, equal, token=other)
    assert retry["outcome"] == "unchanged" and retry["edition_id"] == first["active_edition_id"]
    wrong = dict(equal, history_id=hub.pins["hub_id"].replace("hub_", "hist_"))
    assert hub.api("POST", path, wrong, status=409)["code"] == "history_changed"
    wrong = dict(equal, access_revision=equal["access_revision"] - 1)
    assert hub.api("POST", path, wrong, status=409)["code"] == "revision_conflict"
    assert hub.snapshot() == before
    one = Review(hub, "replace-a", ["jobs", "summary"])
    two = Review(hub, "replace-b", ["stock", "jobs"], config="reviewer", prepared="second")
    assert one.body["expected"] == two.body["expected"] == {
        "kind": "existing",
        "profile_id": first["profile_id"],
        "edition_id": first["active_edition_id"],
    }
    current, winner = race(hub, [(two, principal, token), (one, hub.admin, None)], 2)
    assert current["profile_id"] == first["profile_id"]
    assert current["access_revision"] == first["access_revision"]
    archive = hub.cli("profile", "get", "reports", "--edition-id", first["active_edition_id"])
    assert archive["edition"] == dict(
        first["edition"], archive_expires_at_ms=current["edition"]["published_at_ms"] + 2592000000
    )
    return first, current, winner, latest


def check_replays(hub, first, current, winner):
    # Drop both creation and replacement responses after their HTTP status.
    # An equal retry must validate the current state without recording any effect.
    for index, selection in enumerate((["stock"], ["summary"]), 1):
        audit = Review(hub, f"audit-{index}", selection, slug="audit")
        hub.api("POST", "profiles/audit/publish", audit.body, status=201, discard=True)
        committed = hub.snapshot()
        retry = audit.publish(hub)
        assert retry["version"] == index and retry["outcome"] == "unchanged"
        assert retry["edition_id"] == hub.cli("profile", "get", "audit")["active_edition_id"]
        assert hub.snapshot() == committed
    assert hub.api("GET", f'profiles/reports?edition_id={retry["edition_id"]}', status=404)["code"] == "not_found"
    assert hub.api("GET", "profiles/reports?version=1", status=400)["code"] == "invalid_input"
    # Restore the first composition over a different active one, then disable.
    order = {item["public_name"]: slug for slug, item in BINDINGS.items()}
    tools = [order[item["public_name"]] for item in first["edition"]["ordered_bindings"]]
    restored = Review(hub, "restore", tools)
    third = restored.publish(hub)
    assert third["version"] == 3 and third["outcome"] == "updated"
    assert third["edition_id"] not in (first["active_edition_id"], current["active_edition_id"])
    assert "revision_conflict" in winner.publish(hub, reject=True)
    events = publications(hub)
    disabled = hub.cli(
        "profile", "disable", "reports", "--profile-id", third["profile_id"],
        "--edition-id", third["edition_id"], "--access-revision", str(third["access_revision"]),
    )
    state = hub.cli("profile", "get", "reports")
    assert state["edition"] is None and state["active_edition_id"] is None
    assert state["last_edition_id"] == third["edition_id"] and state["last_version"] == 3
    assert state["access_revision"] == third["access_revision"] + 1 == disabled["access_revision"]
    archived = hub.cli("profile", "get", "reports", "--edition-id", third["edition_id"])
    assert archived["edition"]["archive_expires_at_ms"] == disabled["disabled_at_ms"] + 2592000000
    assert "revision_conflict" in restored.publish(hub, reject=True)
    assert publications(hub) == events
    reopen = Review(hub, "reopen", tools)
    assert reopen.plan["diff"]["disabled_at_ms"] == disabled["disabled_at_ms"]
    assert reopen.body["expected"] == {
        "kind": "existing",
        "profile_id": third["profile_id"],
        "edition_id": third["edition_id"],
    }
    fourth = reopen.publish(hub)
    assert fourth["version"] == 4 and fourth["edition_id"] != third["edition_id"]
    return reopen


def check_dependency_changes(hub, server, previous, account, latest, rotated):
    # A change in the selected output schema invalidates even the active retry.
    server.jobs["outputSchema"]["minProperties"] = 1
    changed = discover(hub, server)
    assert changed["list_jobs"] != latest["list_jobs"]
    assert changed["list_queues"] == latest["list_queues"]
    assert "revision_conflict" in previous.publish(hub, reject=True)
    updated = stage(hub, "contract")
    original_entry = read("catalog.prepared.json")["entries"][0]
    assert updated[0]["tool_version"] == original_entry["tool_version"] + 1
    assert updated[0]["definition_digest"] != original_entry["definition_digest"]
    assert updated[1]["pins"]["contract_digest"] == latest["list_queues"]
    contract = Review(hub, "contract", ["jobs", "summary"], prepared="contract")
    fifth = contract.publish(hub)
    assert fifth["version"] == 5
    upstream_id = account["target"]["upstream_id"]
    put_account(hub, upstream_id, rotated, account)
    assert "revision_conflict" in contract.publish(hub, reject=True)
    assert hub.cli("profile", "get", "reports")["active_edition_id"] == fifth["edition_id"]
    # Re-staging preserves the immutable definition and updates just the pin.
    after = stage(hub, "rotated-ci")
    assert after[0]["tool_version"] == updated[0]["tool_version"]
    assert after[0]["pins"]["account"]["secret_version"] == 2
    rotation = Review(hub, "rotation", ["jobs", "summary"], prepared="rotated-ci")
    changes = rotation.plan["diff"]["bindings"]
    assert len(changes) == 1 and changes[0]["public_name"] == "builds"
    assert [changes[0][key]["account"]["secret_version"] for key in ("before", "after")] == [1, 2]
    assert rotation.body["access_revision"] == fifth["access_revision"]
    assert rotation.publish(hub)["version"] == 6
    return rotation


def check_code(hub, rotation):
    source = Path("source")
    (source / "revision.py").write_text((source / "summary.py").read_text() + "\n# New code\n")
    (source / "variant.yaml").write_text(
        (source / "summary.yaml").read_text().replace("./summary.py", "./revision.py")
    )
    deployment = source / "revision.yaml"
    deployment.write_text((source / "catalog.yaml").read_text().replace("./summary.yaml", "./variant.yaml"))
    staged = stage(hub, "revision", deployment)
    assert rotation.publish(hub)["outcome"] == "unchanged"
    preview = Review(hub, "code-only", ["jobs", "summary"], prepared="revision")
    diff = preview.plan["diff"]
    assert [change["public_name"] for change in diff["bindings"]] == ["daily"]
    scripts = [row for row in diff["revisions"] if row["details"]["kind"] == "script"]
    assert len(scripts) == 2 and scripts[0]["input_schema_sha256"] == scripts[1]["input_schema_sha256"]
    earlier = read(rotation.prepared)["entries"][-1]
    for path, entry in (("summary.py", earlier), ("revision.py", staged[-1])):
        [reviewed] = [row for row in scripts if row["tool_version"] == entry["tool_version"]]
        code = hashlib.sha256((source / path).read_bytes()).hexdigest()
        assert reviewed["details"]["code_sha256"] == entry["summary"]["action"]["code_sha256"] == code
        assert reviewed["definition_digest"] == entry["definition_digest"]
    # This preview remains uncommitted. The current edition must keep its
    # exact earlier script version even after the newer stage expires.


def stage_request(hub, slug, candidate, expected):
    plan = hub.api("POST", f"tools/{slug}/plan", {"candidate": candidate})
    assert plan["change"] == expected
    return {"candidate": candidate, **{k: plan[k] for k in ("pins", "expected", "proposed_version")}}


def check_profiles(hub, server, node, reviewer, token, rotated, managed):
    account, request = register(hub, server)
    # An external HTTP credential must not work on a managed HTTP operation.
    wrong = deepcopy(managed)
    wrong["account"] = request["account"]
    wrong["definition"]["spec"]["account_id"] = account["account_id"]
    error = hub.api("POST", "tools/stock/plan", {"candidate": wrong}, status=409)
    assert error["code"] == "revision_conflict"
    check_discovery(hub, server, request)
    result = hub.cli("test", "-f", "catalog.prepared.json", "--tool", "stock", "--node", node)
    assert result["state"] == "succeeded"
    before = hub.snapshot("upstreams", "tools", "tool_revisions", "profiles", "profile_editions",
                          "accounts", "hub_meta", "events")
    hub.cli("test", "-f", "catalog.prepared.json", "--tool", "jobs", "--node", node, reject=True)
    first, current, winner, latest = check_races(hub, server, token, reviewer)
    reopened = check_replays(hub, first, current, winner)
    rotation = check_dependency_changes(hub, server, reopened, account, latest, rotated)
    check_code(hub, rotation)
    assert hub.snapshot("upstreams", "tools", "tool_revisions", "profiles", "profile_editions",
                        "accounts", "hub_meta", "events") == before
    events = publications(hub)
    page = hub.api("GET", "events?limit=100&kinds=profile.published")
    assert len(page["items"]) == len(events) == 8
    for event, (profile_id, _, actor, _) in zip(page["items"], events, strict=True):
        assert event["aggregate_id"] == profile_id and event["actor_id"] == actor
        assert event["payload"] == {} and "edition_id" not in event
    [(token_id,)] = hub.rows("SELECT token_id FROM auth_tokens WHERE principal_id=?", reviewer)
    hub.cli("token", "revoke", token_id)
    denied = hub.api("POST", "profiles/reports/publish", rotation.body, token=token, status=401)
    assert "edition_id" not in denied and publications(hub) == events

    # These two unchanged requests now race expiration across a Hub restart.
    upstream = {
        "kind": "upstream", "contract_digest": latest["list_queues"],
        "definition": {"spec": {
            "kind": "upstream_ref", "upstream_id": request["upstream_id"],
            "upstream_tool_name": "list_queues", "account_mode": "none", "runtime_ms": 10000,
        }},
    }
    spare = stage_request(hub, "spare", managed, "created")
    hub.api("PUT", "tools/spare", spare, status=201)
    pending = {
        "spare": stage_request(hub, "spare", managed, "unchanged"),
        "queues": stage_request(hub, "queues", upstream, "unchanged"),
    }
    assert server.calls == ONE_DISCOVERY * 5, "A catalog operation made an unexpected network request"
    return pending


def check_retention(hub, requests, expired, retained, offline_node):
    assert hub.api("GET", f"profiles/reports?edition_id={expired}", status=404)["code"] == "not_found"
    assert hub.cli("profile", "get", "reports")["active_edition_id"] == retained
    assert len(publications(hub)) == 8
    assert hub.rows("PRAGMA foreign_key_check") == []
    for slug, stale in requests.items():
        path = f"tools/{slug}"
        before = hub.snapshot()
        assert hub.api("PUT", path, stale, status=409)["code"] == "revision_conflict"
        assert before == hub.snapshot()
        next_write = stage_request(hub, slug, stale["candidate"], "updated")
        assert next_write["proposed_version"] == stale["proposed_version"] + 1
        assert next_write["expected"] == stale["expected"]
        result = hub.api("PUT", path, next_write)
        assert result["tool_version"] == next_write["proposed_version"]
        assert result["tool_id"] == stale["expected"]["tool_id"]
        assert hub.api("PUT", path, next_write) == dict(result, outcome="unchanged")
        assert hub.api("PUT", path, stale, status=409)["code"] == "revision_conflict"

    # The offline fixture left a pin on the active edition and a follow
    # grant for the external target. Only that follow picks up new names.
    unchanged = Review(hub, "same", ["jobs", "summary"], prepared="rotated-ci")
    assert unchanged.plan["outcome"] == "unchanged"
    assert all(grant["stays_active"] for item in unchanged.plan["impact"] for grant in item["grants"])
    moved = Review(hub, "move", ["summary"], prepared="rotated-ci")
    impact = {item["target"]["kind"]: item for item in moved.plan["impact"]}
    assert len(moved.plan["impact"]) == 2
    assert impact["node"]["before"] == impact["node"]["after"] == ["daily"]
    [pin] = impact["node"]["grants"]
    assert pin["selector"] == {"kind": "edition", "edition_id": retained} and not pin["stays_active"]
    assert impact["upstream"]["before"] == ["builds"] and not impact["upstream"]["after"]
    [follow] = impact["upstream"]["grants"]
    assert follow["selector"] == {"kind": "follow"} and follow["stays_active"]
    assert moved.publish(hub)["impact"] == moved.plan["impact"]
    hub.cli("node", "revoke", offline_node)
    assert hub.api("DELETE", f"nodes/{offline_node}", status=409)["code"] == "resource_in_use"
    before = hub.snapshot()
    assert "revision_conflict" in moved.publish(hub, reject=True)
    assert hub.snapshot() == before and len(publications(hub)) == 9


if __name__ == "__main__":
    if sys.argv[1:] != ["--serve"] or not os.environ.get("JOBS_TOKEN"):
        raise SystemExit('usage: JOBS_TOKEN="$token" python3 tests/profiles.py --serve')
    with catalog_server(8091, os.environ["JOBS_TOKEN"]) as fixture:
        fixture.serve_forever()
