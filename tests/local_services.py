"""Exercise the local coordinator with the real services in an offline container."""

import fcntl
import json
import os
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, chdir, closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path

CLI = Path(os.environ["EFFERIAN_CLI_BIN"]).resolve()
HUB = Path(os.environ["EFFERIAN_HUB_BIN"]).resolve()
NODE = Path(os.environ["EFFERIAN_NODE_BIN"]).resolve()
EXAMPLE = Path(__file__).resolve().parents[1] / "docs/examples/local"
ROOT = Path("config/local")
RECORD = ROOT / "local.json"
ENV = {
    "PATH": "/usr/bin:/bin",
    "EFFERIAN_CONFIG_DIR": "unrelated",
    "EFFERIAN_HUB_LISTEN": "0.0.0.0:3",
    "EFFERIAN_NODE_CONFIG": "/missing",
    "EFFERIAN_NODE_ALLOWED_CWD_ROOTS": "/",
    "HTTP_PROXY": "http://127.0.0.1:1",
}


def wait_for(predicate):
    until = time.monotonic() + 15
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.02)
    raise AssertionError("timed out waiting for fixture state")


def start(*args, binary=CLI, pass_fds=()):
    return subprocess.Popen(
        [binary, "--config-dir", "config", "-o", "json", *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV,
        pass_fds=pass_fds,
    )


def stop_child(child):
    if child is not None and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def finish(child, code=0):
    try:
        out, err = child.communicate(timeout=50)
    except BaseException:
        stop_child(child)
        raise
    for secret in (b"eff_tok_", b"eff_node_", b"eff_enr_"):
        assert secret not in out + err, "credential in command output"
    assert child.returncode == code, (child.args[3:], child.returncode, out, err)
    if code == 2 or not out:
        return err
    return json.loads(out)


def local(*args, code=0):
    return finish(start("local", *args), code)


def api(*args, code=0):
    return finish(start("--local", *args), code)


def issue_token(principal_id, label):
    credential = subprocess.check_output(
        [CLI, "--config-dir", "config", "--local", "token", "create", "--label", label, principal_id],
        stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV, timeout=15,
    )
    return credential, credential.decode().strip().split(".", 1)[0].removeprefix("eff_")


def rows(sql, *, node=False):
    db = ROOT / ("node/node.sqlite3" if node else "hub/hub.sqlite3")
    with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        return conn.execute(sql).fetchall()


def record():
    return json.loads(RECORD.read_bytes())


def write_record(data):
    tmp = ROOT / f".local-{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, json.dumps(data).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, RECORD)


def identity(report):
    return tuple(report[key] for key in ("installation_id", "hub_id", "history_id", "node_id"))


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def locked_file(path):
    with path.open("rb") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def locked(service):
    return locked_file(ROOT / service / f"{service}.lock")


def deployment():
    shutil.copytree(EXAMPLE, "source")
    file = Path("source/deployment.yaml")
    work = Path("work").absolute()
    work.mkdir()
    file.write_text(file.read_text().replace("/srv/efferian-work", str(work)))
    return file, work


@contextmanager
def late_child(service, verb, *options, proceed=False):
    # Delay the real executable before it can acquire its service lock. The
    # subprocess belongs to this fixture even after its coordinator exits.
    directory = Path("bin")
    directory.mkdir(exist_ok=True)
    binary = directory / "efferian"
    if not binary.exists():
        shutil.copy2(CLI, binary)
    inherited = directory / "inherited"
    inherited.touch()
    delayed = directory / service.name
    delayed.write_text(f"""#!/usr/bin/python3 -I
import os, subprocess, sys, time
from pathlib import Path
binary = {str(service)!r}
if sys.argv[1] != {verb!r}:
    os.execv(binary, [binary, *sys.argv[1:]])
assert not any(key.startswith('EFFERIAN_') or key.endswith('_PROXY') for key in os.environ)
for fd in Path('/proc/self/fd').iterdir():
    if fd.exists():
        assert not fd.samefile({str(inherited.absolute())!r})
Path('waiting').touch()
until = time.monotonic() + 30
while not Path('release').exists():
    assert time.monotonic() < until
    time.sleep(0.02)
if {proceed}:
    os.execv(binary, [binary, *sys.argv[1:]])
exit_code = subprocess.call([binary, *sys.argv[1:]])
Path('rejected' if exit_code else 'unexpected').touch()
""")
    delayed.chmod(0o700)
    with inherited.open() as handle:
        child = start("local", "up", *options, binary=binary, pass_fds=(handle.fileno(),))
    try:
        wait_for((ROOT / "waiting").exists)
        assert child.poll() is None
        assert local("down", code=1)["reason"] == "busy"
        child.kill()
        child.wait()
        yield
    finally:
        (ROOT / "release").touch()
        if child.poll() is None:
            child.kill()
            child.wait()
    if proceed:
        wait_for(lambda: local("status", code=1)["node"] == "ready")
    else:
        wait_for((ROOT / "rejected").exists)
        (ROOT / "rejected").unlink()
    for name in ("waiting", "release"):
        (ROOT / name).unlink()


def interrupted_start():
    work = Path("work").absolute()
    work.mkdir()
    with late_child(HUB, "init", "--init", "--port", port()):
        saved = record()
        assert saved["phase"]["state"] == "initializing" and not locked("hub")
        first = local("up")
        assert first["installation_id"] == saved["installation_id"]
        assert record()["hub_launch_id"] != saved["hub_launch_id"]
    assert rows("SELECT count(*) FROM auth_tokens") == [(1,)]
    with late_child(NODE, "enroll", "--node", "--work-root", work):
        assert record()["node"]["registration"]["state"] == "enrolling"
        # Abandoned Enrolling must be distinct from a configured Node in status
        # and up, even if the abandoned work_root was deleted.
        abandoned = local("status", code=1)
        assert abandoned["node"] == "not_configured" and abandoned["work_root"] is None
        assert abandoned["state"] == "degraded" and abandoned["reason"] == "interrupted"
        assert local("up", "--node", code=1)["reason"] == "invalid_root"
        assert record()["node"] is None
        assert identity(local("up")) == identity(first)
    with late_child(NODE, "enroll", "--node", "--work-root", work):
        assert record()["node"]["registration"]["state"] == "enrolling"
        work.rmdir()
        assert local("status", code=1)["node"] == "not_configured"
        assert identity(local("up")) == identity(first)
        work.mkdir()
        assert local("down")["state"] == "stopped"
        assert identity(local("up")) == identity(first)
    assert rows("SELECT count(*) FROM nodes") == [(0,)]
    with late_child(NODE, "serve", "--node", "--work-root", work):
        registered = record()["node"]
        assert not locked("node")
        pair = local("up")
        assert pair["node_id"] == registered["registration"]["node_id"]
        assert record()["node"]["launch_id"] != registered["launch_id"]
    assert rows("SELECT count(*) FROM nodes") == [(1,)]
    assert identity(local("down")) == identity(pair)


def uncertain_enrollment():
    work = Path("work").absolute()
    work.mkdir()
    first = local("up", "--init", "--port", port())
    serve = None
    up_child = None
    try:
        with ExitStack() as cleanup:
            proxy_errors = []
            with late_child(NODE, "serve", "--node", "--work-root", work):
                # Reproduce the two possible local file sets after spending the
                # ticket but losing the confirmation. No service owns node.lock.
                token = ROOT / "node/node.token"
                offline = token.with_suffix(".offline")
                try:
                    with (ROOT / "state.lock").open() as stream:
                        fcntl.flock(stream, fcntl.LOCK_EX)
                        pending = record()
                        original = pending["node"]["registration"]["node_id"]
                        pending["node"]["registration"] = {"state": "exchanging"}
                        write_record(pending)
                        token.rename(offline)
                    old_launch = pending["node"]["launch_id"]
                    tickets = rows("SELECT count(*) FROM node_enrollments")
                    assert local("status", code=1)["reason"] == "enrollment_uncertain"
                    assert record()["node"]["launch_id"] == old_launch
                    for action in (("down",), ("up",), ("up", "--node", "--work-root", work)):
                        assert local(*action, code=1)["reason"] == "enrollment_uncertain"
                        assert record()["node"]["launch_id"] != old_launch
                        old_launch = record()["node"]["launch_id"]
                    assert rows("SELECT count(*) FROM node_enrollments") == tickets
                finally:
                    if offline.exists() and not token.exists():
                        offline.rename(token)
                # Interpose on the Node's initial GET /v1/info (15s budget) while
                # keeping hub.sock's inode stable across the Node's lifetime so
                # the Node's socket-inode pin stays valid through Enrolled and
                # local down.
                launch_id = record()["node"]["launch_id"]
                hub_sock = ROOT / "hub.sock"
                hub_real = ROOT / "hub.real"
                hub_proxy = ROOT / "hub.proxy"
                hub_sock.rename(hub_real)
                saw_info = threading.Event()
                release_info = threading.Event()
                stop_proxy = threading.Event()
                swap_lock = threading.Lock()
                workers = []
                listener = socket.socket(socket.AF_UNIX)
                wakeup_r, wakeup_w = socket.socketpair()
                accept_thread = None

                def close_listener():
                    stop_proxy.set()
                    try:
                        wakeup_w.send(b"x")
                    except OSError:
                        pass
                    if accept_thread is not None and threading.current_thread() is not accept_thread:
                        accept_thread.join(timeout=5)
                    listener.close()

                def close_proxy():
                    release_info.set()
                    close_listener()
                    for worker in workers:
                        worker.join(timeout=5)
                    wakeup_r.close()
                    wakeup_w.close()
                    if hub_real.exists():
                        if locked("hub"):
                            hub_real.replace(hub_sock)
                        else:
                            hub_real.unlink()
                    hub_proxy.unlink(missing_ok=True)

                cleanup.callback(close_proxy)

                def tunnel(client, upstream):
                    try:
                        while True:
                            readable, _, _ = select.select([client, upstream], [], [], 0.2)
                            if not readable:
                                if stop_proxy.is_set():
                                    break
                                continue
                            for sock in readable:
                                other = upstream if sock is client else client
                                data = sock.recv(16384)
                                if not data:
                                    return
                                other.sendall(data)
                    except OSError:
                        pass
                    finally:
                        client.close()
                        upstream.close()

                def handle_conn(conn):
                    upstream = None
                    try:
                        conn.settimeout(12)
                        req = bytearray()
                        while b"\r\n\r\n" not in req:
                            chunk = conn.recv(16384)
                            if not chunk:
                                conn.close()
                                return
                            req += chunk
                        head, body = req.split(b"\r\n\r\n", 1)
                        length = 0
                        for line in head.lower().splitlines():
                            if line.startswith(b"content-length:"):
                                length = int(line.split(b":", 1)[1])
                        while len(body) < length:
                            chunk = conn.recv(16384)
                            if not chunk:
                                break
                            body += chunk
                        if head.startswith(b"GET /v1/info ") and not saw_info.is_set():
                            saw_info.set()
                            if not release_info.wait(timeout=12):
                                raise AssertionError("timed out waiting to release /v1/info")
                        is_local_control = head.startswith(b"POST /_local/")
                        if head.startswith(b"GET /v1/bridge/connect "):
                            upstream = socket.socket(socket.AF_UNIX)
                            upstream.settimeout(12)
                            upstream.connect(str(hub_real))
                            upstream.sendall(bytes(head) + b"\r\n\r\n" + bytes(body))
                            conn.settimeout(None)
                            upstream.settimeout(None)
                            tunnel(conn, upstream)
                            return
                        if b"\r\nconnection:" not in head.lower():
                            forward_head = bytes(head) + b"\r\nConnection: close"
                        else:
                            forward_head = bytes(head)
                        payload = forward_head + b"\r\n\r\n" + bytes(body)
                        if is_local_control:
                            # Temporarily expose Hub's own bound hub.sock inode
                            # while Hub executes /_local/* (which verifies its
                            # bound socket inode), then restore the proxy inode
                            # before replying unless Finish entered stopping_hub.
                            with swap_lock:
                                hub_sock.rename(hub_proxy)
                                hub_real.replace(hub_sock)
                                restored_permanently = False
                                try:
                                    reply = relay(payload, hub_sock)
                                    if head.startswith(b"POST /_local/finish ") and b'"stopping_hub"' in reply:
                                        restored_permanently = True
                                        close_listener()
                                        hub_proxy.unlink(missing_ok=True)
                                finally:
                                    if not restored_permanently:
                                        hub_sock.rename(hub_real)
                                        hub_proxy.replace(hub_sock)
                        else:
                            upstream = socket.socket(socket.AF_UNIX)
                            upstream.settimeout(12)
                            upstream.connect(str(hub_real))
                            upstream.sendall(payload)
                            reply = bytearray()
                            while data := upstream.recv(16384):
                                reply += data
                        conn.sendall(reply)
                        conn.close()
                        if upstream is not None:
                            upstream.close()
                    except BaseException as exc:
                        proxy_errors.append(exc)
                        conn.close()
                        if upstream is not None:
                            upstream.close()

                def accept_loop():
                    while not stop_proxy.is_set():
                        readable, _, _ = select.select([listener, wakeup_r], [], [])
                        if stop_proxy.is_set() or wakeup_r in readable:
                            break
                        if listener in readable:
                            try:
                                conn, _ = listener.accept()
                            except OSError:
                                break
                            worker = threading.Thread(target=handle_conn, args=(conn,), daemon=True)
                            workers.append(worker)
                            worker.start()

                listener.bind(str(hub_sock))
                hub_sock.chmod(0o600)
                listener.listen()
                listener.setblocking(False)
                accept_thread = threading.Thread(target=accept_loop, daemon=True)
                accept_thread.start()
                serve = subprocess.Popen(
                    [
                        NODE,
                        "serve",
                        "--state-dir",
                        str((ROOT / "node").resolve()),
                        "--local-root",
                        str(ROOT.resolve()),
                        "--launch-id",
                        launch_id,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env={"PATH": "/usr/bin:/bin"},
                )
                assert saw_info.wait(timeout=12)
                wait_for(lambda: locked("node"))
                assert serve.poll() is None
                assert record()["node"]["registration"]["state"] == "exchanging"
                up_child = start("local", "up")
                wait_for(lambda: locked_file(ROOT / "local.lock"))
                assert up_child.poll() is None
                assert record()["node"]["registration"]["state"] == "exchanging"
                release_info.set()
                pair = finish(up_child, code=0)
                assert serve.poll() is None and locked("node")
                assert pair["node_id"] == original and identity(pair)[:3] == identity(first)[:3]
                assert rows("SELECT node_id FROM nodes") == [(original,)]
            local("down")
            assert serve.wait(timeout=15) == 0
            assert not proxy_errors, proxy_errors
    finally:
        stop_child(up_child)
        if serve is not None and serve.poll() is None:
            serve.kill()
            serve.wait()


def invalid_before_init(file, work):
    assert local("status")["state"] == local("down")["state"] == "absent"
    assert local("up", code=1)["reason"] == "init_required"
    options = ["up", "--init", "--port", port()]
    for path in ["relative", Path("config").absolute(), work.parent, work / "missing"]:
        assert local(*options, "--node", "--work-root", path, code=1)["reason"] == "invalid_root"
    bad = work / "bad\x7f"
    bad.mkdir()
    local(*options, "--node", "--work-root", bad, code=1)
    undecodable = work / os.fsdecode(b"bad\xff")
    undecodable.mkdir()
    link = work.with_name("alias")
    link.symlink_to(work)
    for path in (undecodable, link):
        assert local(*options, "--node", "--work-root", path, code=1)["reason"] == "invalid_root"
    long_dir = "config-" + "x" * 100
    result = finish(start("local", *options, "--config-dir", long_dir), code=1)
    assert result["reason"] == "socket_path_too_long" and not Path(long_dir).exists()
    local(*options, "--node", code=1)
    local("up", "--port", "8000", code=2)
    local("up", "--work-root", work, code=2)
    local("up", "-f", file, code=2)
    local("status", "--context", "other", code=2)
    api("local", "status", code=2)
    api("check", "-f", file, code=2)
    api("context", "list", code=2)
    api("--context", "other", "status", code=2)
    for name, old, bad in [
        ("count.yaml", "tag: local", "tag: other"),
        ("example.json", "items", "other"),
        # Rounding this optional constraint would still leave the example valid.
        ("input.json", '"properties": {', '"properties": {"price":{"multipleOf":0.1234567890123456789},'),
        ("deployment.yaml", "operations:", "unknown: true\noperations:"),
    ]:
        path = file.parent / name
        valid = path.read_text()
        path.write_text(valid.replace(old, bad))
        refused = local(*options, "--work-root", work, "-f", file, "--out", "bad.json", code=1)
        assert refused["reason"] == "preparation_failed" and not Path("bad.json").exists()
        path.write_text(valid)
    assert not ROOT.parent.exists() and not Path("unrelated").exists()
    with socket.socket() as foreign:
        foreign.bind(("127.0.0.1", 0))
        foreign.listen()
        address = str(foreign.getsockname()[1])
        refused = local("up", "--init", "--port", address, code=1)
        assert refused["reason"] == "address_in_use" and not ROOT.exists()
        assert foreign.getsockname()[1] == int(address)


def headers(state):
    return {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + (ROOT / "owner.token").read_text().strip(),
        "X-Efferian-Contract": "2",
        "X-Efferian-Hub": state["hub_id"],
        "X-Efferian-History": state["history_id"],
    }


def bootstrap():
    # An unrelated, malformed context must not participate in local selection.
    ROOT.parent.mkdir(mode=0o700)
    normal = ROOT.parent / "config.toml"
    normal.write_bytes(b"not a context")
    normal.chmod(0o600)
    address = port()
    with ExitStack() as stack:
        children = []
        for _ in range(2):
            child = start("local", "up", "--init", "--port", address)
            stack.callback(stop_child, child)
            children.append(child)
        results = [child.communicate(timeout=50) for child in children]
    assert sorted(child.returncode for child in children) == [0, 1]
    assert not any(b"eff_tok_" in out + err for out, err in results)
    for child, (out, err) in zip(children, results):
        if child.returncode == 1:
            loser = json.loads(out)
            assert loser["reason"] in ("already_initialized", "busy"), (loser, err)
    first = local("status")
    assert first["state"] == "ready" and first["node"] == "not_configured"
    assert first["endpoint"] == f"http://127.0.0.1:{address}"
    assert locked("hub") and not locked("node")
    saved = RECORD.read_bytes()
    assert local("up") == first
    assert local("up", "--init", code=1)["reason"] == "already_initialized"
    assert RECORD.read_bytes() == saved
    assert normal.read_bytes() == b"not a context"
    assert api("status")["admin_status"]["hub_id"] == first["hub_id"]
    assert rows("SELECT count(*) FROM auth_tokens") == [(1,)]
    for name in ("", "hub", "node"):
        assert (ROOT / name).stat().st_mode & 0o777 == 0o700
    for name in ("local.lock", "state.lock", "local.json", "owner.token", "hub.sock"):
        assert (ROOT / name).stat().st_mode & 0o777 == 0o600
    with closing(HTTPConnection("127.0.0.1", int(address), timeout=5)) as conn:
        conn.request("POST", "/_local/finish", b"{}", headers(first))
        response = conn.getresponse()
        assert response.status == 404, (response.status, response.read())
    assert local("down")["state"] == local("down")["state"] == "stopped"
    assert not locked("hub")
    with socket.socket() as foreign:
        foreign.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        foreign.bind(("127.0.0.1", int(address)))
        foreign.listen()
        assert local("up", code=1)["reason"] == "address_in_use"
        api("status", code=1)
        assert local("down")["state"] == "stopped"
        foreign.settimeout(0.1)
        try:
            foreign.accept()
        except TimeoutError:
            pass
        else:
            raise AssertionError("an unrelated listener received local traffic")
    assert identity(local("up")) == identity(first)
    return first


def add_node(file, work):
    before = RECORD.read_bytes()
    # An occupied service name must prevent even the first enrollment.
    path = ROOT / "node.sock"
    with socket.socket(socket.AF_UNIX) as occupied:
        occupied.bind(str(path))
        path.chmod(0o600)
        occupied.listen(1)
        inode = path.stat().st_ino
        assert local("up", "--node", "--work-root", work, code=1)["reason"] == "identity_conflict"
        assert path.stat().st_ino == inode
        assert RECORD.read_bytes() == before and not rows("SELECT * FROM node_enrollments")
    for path in (work / "bad\x7f", work / os.fsdecode(b"bad\xff")):
        assert local("up", "--node", "--work-root", path, code=1)["reason"] == "invalid_root"
    assert RECORD.read_bytes() == before and not rows("SELECT * FROM node_enrollments")
    owner = ROOT / "owner.token"
    backup = owner.with_suffix(".offline")
    owner.rename(backup)
    assert local("up", "--node", "--work-root", work, code=1)["reason"] == "owner_unavailable"
    assert record()["node"] is None and not rows("SELECT * FROM node_enrollments")
    assert local("up")["state"] == "ready"
    backup.rename(owner)
    owner.chmod(0o400)
    api("status", code=1)
    assert local("status")["state"] == "ready"
    owner.chmod(0o600)
    # A service principal can mint for the tag, but its Nodes have a manager.
    Path("service.json").write_text(json.dumps({
        "kind": "service", "is_orchestrator": True, "allowed_node_tags": ["local"],
    }))
    principal = api("principal", "put", "scheduler", "-f", "service.json")["principal"]
    token, token_id = issue_token(principal["principal_id"], "scheduler")
    saved = owner.read_bytes()
    try:
        owner.write_bytes(token)
        assert local("up", "--node", "--work-root", work, code=1)["reason"] == "owner_unavailable"
        assert record()["node"] is None and not rows("SELECT * FROM node_enrollments")
        assert not rows("SELECT * FROM nodes")
    finally:
        owner.write_bytes(saved)
        api("token", "revoke", token_id)
    # A launcher may block SIGCHLD. The Node still has to execute the tool below.
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    try:
        child = start("local", "up", "--node", "--work-root", work)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    result = finish(child)
    assert result["node"] == "ready" and result["session_epoch"] == 1
    assert locked("node") and locked("hub")
    assert [(result["node_id"],)] == rows("SELECT node_id FROM nodes")
    assert api("node", "list")["items"][0]["allowed_cwd_roots"] == [str(work)]
    assert local("up") == result
    assert (ROOT / "node.sock").stat().st_mode & 0o777 == 0o600
    other = Path("other").absolute()
    other.mkdir()
    assert local("up", "--node", "--work-root", other, code=1)["reason"] == "invalid_root"
    bad = file.parent / "other.yaml"
    bad.write_text(file.read_text() + "node_ids: [node_0123456789ab7def8123456789abcdef]\n")
    local("up", "-f", bad, "--out", "bad.json", code=1)
    assert rows("SELECT count(*) FROM tool_revisions") == [(0,)]
    assert not Path("bad.json").exists()
    return result


def finish_status(probe):
    try:
        out, err = probe.communicate(timeout=30)
    except BaseException:
        stop_child(probe)
        raise
    for secret in (b"eff_tok_", b"eff_node_", b"eff_enr_"):
        assert secret not in out + err, "credential in command output"
    assert probe.returncode in (0, 1), (probe.returncode, out, err)
    return json.loads(out), err


def controlled_test(file, work, node):
    script = Path("source/count.py")
    marker = work / "ran"
    release = work / "release"
    script.write_text(
        "from pathlib import Path\nimport time\n"
        "with open('ran', 'a') as marker:\n    marker.write('x')\n"
        "while not Path('release').exists():\n    time.sleep(0.02)\n"
        + script.read_text()
    )
    tables = ["principals", "auth_tokens", "accounts", "profiles", "profile_editions",
              "grants", "nodes", "node_enrollments", "executions"]

    def snapshot():
        return {name: rows(f"SELECT * FROM {name}") for name in tables}

    before = snapshot()
    first = local("up", "-f", file, "--out", "first.json")
    second = local("up", "-f", file, "--out", "second.json")
    # Both absolute names fit, but concatenating their paths would exceed PATH_MAX.
    source = Path(*(["s" * 190] * 12)).absolute()
    output = Path(*(["o" * 190] * 12)).absolute() / "prepared.json"
    shutil.copytree(file.parent, source)
    output.parent.mkdir(parents=True)
    deep = local("up", "-f", source / file.name, "--out", output)
    assert not marker.exists() and snapshot() == before
    assert rows("SELECT count(*) FROM tool_revisions") == [(1,)]
    assert first["stage"]["entries"] == second["stage"]["entries"] == deep["stage"]["entries"]
    assert Path("first.json").read_bytes() == Path("second.json").read_bytes()
    assert Path("first.json").stat().st_mode & 0o777 == 0o600
    args = ("test", "-f", "first.json", "--tool", "count", "--node", node)
    with ExitStack() as stack:
        child = start("--local", *args)
        stack.callback(stop_child, child)
        try:
            wait_for(marker.exists)
            [(execution,)] = rows("SELECT execution_id FROM executions")
            refused = local("down", code=1)
            assert refused["reason"] == "busy" and refused["admission"] == "open"
            assert refused["state"] == "ready" and child.poll() is None
            # Repeated refused downs reuse the same Open(busy) record (ABA);
            # concurrent status probes must never report healthy services unavailable.
            for _ in range(3):
                with ExitStack() as iter_stack:
                    down = start("local", "down")
                    iter_stack.callback(stop_child, down)
                    statuses = []
                    for _ in range(2):
                        probe = start("local", "status")
                        iter_stack.callback(stop_child, probe)
                        statuses.append(probe)
                    assert finish(down, code=1)["reason"] == "busy"
                    for probe in statuses:
                        res, err = finish_status(probe)
                        assert res["state"] in ("ready", "starting", "stopping", "degraded"), (res, err)
                        assert res["reason"] not in (
                            "unavailable", "node_unavailable", "interrupted", "identity_conflict",
                        ), (res, err)
            assert marker.read_text() == "x"
        finally:
            release.touch()
        detail = finish(child)
    assert detail["state"] == "succeeded" and detail["execution_id"] == execution
    assert detail["payload"]["value"] == {"count": 2}
    assert api("execution", "get", execution, "--sensitive") == detail
    assert api("test", "-f", output, "--tool", "count", "--node", node)["state"] == "succeeded"
    assert marker.read_text() == "xx"
    wait_for(lambda: rows("SELECT acked_by_hub FROM execution_receipts", node=True) == [(1,), (1,)])
    return detail, args


def read_command(client, service):
    client.settimeout(4)
    request = bytearray()
    while data := client.recv(16384):
        request += data
        assert len(request) < 32768
        if service == "hub" and b"\r\n\r\n" in request:
            head, body = request.split(b"\r\n\r\n", 1)
            length = next(int(line.split(b":", 1)[1]) for line in head.lower().splitlines()
                          if line.startswith(b"content-length:"))
            if len(body) == length:
                return bytes(request), json.loads(body)["command"]["operation"]
    return bytes(request), json.loads(request)["command"]["operation"]


def relay(request, target):
    with socket.socket(socket.AF_UNIX) as upstream:
        upstream.settimeout(10)
        upstream.connect(str(target))
        upstream.sendall(request)
        if target.name.startswith("node"):
            upstream.shutdown(socket.SHUT_WR)
        response = bytearray()
        while data := upstream.recv(16384):
            response += data
        return bytes(response)


@contextmanager
def pause_control(
    service, operation, *command_args, forward_and_drop=False, status=None, stale_retry=False,
    finish_first=None,
):
    # Interpose on exactly one private command. Restore the actual socket
    # before starting the second client. No timing guesses or production hooks.
    path = ROOT / f"{service}.sock"
    original = ROOT / f"{service}.real"
    proxy_tmp = ROOT / f"{service}.proxy"
    node_path = ROOT / "node.sock"
    node_original = ROOT / "node.real"
    node_proxy_tmp = ROOT / "node.proxy"
    if not command_args:
        command_args = ("down",)
    child = None

    def relay_preserving_inode(request, live_path, real_path, tmp_path):
        # While CLI is blocked awaiting this reply, swap the real socket inode
        # back into live_path so the service's own socket-inode verification
        # sees its bound inode without closing our listening proxy socket.
        live_path.rename(tmp_path)
        real_path.replace(live_path)
        try:
            return relay(request, live_path)
        finally:
            live_path.rename(real_path)
            tmp_path.replace(live_path)

    # When pausing Hub's Finish while a Node is running, keep the real hub.sock
    # untouched until the Node completes StopIfIdle (which pins hub.sock inode)
    # and drops node.lock, then interpose on hub.sock before releasing CLI.
    stage_via_node = (
        service == "hub"
        and operation == "finish"
        and record().get("node") is not None
        and locked("node")
    )
    try:
        with socket.socket(socket.AF_UNIX) as listener:
            listener.settimeout(12)
            if stage_via_node:
                node_path.rename(node_original)
                with socket.socket(socket.AF_UNIX) as node_listener:
                    node_listener.settimeout(12)
                    node_listener.bind(str(node_path))
                    node_path.chmod(0o600)
                    node_listener.listen()
                    child = start("local", *command_args)
                    while True:
                        conn, _ = node_listener.accept()
                        with conn:
                            request, name = read_command(conn, "node")
                            if name == "stop_if_idle":
                                node_original.replace(node_path)
                                reply = relay(request, node_path)
                                wait_for(lambda: not locked("node"))
                                path.rename(original)
                                listener.bind(str(path))
                                path.chmod(0o600)
                                listener.listen()
                                conn.sendall(reply)
                                break
                            conn.sendall(
                                relay_preserving_inode(request, node_path, node_original, node_proxy_tmp)
                            )
            else:
                path.rename(original)
                listener.bind(str(path))
                path.chmod(0o600)
                listener.listen()
                child = start("local", *command_args)
            first = None
            while True:
                conn, _ = listener.accept()
                with conn:
                    request, name = read_command(conn, service)
                    if name == operation:
                        if stale_retry and first is None:
                            first = request
                            conn.sendall(status)
                            continue
                        original.replace(path)
                        if finish_first is not None:
                            relay(finish_first, path)
                            wait_for(lambda: record()["phase"]["state"] == "stopped" and not locked("hub"))
                            conn.close()
                        elif stale_retry:
                            relay(first, path)
                            reply = relay(request, path)
                            assert b'"identity_conflict"' in reply, reply
                            conn.sendall(reply)
                        elif status is not None:
                            conn.sendall(status)
                        elif forward_and_drop:
                            relay(request, path)
                            conn.close()
                        yield child, request
                        break
                    conn.sendall(relay_preserving_inode(request, path, original, proxy_tmp))
    finally:
        if node_original.exists():
            node_original.replace(node_path)
        node_proxy_tmp.unlink(missing_ok=True)
        if original.exists():
            original.replace(path)
        proxy_tmp.unlink(missing_ok=True)
        stop_child(child)


def behind_barrier(detail, args, expected_execs, expected_markers):
    # Use a real authenticated TCP client and the local Unix client. A replay
    # of the old key still resolves to its original execution.
    state = record()
    assert state["phase"]["state"] in ("frozen", "stopping_node", "node_stopped", "reopening")
    fields = ("hub_id", "history_id", "caller_principal_id", "request_id",
              "tool_id", "tool_version", "definition_digest", "node_id")
    request = {key: detail[key] for key in fields}
    request.update(arguments=json.loads(Path("source/example.json").read_text()), wait_ms=0)
    endpoint = state["endpoint"].removeprefix("http://")
    with closing(HTTPConnection(endpoint, timeout=5)) as conn:
        for replay in (True, False):
            if not replay:
                request["request_id"] = f"{time.time_ns() // 1_000_000:012x}7{uuid.uuid4().hex[13:]}"
            conn.request("POST", "/v1/tools/count/test", json.dumps(request), headers(detail))
            response = conn.getresponse()
            body = json.loads(response.read())
            if replay:
                assert response.status == 200 and body == detail
            else:
                assert response.status == 503 and body["code"] == "admission_closed"
    unix_err = api(*args, code=1)
    assert b"HTTP 503" in unix_err and b"admission_closed" in unix_err, unix_err
    assert rows("SELECT count(*) FROM executions") == [(expected_execs,)]
    assert Path("work/ran").read_text() == "x" * expected_markers


def verify_live_execution(args, expected_execs, expected_markers, seen_ids):
    result = api(*args)
    assert result["state"] == "succeeded" and result["execution_id"] not in seen_ids
    seen_ids.add(result["execution_id"])
    assert rows("SELECT count(*) FROM executions") == [(expected_execs,)]
    assert Path("work/ran").read_text() == "x" * expected_markers
    wait_for(lambda: rows("SELECT count(*) FROM execution_receipts WHERE acked_by_hub = 1", node=True) == [(expected_execs,)])
    return result


def busy_checkpoint(pair, detail, args, seen_ids):
    # A read transaction prevents truncation of the WAL at shutdown.
    with closing(sqlite3.connect(f"file:{ROOT}/node/node.sqlite3?mode=ro", uri=True)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM execution_receipts").fetchone()
        assert local("down", code=1)["state"] == "interrupted"
    assert not locked("node") and locked("hub")
    assert record()["phase"]["state"] == "stopping_node"
    for action in ("status", "down"):
        report = local(action, code=1)
        assert report["state"] == "interrupted" and report["next"] == "local up"
    behind_barrier(detail, args, len(seen_ids), len(seen_ids))
    assert identity(local("up")) == identity(pair)
    assert record()["phase"]["state"] == "open"
    verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)

    with closing(sqlite3.connect(f"file:{ROOT}/hub/hub.sqlite3?mode=ro", uri=True)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM nodes").fetchone()
        stopped = local("down")
        assert stopped["state"] == "stopped" and stopped["last_failure"] == "checkpoint_incomplete"
    assert not locked("node") and not locked("hub")
    assert identity(local("up")) == identity(pair)
    verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)


def check_stopped_ownership(pair):
    saved = RECORD.read_bytes()

    def conflict():
        for action in ("status", "up", "down"):
            result = local(action, code=1)
            assert result["state"] == "conflict" and result["reason"] == "identity_conflict"

    for path in (ROOT, ROOT / "hub", RECORD, ROOT / "state.lock", ROOT / "node/managed"):
        original = path.stat().st_mode & 0o777
        path.chmod(original | 0o040)
        conflict()
        path.chmod(original)
    for path in (ROOT / "local.lock", ROOT / "hub.sock", ROOT / "node.sock", RECORD):
        backup = path.with_suffix(".original")
        path.rename(backup)
        path.symlink_to(backup.name)
        conflict()
        assert path.is_symlink()
        backup.replace(path)
    hardlink = ROOT / "duplicate"
    os.link(RECORD, hardlink)
    conflict()
    hardlink.unlink()
    changed = json.loads(saved)
    changed["version"] = 1
    for content in (json.dumps(changed).encode(), b" " * 65537, saved[:-1], b"{}"):
        RECORD.write_bytes(content)
        conflict()
        assert RECORD.read_bytes() == content
    RECORD.write_bytes(saved)
    assert identity(local("status")) == identity(pair)
    assert not locked("node") and not locked("hub")


def missing_hub_completion():
    work = Path("work").absolute()
    work.mkdir()
    pair = local("up", "--init", "--port", port())
    for add in (False, True):
        if add:
            pair = local("up", "--node", "--work-root", work)
        # A detached Finish may win after up has already inspected the Hub.
        with pause_control("hub", "finish") as (child, pending):
            child.kill()
            child.wait()
        command = "begin_reopen" if add else "abort_check"
        with pause_control("hub", command, "up", finish_first=pending) as (child, _):
            recovered = finish(child)
            assert identity(recovered) == identity(pair) and recovered["state"] == "ready"
        # Pin a snapshot *before* a write to keep the checkpoint from
        # completing until the fixture has locked out the final marker.
        with closing(sqlite3.connect(f"file:{ROOT}/hub/hub.sqlite3?mode=ro", uri=True)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT count(*) FROM nodes").fetchone()
            api("principal", "put", "pair-demo" if add else "single-demo", "--kind", "member")
            with pause_control("hub", "finish") as (child, request):
                child.kill()
                child.wait()
                with socket.socket(socket.AF_UNIX) as control, (ROOT / "state.lock").open() as lock:
                    control.connect(str(ROOT / "hub.sock"))
                    control.sendall(request)
                    wait_for(lambda: record()["phase"]["state"] == "stopping_hub")
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    reader.rollback()
                    wait_for(lambda: not locked("hub"))
        for action in ("down", "status"):
            result = local(action, code=1)
            assert result["state"] == "interrupted" and result["next"] == "local up"
        with late_child(HUB, "serve"):
            assert record()["phase"]["state"] == "reopening"
            assert local("status", code=1)["state"] == "interrupted"
            assert local("down", code=1)["next"] == "local up"
            assert identity(local("up")) == identity(pair)
    # Missing Hub in Frozen racing with a Node that wins StoppingNode ->
    # NodeStopped must release hub.lock, wait for node.lock, and recover.
    assert local("down")["state"] == "stopped"
    attempt_id = record()["phase"]["attempt_id"]
    nlock = (ROOT / "node/node.lock").open("rb")
    fcntl.flock(nlock, fcntl.LOCK_EX)
    slock = (ROOT / "state.lock").open("rb")
    fcntl.flock(slock, fcntl.LOCK_EX)
    up_child = None
    try:
        frozen = record()
        frozen["phase"] = {
            "state": "frozen",
            "attempt_id": attempt_id,
            "expires_ns": 9_000_000_000_000_000_000,
            "session": {"epoch": 1, "enqueued": 0},
        }
        write_record(frozen)
        up_child = start("local", "up")
        wait_for(lambda: locked("hub"))
        assert up_child.poll() is None
        frozen["phase"] = {"state": "stopping_node", "attempt_id": attempt_id}
        write_record(frozen)
        fcntl.flock(slock, fcntl.LOCK_UN)
        wait_for(lambda: not locked("hub"))
        with (ROOT / "state.lock").open("rb") as relock:
            fcntl.flock(relock, fcntl.LOCK_EX)
            frozen["phase"] = {"state": "node_stopped", "attempt_id": attempt_id}
            write_record(frozen)
        fcntl.flock(nlock, fcntl.LOCK_UN)
        recovered = finish(up_child, code=0)
    finally:
        slock.close()
        nlock.close()
        stop_child(up_child)
    assert identity(recovered) == identity(pair) and recovered["state"] == "ready"
    local("down")


def interrupt_shutdown(pair, detail, args, seen_ids):
    with pause_control("hub", "freeze") as (child, _):
        assert record()["phase"]["state"] == "checking"
        child.kill()
        child.wait()
    assert local("status", code=1)["state"] == "interrupted"
    assert identity(local("up")) == identity(pair)
    with pause_control("node", "stop_if_idle") as (child, request):
        assert local("status", code=1)["state"] == "stopping"
        behind_barrier(detail, args, len(seen_ids), len(seen_ids))
        child.kill()
        child.wait()
    interrupted = local("status", code=1)
    assert interrupted["state"] == "interrupted" and interrupted["admission"] == "closed"
    assert identity(local("up")) == identity(pair)
    stale = json.loads(relay(request, ROOT / "node.sock"))
    assert stale["error"] and local("status")["state"] == "ready"
    verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)

    # Dropped replies while the coordinator stays alive must resolve safely
    # from the record and sidecars for all five mutating control operations.
    http_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    with pause_control("hub", "freeze", status=http_503) as (child, _):
        res = finish(child, code=0)
        assert res["state"] == "stopped" and not locked("node") and not locked("hub")
    assert identity(local("up")) == identity(pair)
    with pause_control("hub", "finish", status=http_503) as (child, _):
        res = finish(child, code=0)
        assert res["state"] == "stopped" and not locked("node") and not locked("hub")
    assert identity(local("up")) == identity(pair)
    with pause_control("hub", "freeze", status=http_503, stale_retry=True) as (child, _):
        res = finish(child, code=1)
        assert res["state"] == "interrupted" and res["reason"] == "interrupted", res
        assert res["admission"] == "open" and record()["last_failure"] == "interrupted", res
    assert local("status")["state"] == "ready"
    with pause_control("hub", "freeze", forward_and_drop=True) as (child, _):
        res = finish(child, code=1)
        assert res["state"] == "ready" and res["admission"] == "open"
        assert res["reason"] != "identity_conflict" and record()["last_failure"] != "identity_conflict"
    with pause_control("node", "stop_if_idle", forward_and_drop=True) as (child, _):
        res = finish(child, code=0)
        assert res["state"] == "stopped" and not locked("node") and not locked("hub")
    assert identity(local("up")) == identity(pair)
    verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)
    with pause_control("hub", "finish", forward_and_drop=True) as (child, _):
        res = finish(child, code=0)
        assert res["state"] == "stopped" and not locked("node") and not locked("hub")
    assert identity(local("up")) == identity(pair)
    with pause_control("hub", "finish") as (child, _):
        child.kill()
        child.wait()
    assert record()["phase"]["state"] == "node_stopped"
    # A failed writer transaction invalidates the proof even after the
    # competing writer releases the lock. Only an explicit up can recover.
    with closing(sqlite3.connect(ROOT / "hub/hub.sqlite3")) as writer:
        writer.execute("BEGIN IMMEDIATE")
        refused = local("down", code=1)
    for result in (refused, local("status", code=1), local("down", code=1)):
        assert result["state"] == "interrupted" and result["admission"] == "closed", result
        assert result["reason"] == "verification_failed" and result["next"] == "local up", result
    with pause_control("hub", "begin_reopen", "up", forward_and_drop=True) as (child, _):
        res = finish(child, code=0)
        assert identity(res) == identity(pair) and res["state"] == "ready"
    with pause_control("hub", "finish") as (child, _):
        child.kill()
        child.wait()
    with late_child(NODE, "serve", proceed=True):
        assert record()["phase"]["state"] == "reopening"
    with pause_control("hub", "complete_reopen", "up", forward_and_drop=True) as (child, _):
        res = finish(child, code=0)
        assert identity(res) == identity(pair) and res["state"] == "ready"
    verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)

    for resume in ("before_spawn", "before_open", "down"):
        with pause_control("hub", "finish") as (child, _):
            assert not locked("node") and locked("hub")
            assert record()["phase"]["state"] == "node_stopped"
            behind_barrier(detail, args, len(seen_ids), len(seen_ids))
            child.kill()
            child.wait()
        assert local("status", code=1)["state"] == "interrupted"
        if resume == "before_spawn":
            with late_child(NODE, "serve"):
                assert record()["phase"]["state"] == "reopening"
                assert not locked("node")
                assert local("down", code=1)["next"] == "local up"
                behind_barrier(detail, args, len(seen_ids), len(seen_ids))
                assert identity(local("up")) == identity(pair)
        elif resume == "before_open":
            # The service starts with the original launch ID after the CLI
            # has exited. It can reach Ready but cannot reopen admission.
            with late_child(NODE, "serve", proceed=True):
                assert record()["phase"]["state"] == "reopening"
            assert locked("node")
            assert local("status", code=1)["state"] == "interrupted"
            assert local("down", code=1)["state"] == "interrupted"
            # Occupying .n.sock during Reopening must block CompleteReopen without opening admission.
            stage_sock = ROOT / ".n.sock"
            with socket.socket(socket.AF_UNIX) as occupied:
                occupied.bind(str(stage_sock))
                stage_sock.chmod(0o600)
                occupied.listen(1)
                try:
                    conflict = local("up", code=1)
                    assert conflict["reason"] == "identity_conflict", conflict
                    assert record()["phase"]["state"] == "reopening"
                    assert local("status", code=1)["admission"] == "closed"
                finally:
                    stage_sock.unlink(missing_ok=True)
            behind_barrier(detail, args, len(seen_ids), len(seen_ids))
        else:
            assert local("down")["state"] == "stopped"
            assert not locked("node") and not locked("hub")
        assert identity(local("up")) == identity(pair)
        assert rows("SELECT count(*) FROM nodes") == [(1,)]
        assert api("execution", "get", detail["execution_id"], "--sensitive") == detail
        verify_live_execution(args, len(seen_ids) + 1, len(seen_ids) + 1, seen_ids)


def check_cli_regressions(pair, file):
    # Non-canonical ports must fail with syntax exit 2, and a dangling symlink
    # with a trailing slash must report conflict rather than absent.
    for bad_port in ("+8080", "00080"):
        assert local("up", "--init", "--port", bad_port, code=2)
    dangling = Path("dangling-link")
    dangling.symlink_to("no-such-target")
    for verb in ("status", "down"):
        res = finish(
            subprocess.Popen(
                [CLI, "--config-dir", f"{dangling}/", "-o", "json", "local", verb],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV,
            ),
            code=1,
        )
        assert res["state"] == "conflict" and res["reason"] == "identity_conflict", res
    dangling.unlink()

    # Revoked owner.token on local up -f must surface owner_unavailable rather
    # than preparation_failed.
    [(principal_id,)] = rows("SELECT principal_id FROM principals WHERE kind = 'admin'")
    extra_secret, extra_id = issue_token(principal_id, "temp-revoked")
    api("token", "revoke", extra_id)
    owner_path = ROOT / "owner.token"
    saved_owner = owner_path.read_bytes()
    try:
        owner_path.write_bytes(extra_secret)
        owner_path.chmod(0o600)
        revoked = local("up", "-f", file, "--out", "revoked.json", code=1)
        assert revoked["reason"] == "owner_unavailable", revoked
        assert not Path("revoked.json").exists()
    finally:
        owner_path.write_bytes(saved_owner)
        owner_path.chmod(0o600)

    # Concurrent local status probes within the 3-inspect-handler budget must
    # succeed without contending on sidecar locks, and bursts above 3 must never
    # report false ownership conflicts.
    for _ in range(4):
        with ExitStack() as stack:
            probes = []
            for _ in range(3):
                probe = start("local", "status")
                stack.callback(stop_child, probe)
                probes.append(probe)
            for probe in probes:
                res = finish(probe, code=0)
                assert res["state"] == "ready" and identity(res) == identity(pair), res
    with ExitStack() as stack:
        burst = []
        for _ in range(12):
            probe = start("local", "status")
            stack.callback(stop_child, probe)
            burst.append(probe)
        for probe in burst:
            res, err = finish_status(probe)
            assert res["reason"] not in ("identity_conflict", "interrupted"), (res, err)
            assert res["state"] in ("ready", "degraded"), (res, err)

    # A stale/mismatched valid UUIDv7 node.launch_id must reach node.sock and
    # fail closed as identity_conflict across status, down, and up instead of
    # degrading to node_unavailable, freezing Hub, or hanging in ensure_node.
    saved_record = record()
    try:
        tampered = json.loads(json.dumps(saved_record))
        orig_launch = saved_record["node"]["launch_id"]
        tampered["node"]["launch_id"] = orig_launch[:-1] + ("0" if orig_launch[-1] != "0" else "1")
        write_record(tampered)
        for cmd in ("status", "down", "up"):
            t0 = time.monotonic()
            conflict = local(cmd, code=1)
            assert (
                conflict["state"] == "conflict"
                and conflict["reason"] == "identity_conflict"
                and conflict["installation_id"] == saved_record["installation_id"]
                and conflict["hub"] == "ready"
            ), (cmd, conflict)
            assert time.monotonic() - t0 < 5.0, (cmd, conflict)
        assert record() == tampered
    finally:
        write_record(saved_record)
    assert local("status")["state"] == "ready"

    # Token output failure in --local mode must preserve --local in its hint.
    with open("/dev/full", "wb") as full:
        proc = subprocess.run(
            [CLI, "--config-dir", "config", "--local", "token", "create", "--label", "full", principal_id],
            stdin=subprocess.DEVNULL, stdout=full, stderr=subprocess.PIPE, env=ENV, timeout=15,
        )
        assert proc.returncode == 1 and b"efferian --local token revoke " in proc.stderr, proc.stderr
        token_id = proc.stderr.decode().split("efferian --local token revoke ", 1)[1].split("'", 1)[0]
        api("token", "revoke", token_id)


def check_hub_restart_seams(pair, hub_only_record, file):
    # Rolling back local.json to a Hub-only snapshot while enrolled Node state
    # remains on disk must fail closed as identity_conflict.
    assert local("down")["state"] == "stopped"
    saved = RECORD.read_bytes()
    try:
        write_record(hub_only_record)
        for cmd in ("status", "up", "down"):
            conflict = local(cmd, code=1)
            assert conflict["state"] == "conflict" and conflict["reason"] == "identity_conflict", (
                cmd,
                conflict,
            )
    finally:
        write_record(json.loads(saved))

    # Verify Phase::Open Hub restart fails closed BEFORE starting Hub in all
    # four Node sidecar/socket conflict modes:
    # (a) node.lock free + occupied .n.sock;
    # (b) LOCK_EX on node.lock (>250ms so CLI enters the Inspect branch) +
    #     occupied .n.sock;
    # (c) LOCK_EX on node.lock + mock node.sock replying with error=None and
    #     mismatched launch_id while .n.sock is ABSENT (isolating Inspect
    #     identity check in ensure_hub);
    # (d) LOCK_EX on node.lock + mock node.sock replying with matching identity
    #     while .n.sock is simultaneously occupied.
    open_record = json.loads(saved)
    open_record["phase"] = {"state": "open"}
    write_record(open_record)
    hub_sock_ino = (ROOT / "hub.sock").stat().st_ino
    stage_sock = ROOT / ".n.sock"
    node_sock = ROOT / "node.sock"

    def run_mock_node_case(match_identity):
        node_sock.unlink(missing_ok=True)
        inspect_count = [0]
        ready = threading.Event()
        done = threading.Event()
        def mock_node_owner():
            with open(ROOT / "node/node.lock", "r+b") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                with socket.socket(socket.AF_UNIX) as srv:
                    srv.bind(str(node_sock))
                    node_sock.chmod(0o600)
                    srv.listen(4)
                    srv.settimeout(0.05)
                    ready.set()
                    while not done.is_set():
                        try:
                            conn, _ = srv.accept()
                        except TimeoutError:
                            continue
                        with conn:
                            raw = b""
                            while not raw.endswith(b"\n"):
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                raw += chunk
                            if not raw:
                                continue
                            req = json.loads(raw)
                            assert req["command"]["operation"] == "inspect", req
                            inspect_count[0] += 1
                            reply_id = dict(req["identity"])
                            if not match_identity:
                                orig = reply_id["launch_id"]
                                reply_id["launch_id"] = orig[:-1] + ("0" if orig[-1] != "0" else "1")
                            reply = {
                                "identity": reply_id,
                                "endpoint": open_record["endpoint"],
                                "phase": open_record["phase"],
                                "admission": "unknown",
                                "reopen_required": False,
                                "ready": False,
                                "epoch": None,
                                "error": None,
                            }
                            conn.sendall((json.dumps(reply) + "\n").encode())
        server_thread = threading.Thread(target=mock_node_owner)
        server_thread.start()
        try:
            assert ready.wait(timeout=5)
            conflict = local("up", code=1)
        finally:
            done.set()
            server_thread.join(timeout=5)
        assert inspect_count[0] >= 2, (
            match_identity,
            inspect_count[0],
            "CLI must probe live node.sock via Inspect in ensure_hub as well as final status",
        )
        assert conflict["reason"] == "identity_conflict", (match_identity, conflict)
        assert not locked("hub"), "Hub must not start on Node identity or .n.sock conflict"
        assert record()["hub_launch_id"] == open_record["hub_launch_id"]
        assert (ROOT / "hub.sock").stat().st_ino == hub_sock_ino

    try:
        # Case (c): isolated mismatched launch_id with error=None and NO .n.sock.
        stage_sock.unlink(missing_ok=True)
        run_mock_node_case(match_identity=False)

        with socket.socket(socket.AF_UNIX) as occupied:
            occupied.bind(str(stage_sock))
            stage_sock.chmod(0o600)
            occupied.listen(1)
            inode = stage_sock.stat().st_ino
            for hold_node_lock in (False, True):
                node_held = threading.Event()
                release_node = threading.Event()
                holder = None
                up_proc = None
                try:
                    if hold_node_lock:
                        def hold_node():
                            with open(ROOT / "node/node.lock", "r+b") as fh:
                                fcntl.flock(fh, fcntl.LOCK_EX)
                                node_held.set()
                                release_node.wait(timeout=10)
                        holder = threading.Thread(target=hold_node)
                        holder.start()
                        assert node_held.wait(timeout=5)
                    up_proc = start("local", "up")
                    if holder is not None:
                        wait_for(lambda: locked_file(ROOT / "local.lock"))
                        # Hold LOCK_EX well past the 250ms sidecar retry window so
                        # ensure_hub definitely takes the held-node Inspect path.
                        time.sleep(0.35)
                        assert up_proc.poll() is None, "up should wait while node.lock is unconfirmed"
                        assert record()["hub_launch_id"] == open_record["hub_launch_id"], (
                            "Hub launch_id must not advance while node.lock owner is unconfirmed"
                        )
                        assert (ROOT / "hub.sock").stat().st_ino == hub_sock_ino, (
                            "Hub must not start while node.lock owner is unconfirmed"
                        )
                        release_node.set()
                        holder.join(timeout=5)
                    conflict = finish(up_proc, code=1)
                finally:
                    release_node.set()
                    if holder is not None:
                        holder.join(timeout=5)
                    stop_child(up_proc)
                assert conflict["reason"] == "identity_conflict", (hold_node_lock, conflict)
                assert stage_sock.stat().st_ino == inode
                assert not locked("hub"), "Hub must not start on Node socket conflict"
                assert record()["hub_launch_id"] == open_record["hub_launch_id"], (
                    "Hub launch_id must not advance before Node socket pre-check"
                )
                assert (ROOT / "hub.sock").stat().st_ino == hub_sock_ino, (
                    "Hub must not rebind hub.sock on Node socket conflict"
                )

            # Case (d): verified live Node identity while .n.sock is occupied.
            run_mock_node_case(match_identity=True)
    finally:
        stage_sock.unlink(missing_ok=True)
        node_sock.unlink(missing_ok=True)
    write_record(json.loads(saved))

    # When init (or an exiting helper) still briefly holds hub.lock after
    # publishing Phase::Open, local up must wait and start Hub within the same
    # 45s budget. Synchronize release on CLI acquiring local.lock so the
    # contended hub.lock branch is deterministically hit.
    write_record(open_record)
    held_started = threading.Event()
    release_hub = threading.Event()
    def hold_hub_lock():
        with open(ROOT / "hub/hub.lock", "r+b") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            held_started.set()
            release_hub.wait(timeout=10)
    holder = threading.Thread(target=hold_hub_lock)
    holder.start()
    up_proc = None
    try:
        assert held_started.wait(timeout=5)
        up_proc = start("local", "up")
        wait_for(lambda: locked_file(ROOT / "local.lock"))
        time.sleep(0.15)
        release_hub.set()
        resumed = finish(up_proc)
        holder.join(timeout=5)
    finally:
        release_hub.set()
        holder.join(timeout=5)
        stop_child(up_proc)
    assert resumed["state"] == "ready" and identity(resumed) == identity(pair), resumed

    # A stalled stdout pipe must not retain local.lock after local down has
    # already stopped both services and captured its final status.
    r_fd, w_fd = os.pipe()
    down_proc = None
    try:
        os.set_blocking(w_fd, False)
        chunk = b"x" * 4096
        while True:
            try:
                os.write(w_fd, chunk)
            except BlockingIOError:
                break
        os.set_blocking(w_fd, True)
        down_proc = subprocess.Popen(
            [CLI, "--config-dir", "config", "-o", "json", "local", "down"],
            stdin=subprocess.DEVNULL, stdout=w_fd, stderr=subprocess.PIPE, env=ENV,
        )
        os.close(w_fd)
        w_fd = -1
        # Services stop and local.lock drops even while stdout remains full.
        wait_for(
            lambda: not locked("hub")
            and not locked("node")
            and not locked_file(ROOT / "local.lock")
        )
        assert down_proc.poll() is None, "down should still be blocked on full stdout pipe"
        assert local("status")["state"] == "stopped"
        # Drain the filler + final JSON report within a bounded deadline so a
        # wedged stdout writer cannot hang the harness indefinitely.
        os.set_blocking(r_fd, False)
        drained = bytearray()
        drain_until = time.monotonic() + 15
        while True:
            remaining = drain_until - time.monotonic()
            assert remaining > 0, "timed out draining down stdout pipe"
            ready, _, _ = select.select([r_fd], [], [], remaining)
            assert ready, "timed out waiting for down stdout pipe"
            data = os.read(r_fd, 65536)
            if not data:
                break
            drained += data
        _, err = down_proc.communicate(timeout=10)
        assert down_proc.returncode == 0, (down_proc.returncode, err)
        report = json.loads(drained.lstrip(b"x"))
        assert report["state"] == "stopped", report
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)
        stop_child(down_proc)
    # Restore ready pair for remaining lifecycle assertions.
    assert identity(local("up")) == identity(pair)

    # Standalone --local plan and --local stage must enforce the same private
    # config_dir isolation for both source files and --out.
    bad_plan_out = api("plan", "-f", str(file), "--out", str(ROOT / ".n.sock"), code=1)
    assert b"conflict with configuration" in bad_plan_out, bad_plan_out
    assert not (ROOT / ".n.sock").exists()
    secret_dir = Path("secret-source")
    shutil.copytree(file.parent, secret_dir)
    secret_op = secret_dir / "count.yaml"
    secret_op.write_text(
        secret_op.read_text().replace(
            "file: ./count.py",
            "file: ../config/local/node/node.token",
        )
    )
    bad_secret_plan = api(
        "plan", "-f", str(secret_dir / "deployment.yaml"), "--out", "secret-plan.json", code=1
    )
    assert b"conflict with configuration" in bad_secret_plan, bad_secret_plan
    assert not Path("secret-plan.json").exists()
    api("plan", "-f", str(file), "--out", "valid-plan.json", code=0)
    bad_stage_out = api(
        "stage", "-f", str(file), "--plan", "valid-plan.json",
        "--out", str(ROOT / ".n.sock"), code=1,
    )
    assert b"conflict with configuration" in bad_stage_out, bad_stage_out
    assert not (ROOT / ".n.sock").exists()
    bad_stage_plan = api(
        "stage", "-f", str(file), "--plan", str(ROOT / "local.json"),
        "--out", "bad-stage-plan.json", code=1,
    )
    assert b"conflict with configuration" in bad_stage_plan, bad_stage_plan
    assert not Path("bad-stage-plan.json").exists()
    # Hardlinked --plan into config_dir must be rejected on the open descriptor.
    linked_plan = Path("config/linked-plan.json")
    os.link("valid-plan.json", linked_plan)
    try:
        bad_linked_plan = api(
            "stage", "-f", str(file), "--plan", "valid-plan.json",
            "--out", "bad-linked-stage.json", code=1,
        )
        assert b"single-link" in bad_linked_plan, bad_linked_plan
        assert not Path("bad-linked-stage.json").exists()
    finally:
        linked_plan.unlink(missing_ok=True)
    # Tampering a deployment source to point at node.token after plan must be
    # rejected by --local stage's load_local_snapshot before verify/PUT.
    staged_copy = Path("stage-secret-copy")
    shutil.copytree(file.parent, staged_copy)
    staged_deploy = staged_copy / "deployment.yaml"
    api("plan", "-f", str(staged_deploy), "--out", "stage-copy-plan.json", code=0)
    staged_op = staged_copy / "count.yaml"
    staged_op.write_text(
        staged_op.read_text().replace(
            "file: ./count.py",
            "file: ../config/local/node/node.token",
        )
    )
    bad_secret_stage = api(
        "stage", "-f", str(staged_deploy), "--plan", "stage-copy-plan.json",
        "--out", "secret-staged.json", code=1,
    )
    assert b"conflict with configuration" in bad_secret_stage, bad_secret_stage
    assert not Path("secret-staged.json").exists()
    # Positive standalone --local stage exercises the full checked path.
    staged_ok = api(
        "stage", "-f", str(file), "--plan", "valid-plan.json",
        "--out", "valid-prepared.json", code=0,
    )
    assert staged_ok["kind"] == "prepared" and Path("valid-prepared.json").exists(), staged_ok

    # Standalone `--local test` enforces the same `--config-dir` and
    # single-link boundaries on `-f <prepared>` and deployment sources, and
    # preserves `--local` and `--config-dir` in its stdout-failure recovery hint.
    with open("/dev/full", "wb") as full:
        proc = subprocess.run(
            [
                CLI, "--config-dir", "config", "--local", "test",
                "-f", "valid-prepared.json", "--tool", "count",
                "--node", pair["node_id"],
            ],
            stdin=subprocess.DEVNULL, stdout=full, stderr=subprocess.PIPE, env=ENV, timeout=15,
        )
        assert (
            proc.returncode == 1
            and b"efferian --local execution get " in proc.stderr
            and b"--sensitive' using the same --config-dir" in proc.stderr
        ), proc.stderr
    bad_test_prepared = api(
        "test", "-f", str(ROOT / "local.json"), "--tool", "count",
        "--node", pair["node_id"], code=1,
    )
    assert b"conflict with configuration" in bad_test_prepared, bad_test_prepared
    linked_prepared = Path("config/linked-prepared.json")
    os.link("valid-prepared.json", linked_prepared)
    try:
        bad_linked_test = api(
            "test", "-f", "valid-prepared.json", "--tool", "count",
            "--node", pair["node_id"], code=1,
        )
        assert b"single-link" in bad_linked_test, bad_linked_test
    finally:
        linked_prepared.unlink(missing_ok=True)
    test_copy = Path("test-secret-copy")
    shutil.copytree(file.parent, test_copy)
    test_deploy = test_copy / "deployment.yaml"
    api("plan", "-f", str(test_deploy), "--out", "test-copy-plan.json", code=0)
    api(
        "stage", "-f", str(test_deploy), "--plan", "test-copy-plan.json",
        "--out", "test-copy-prepared.json", code=0,
    )
    test_op = test_copy / "count.yaml"
    test_op.write_text(
        test_op.read_text().replace(
            "file: ./count.py",
            "file: ../config/local/node/node.token",
        )
    )
    bad_secret_test = api(
        "test", "-f", "test-copy-prepared.json", "--tool", "count",
        "--node", pair["node_id"], code=1,
    )
    assert b"conflict with configuration" in bad_secret_test, bad_secret_test

    # `--local` profile plan, publish, upstream add and account put enforce the
    # same `--config-dir` path isolation and interoperate with sealed prepared files.
    local_profile = Path("local-profile.yaml")
    local_profile.write_text(
        "slug: local-demo\n"
        "discovery_mode: full\n"
        "bindings:\n"
        "  - tool: count\n"
        "    public_name: count\n"
    )
    bad_profile_out = api(
        "profile", "plan", "-f", "valid-prepared.json",
        "--profile", str(local_profile), "--out", str(ROOT / ".n.sock"), code=1,
    )
    assert b"conflict with configuration" in bad_profile_out, bad_profile_out
    assert not (ROOT / ".n.sock").exists()
    bad_profile_in = api(
        "profile", "plan", "-f", "valid-prepared.json",
        "--profile", str(ROOT / "local.json"), "--out", "bad-profile-release.json", code=1,
    )
    assert b"conflict with configuration" in bad_profile_in, bad_profile_in
    assert not Path("bad-profile-release.json").exists()
    planned_profile = api(
        "profile", "plan", "-f", "valid-prepared.json",
        "--profile", str(local_profile), "--out", "valid-release.json", code=0,
    )
    assert planned_profile["publication"]["slug"] == "local-demo", planned_profile
    bad_publish_plan = api(
        "publish", "-f", "valid-prepared.json", "--plan", str(ROOT / "local.json"), code=1,
    )
    assert b"conflict with configuration" in bad_publish_plan, bad_publish_plan
    published_profile = api(
        "publish", "-f", "valid-prepared.json", "--plan", "valid-release.json", code=0,
    )
    assert published_profile["outcome"] == "created", published_profile
    bad_upstream_file = api(
        "upstream", "add", "bad-up", "-f", str(ROOT / "local.json"), code=1,
    )
    assert b"conflict with configuration" in bad_upstream_file, bad_upstream_file
    bad_account_file = api(
        "account", "put", "bad-acc", "--shared",
        "--secret-from", f"file:{ROOT / 'owner.token'}", code=1,
    )
    assert b"conflict with configuration" in bad_account_file, bad_account_file

    # An occupied .n.sock before local down must fail closed before stopping
    # Node or leaving Hub frozen in NodeStopped.
    stray_stage = ROOT / ".n.sock"
    stray_stage.write_text("stray")
    try:
        conflict_down = local("down", code=1)
        assert conflict_down["state"] == "conflict", conflict_down
        assert conflict_down["reason"] == "identity_conflict", conflict_down
        assert locked("hub") and locked("node")
        assert record()["phase"]["state"] == "open"
    finally:
        stray_stage.unlink(missing_ok=True)
    healthy = local("status")
    assert healthy["state"] == "ready" and healthy["admission"] == "open", healthy

    # A resumed `local down` from `NodeStopped` (sending Finish) must detect a
    # stray `.h.sock` before stopping Hub.
    with pause_control("hub", "finish") as (down_child, _):
        assert not locked("node") and locked("hub")
        assert record()["phase"]["state"] == "node_stopped"
        down_child.kill()
        down_child.wait()
    stray_hub_stage = ROOT / ".h.sock"
    stray_hub_stage.write_text("stray")
    try:
        conflict_finish = local("down", code=1)
        assert conflict_finish["state"] == "conflict", conflict_finish
        assert conflict_finish["reason"] == "identity_conflict", conflict_finish
        assert locked("hub"), "Hub must not stop when Finish detects stray .h.sock"
        assert record()["phase"]["state"] == "node_stopped"
    finally:
        stray_hub_stage.unlink(missing_ok=True)
    assert local("down")["state"] == "stopped"

    # Negative branches in Reopening with hub.lock free: mismatched launch_id,
    # malformed JSON reply, or live matching Node paired with stray `.n.sock`
    # must fail before mutating hub_launch_id or starting Hub.
    reopen_attempt = record()["phase"]["attempt_id"]
    reopening_rec = record()
    reopening_rec["phase"] = {"state": "reopening", "attempt_id": reopen_attempt}
    write_record(reopening_rec)
    saved_hub_launch = reopening_rec["hub_launch_id"]
    for mode, expected_reason in (
        ("mismatch", "identity_conflict"),
        ("malformed", "verification_failed"),
        ("matching_with_stage", "identity_conflict"),
    ):
        ready = threading.Event()
        done = threading.Event()
        stray_n = ROOT / ".n.sock"
        def mock_reopen_node(mode=mode, ready=ready, done=done):
            with open(ROOT / "node/node.lock", "r+b") as lock_fh:
                fcntl.flock(lock_fh, fcntl.LOCK_EX)
                nsock = ROOT / "node.sock"
                nsock.unlink(missing_ok=True)
                with socket.socket(socket.AF_UNIX) as srv:
                    srv.bind(str(nsock))
                    nsock.chmod(0o600)
                    srv.listen(4)
                    srv.settimeout(0.1)
                    ready.set()
                    while not done.is_set():
                        try:
                            conn, _ = srv.accept()
                        except TimeoutError:
                            continue
                        with conn:
                            raw = b""
                            while not raw.endswith(b"\n"):
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                raw += chunk
                            if not raw:
                                continue
                            if mode == "malformed":
                                conn.sendall(b"{}\n")
                                continue
                            req = json.loads(raw)
                            reply_id = dict(req["identity"])
                            if mode == "mismatch":
                                orig = reply_id["launch_id"]
                                reply_id["launch_id"] = orig[:-1] + ("0" if orig[-1] != "0" else "1")
                            reply = {
                                "identity": reply_id,
                                "endpoint": reopening_rec["endpoint"],
                                "phase": reopening_rec["phase"],
                                "admission": "unknown",
                                "reopen_required": False,
                                "ready": False,
                                "epoch": None,
                                "error": None,
                            }
                            conn.sendall((json.dumps(reply) + "\n").encode())
        t = threading.Thread(target=mock_reopen_node)
        t.start()
        try:
            assert ready.wait(timeout=5)
            if mode == "matching_with_stage":
                stray_n.write_text("stray")
            res = local("up", code=1)
        finally:
            stray_n.unlink(missing_ok=True)
            done.set()
            t.join(timeout=5)
        assert res["reason"] == expected_reason, (mode, res)
        assert not locked("hub"), (mode, "Hub must not boot on Node conflict/verification failure")
        assert record()["hub_launch_id"] == saved_hub_launch, (mode, record())

    # Positive bind_socket window in Reopening with hub.lock free: a held
    # node.lock paired with a live `.n.sock` (no `node.sock`) must NOT trigger
    # a false `identity_conflict` in `ensure_hub`; Hub must actually boot with
    # a new hub_launch_id and answer Inspect with `admission == closed` while
    # `.n.sock` and `node.lock` are still held.
    node_lock_fh = (ROOT / "node/node.lock").open("rb")
    fcntl.flock(node_lock_fh, fcntl.LOCK_EX)
    node_stage_path = ROOT / ".n.sock"
    node_stage_sock = socket.socket(socket.AF_UNIX)
    up_child = None
    try:
        (ROOT / "node.sock").unlink(missing_ok=True)
        node_stage_sock.bind(str(node_stage_path))
        node_stage_path.chmod(0o600)
        node_stage_sock.listen(1)
        up_child = start("local", "up")
        wait_for(
            lambda: locked("hub")
            and record()["hub_launch_id"] != saved_hub_launch
            and local("status", code=1).get("admission") == "closed"
        )
        assert up_child.poll() is None
        node_stage_sock.close()
        node_stage_path.unlink(missing_ok=True)
        fcntl.flock(node_lock_fh, fcntl.LOCK_UN)
        recovered = finish(up_child, code=0)
        assert recovered["state"] == "ready" and recovered["admission"] == "open", recovered
    finally:
        node_stage_sock.close()
        node_stage_path.unlink(missing_ok=True)
        node_lock_fh.close()
        stop_child(up_child)

    # Stray `.h.sock` while Hub is already running in Reopening must block
    # CompleteReopen with `identity_conflict` and keep admission closed.
    assert local("down")["state"] == "stopped"
    reopen_attempt = record()["phase"]["attempt_id"]
    reopening_rec = record()
    reopening_rec["phase"] = {"state": "reopening", "attempt_id": reopen_attempt}
    write_record(reopening_rec)
    node_lock_fh = (ROOT / "node/node.lock").open("rb")
    fcntl.flock(node_lock_fh, fcntl.LOCK_EX)
    hub_stage_path = ROOT / ".h.sock"
    up_child = None
    try:
        up_child = start("local", "up")
        wait_for(
            lambda: locked("hub") and local("status", code=1).get("admission") == "closed"
        )
        assert up_child.poll() is None
        hub_stage_path.write_text("stray")
        fcntl.flock(node_lock_fh, fcntl.LOCK_UN)
        conflict_up = finish(up_child, code=1)
        assert conflict_up["state"] == "conflict", conflict_up
        assert conflict_up["reason"] == "identity_conflict", conflict_up
        assert conflict_up["hub"] == "unavailable", conflict_up
        assert conflict_up["admission"] == "unknown", conflict_up
        assert record()["phase"]["state"] == "reopening"
    finally:
        hub_stage_path.unlink(missing_ok=True)
        node_lock_fh.close()
        stop_child(up_child)
    assert local("status", code=1)["admission"] == "closed"
    assert identity(local("up")) == identity(pair)


def sigchld_ignored_init():
    # Inherited SIGCHLD=SIG_IGN must not break init, enroll, or tool execution
    # inside the managed Node.
    file, work = deployment()
    listen_port = port()
    def ignore_sigchld():
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    proc = subprocess.Popen(
        [
            CLI, "--config-dir", "config", "-o", "json", "local", "up",
            "--init", "--port", listen_port, "--node", "--work-root", str(work),
            "-f", str(file), "--out", "prepared.json",
        ],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENV, preexec_fn=ignore_sigchld,
    )
    started = finish(proc)
    assert started["state"] == "ready" and started["node"] == "ready", started
    tested = api("test", "-f", "prepared.json", "--tool", "count", "--node", started["node_id"])
    assert tested["state"] == "succeeded" and tested["payload"]["value"] == {"count": 2}, tested
    wait_for(lambda: rows("SELECT acked_by_hub FROM execution_receipts", node=True) == [(1,)])
    assert local("down")["state"] == "stopped"


def lifecycle():
    file, work = deployment()
    invalid_before_init(file, work)
    first = bootstrap()
    hub_only_record = record()
    pair = add_node(file, work)
    assert identity(pair)[:3] == identity(first)[:3]
    detail, args = controlled_test(file, work, pair["node_id"])
    seen_ids = {row[0] for row in rows("SELECT execution_id FROM executions")}
    assert len(seen_ids) == 2
    check_cli_regressions(pair, file)
    busy_checkpoint(pair, detail, args, seen_ids)
    interrupt_shutdown(pair, detail, args, seen_ids)
    check_hub_restart_seams(pair, hub_only_record, file)
    assert local("down")["state"] == "stopped"
    assert local("status")["state"] == "stopped"
    assert not locked("node") and not locked("hub")
    # Concurrent status on a stopped installation must also remain conflict-free.
    with ExitStack() as stack:
        stopped_probes = []
        for _ in range(24):
            probe = start("local", "status")
            stack.callback(stop_child, probe)
            stopped_probes.append(probe)
        for probe in stopped_probes:
            res = finish(probe, code=0)
            assert res["state"] == "stopped", res
    check_stopped_ownership(pair)
    # Check while both ordinary service locks are free and no environment
    # settings can cause an unrelated configuration failure.
    for binary, name in [(HUB, "hub"), (NODE, "node")]:
        result = subprocess.run(
            [binary, "serve", "--state-dir", ROOT / name],
            timeout=5, capture_output=True, env={"PATH": ENV["PATH"]},
        )
        assert result.returncode == 1 and b"managed" in result.stderr.lower(), result.stderr


if __name__ == "__main__":
    for scenario in (
        interrupted_start,
        uncertain_enrollment,
        missing_hub_completion,
        sigchld_ignored_init,
        lifecycle,
    ):
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            try:
                scenario()
            finally:
                if (ROOT / "hub/hub.lock").exists() and (locked("hub") or locked("node")):
                    token = ROOT / "node/node.token"
                    offline = token.with_suffix(".offline")
                    if offline.exists() and not token.exists():
                        offline.rename(token)
                    res = subprocess.run(
                        [CLI, "--config-dir", "config", "-o", "json", "local", "down"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, env=ENV, timeout=30, check=False,
                    )
                    if res.returncode != 0 and (locked("hub") or locked("node")):
                        # If a scenario failed mid-Reopening or Exchanging, finish up first so down can stop cleanly.
                        subprocess.run(
                            [CLI, "--config-dir", "config", "-o", "json", "local", "up"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=ENV, timeout=30, check=False,
                        )
                        subprocess.run(
                            [CLI, "--config-dir", "config", "-o", "json", "local", "down"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=ENV, timeout=30, check=False,
                        )
                    assert not locked("hub") and not locked("node"), (
                        "cleanup failed to release local service locks"
                    )
    print("Local service lifecycle passed")
