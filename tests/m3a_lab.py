"""Exercise local provisioning on two disposable Linux containers."""
import argparse
from collections import Counter
import contextlib
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from product_lab import docker, ready


NEO = "/fixture/neo-tunnel"
STATE = "/var/lib/neo-tunnel-local"
INVENTORY = "/etc/neo-tunnel-local/inventory.json"
TOKEN = "fixture-m3a-run-only"
ECHO = """
import socketserver
class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(b"peer:" + line)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
with Server(("0.0.0.0", 19000), Echo) as server:
    server.serve_forever()
"""


def put(container, path, value):
    docker("exec", "-i", container, "sh", "-ec", 'umask 077; cat > "$1"', "sh", path, data=value)


def cli(container, *args):
    return json.loads(docker("exec", container, NEO, "local", *args))


def manifest(request, port, address="127.0.0.1", **overrides):
    return dict(version=1, request_id=request, owner_id=request, generation=1,
                control=f"{address}:{port}", ingress=f"127.0.0.1:{port + 1}",
                proxy_port=port + 2, token=TOKEN) | overrides


def prepare(container, config, suffix=""):
    request = config["request_id"] + suffix
    source, preview = f"/tmp/{request}.json", f"/tmp/{request}.plan"
    put(container, source, json.dumps(config))
    plan = cli(container, "plan", "--manifest", source)
    put(container, preview, json.dumps(plan))
    return ("apply", "--manifest", source, "--plan", preview)


def boot(container):
    ready(lambda: docker("exec", container, "systemctl", "show", "-p", "SystemState", "--value").strip()
          in ("running", "degraded"))


def require_payload(iran, port):
    script = r"""
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2) as connection:
    connection.sendall(b"neo-m3a-payload\n")
    assert connection.makefile("rb").readline() == b"peer:neo-m3a-payload\n"
"""
    ready(lambda: docker("exec", iran, "python3", "-c", script, str(port)) == "", 35)


FAULT = "/run/m3a-fault.json"
PAUSE = "/run/m3a-paused.json"
REAL_CTL = "/usr/bin/systemctl.m3a-real"
SYSTEMCTL_WRAPPER = r"""#!/usr/bin/python3
import json
import os
from pathlib import Path
import subprocess
import sys
import sys
import time

real = "/usr/bin/systemctl.m3a-real"
args = sys.argv[1:]
parent = os.getppid()
try:
    point, frps, haproxy = json.loads(Path("/run/m3a-fault.json").read_text())
    parent_args = Path(f"/proc/{parent}/cmdline").read_bytes().split(b"\0")
except FileNotFoundError:
    os.execv(real, [real, *args])

def pause():
    temporary = Path("/run/m3a-paused.tmp")
    temporary.write_text(json.dumps(dict(manager=parent, wrapper=os.getpid())))
    temporary.replace("/run/m3a-paused.json")
    while Path("/run/m3a-fault.json").exists():
        time.sleep(0.02)

if parent_args[1:3] == [b"local", b"apply"]:
    if point == "intent" and "show" in args and args[-1] == frps:
        pause()
    if "start" in args:
        if point == "queued" and args[-1] == frps:
            subprocess.run([real, "--no-block", *args], check=True)
            pause()
            sys.exit(0)
        if (point, args[-1]) in (("frps", frps), ("both", haproxy)):
            subprocess.run([real, *args], check=True)
            pause()
            sys.exit(0)
os.execv(real, [real, *args])
"""

EXTERNAL_BIND = r"""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys, time
with ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), SimpleHTTPRequestHandler) as server:
    server.timeout = 0.1
    while not Path("/run/m3a-external-release").exists():
        server.handle_request()
Path("/run/m3a-external-released").touch()
while True:
    time.sleep(1)
"""


SESSION = r"""
import socket, time
from pathlib import Path
with socket.create_connection(("127.0.0.1", 19991), 5) as stream:
    stream.settimeout(5)
    reader = stream.makefile("rb")
    for suffix in (b"before", b"after"):
        line = b"non-target-" + suffix + b"\n"
        stream.sendall(line)
        assert reader.readline() == b"peer:" + line
        Path("/run/m3a-session-" + suffix.decode()).touch()
        if suffix == b"before":
            deadline = time.monotonic() + 400
            while not Path("/run/m3a-session-release").exists():
                assert time.monotonic() < deadline
                time.sleep(0.05)
"""


def names(request, owner=None):
    prefix = f"neo-m3a-{owner or request}-g1-{hashlib.sha256(request.encode()).hexdigest()}"
    return [prefix + suffix for suffix in ("-frps.service", "-haproxy.service")]


def cli_process(container, *args):
    return subprocess.Popen(["docker", "exec", container, NEO, "local", *args],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def await_cli(process, code=0, error=None):
    try:
        out, err = process.communicate(timeout=75)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    assert (process.returncode == code if code >= 0 else process.returncode > 0), (out, err, process.returncode)
    if error:
        assert error in err, (out, err)
    return json.loads(out) if out else None


def arm_fault(container, point, request):
    docker("exec", container, "rm", "-f", PAUSE)
    put(container, FAULT, json.dumps([point, *names(request)]))


def kill_manager(container, point, request, apply, check):
    arm_fault(container, point, request)
    process = cli_process(container, *apply)
    stopped = ready(lambda: json.loads(docker("exec", container, "cat", PAUSE)), 15)
    before = ready(lambda: check(cli(container, "inspect", "--request", request)), 12)
    assert before["stage"] == "Applying" and before["result"] == "OutcomeUnknown", before
    docker("exec", container, "sh", "-ec", 'kill -KILL "$1"', "sh", str(stopped["manager"]))
    await_cli(process, code=137)
    docker("exec", container, "sh", "-ec", 'kill -KILL "$1"', "sh", str(stopped["wrapper"]))
    docker("exec", container, "rm", "-f", FAULT, PAUSE)
    return before


def active_counts(container):
    raw = docker("exec", container, REAL_CTL, "list-units", "--no-legend", "--state=active", "neo-m3a-*.service")
    units = [line.split()[0] for line in raw.splitlines()]
    instances = Counter(unit.rsplit("-", 1)[0] for unit in units)
    return dict(units=len(units), complete=sum(count == 2 for count in instances.values()),
                partial=sum(count == 1 for count in instances.values()))


def snapshot_digest(container):
    return docker("exec", container, "sha256sum", STATE + "/snapshot.json").split()[0]


def expect_result(result, request, stage="Applied", observation="Present", owner=None):
    assert result["request_id"] == request and result["owner_id"] == (owner or request), result
    assert result["generation"] == 1 and result["stage"] == result["result"] == stage, result
    assert result["observation"] == observation, result
    assert result["reservations"] == (0 if stage == "Reverted" else 3), result
    if observation == "Present":
        assert [unit["name"] for unit in result["units"]] == names(request, owner), result
        assert [len(unit["listeners"]) for unit in result["units"]] == [2, 1], result
        for unit in result["units"]:
            assert unit["active_state"] == "active" and unit["main_pid"] > 0, result
            for listener in unit["listeners"]:
                assert listener["state"] == "owned" and listener["pid"] == unit["main_pid"], result
    return result


def summary(result):
    def listeners(unit):
        return {listener["claim"]["purpose"]: listener.get("pid", listener["state"])
                for listener in unit["listeners"]}
    return dict(stage=result["stage"], result=result["result"], observation=result["observation"],
                owner=result["owner_id"], generation=result["generation"], reservations=result["reservations"],
                units=[dict(active=unit["active_state"], job=unit.get("job"), ports=listeners(unit))
                       for unit in result.get("units", [])])


def show_failure(container, exc_type, _exc, _traceback):
    if exc_type is not None:
        with contextlib.suppress(RuntimeError):
            raw = docker("exec", container, "journalctl", "--no-pager", "-n", "65", "-u", "neo-m3a-*")
            print(raw.replace(TOKEN, "[fixture token]"), file=sys.stderr)


def run(image, fixture, platform):
    key = f"neo-m3a-{os.getpid()}"
    network, iran, peer = key + "-net", key + "-iran", key + "-peer"
    with contextlib.ExitStack() as cleanup:
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        for name in (iran, peer):
            docker("run", "-d", "--platform", platform, "--privileged", "--cgroupns=private",
                   "--network", network, "--name", name, "--tmpfs", "/run", "--tmpfs", "/run/lock",
                   "-v", f"{fixture}:/input:ro", image)
            cleanup.callback(docker, "rm", "-f", name)
            boot(name)
            docker("exec", name, "sh", "-ec",
                   "install -d -m 0755 /fixture; install -m 0755 /input/neo-tunnel /input/frps /input/frpc /input/haproxy /fixture/")
        cleanup.push(lambda *exc: show_failure(iran, *exc))
        docker("exec", iran, "install", "-d", "-m", "0700", "/etc/neo-tunnel-local")
        engine_pins = {}
        for name in ("frps", "haproxy"):
            with (fixture / name).open("rb") as engine:
                engine_pins[name] = dict(path=f"/fixture/{name}", sha256=hashlib.file_digest(engine, "sha256").hexdigest())
        protected = [dict(purpose="legacy-ingress", listener=dict(
            namespace="host", address="127.0.0.1", protocol="tcp", port=19991))]
        put(iran, INVENTORY, json.dumps(dict(version=1, server_id="iran-lab", protected_listeners=protected, **engine_pins)))
        docker("exec", "-d", peer, "python3", "-c", ECHO)

        def peer_for(request, port):
            path = f"/tmp/{request}.toml"
            put(peer, path, f"""serverAddr = "{iran}"
serverPort = {port}
loginFailExit = false
auth.token = "{TOKEN}"
[[proxies]]
name = "{request}"
type = "tcp"
localIP = "127.0.0.1"
localPort = 19000
remotePort = {port + 2}
""")
            docker("exec", peer, "systemd-run", f"--unit={request}-peer", "/fixture/frpc", "-c", path)

        address = docker("exec", iran, "hostname", "-i").strip()

        def config(request, port, **overrides):
            return manifest(request, port, address, **overrides)

        # The fault injector is external to the product and only installed in this disposable host.
        docker("exec", iran, "mv", "/usr/bin/systemctl", REAL_CTL)
        put(iran, "/usr/bin/systemctl", SYSTEMCTL_WRAPPER)
        docker("exec", iran, "chmod", "755", "/usr/bin/systemctl")

        # A separate, legacy-named service, map and long-lived TCP session.
        docker("exec", "-d", iran, "python3", "-c", ECHO)
        docker("exec", iran, "mkdir", "-p", "/etc/neo-tunnel/runtime")
        legacy_map = "/etc/neo-tunnel/runtime/route.map"
        put(iran, legacy_map, "route old-peer\n")
        put(iran, "/tmp/legacy.cfg", """global
    nbthread 1
defaults
    mode tcp
    timeout connect 2s
    timeout client 10m
    timeout server 10m
frontend legacy
    bind 127.0.0.1:19991
    use_backend %[str(route),map(/etc/neo-tunnel/runtime/route.map)]
backend old-peer
    server fixture 127.0.0.1:19000
""")
        docker("exec", iran, "systemd-run", "--unit=neo-haproxy", "/fixture/haproxy", "-db", "-f", "/tmp/legacy.cfg")
        legacy_identity = docker("exec", iran, REAL_CTL, "show", "-p", "MainPID,InvocationID", "neo-haproxy.service")
        legacy_map_before = docker("exec", iran, "cat", legacy_map)
        docker("exec", "-d", iran, "python3", "-c", SESSION)
        ready(lambda: docker("exec", iran, "test", "-f", "/run/m3a-session-before") == "", 10)

        protected_manifest = "/tmp/protected.json"
        put(iran, protected_manifest, json.dumps(config("protected", 19990)))
        await_cli(cli_process(iran, "plan", "--manifest", protected_manifest), code=1, error="legacy-ingress")
        docker("exec", iran, "test", "!", "-e", STATE)
        apply = prepare(iran, config("normal", 20000))
        different_apply = prepare(iran, config("normal", 20000, token=TOKEN + "different"), "-different")
        peer_for("normal", 20000)
        result = expect_result(cli(iran, *apply), "normal")
        require_payload(iran, 20001)
        assert active_counts(iran)["units"] == 2
        print("PASS normal activation and peer payload", json.dumps(summary(result)), flush=True)

        before = snapshot_digest(iran)
        for replay in (cli_process(iran, *apply), cli_process(iran, "resume", "--request", "normal")):
            assert await_cli(replay) == result
        await_cli(cli_process(iran, *different_apply), code=1, error="request ID is already bound")
        next_manifest = "/tmp/normal-g2.json"
        put(iran, next_manifest, json.dumps(config("normal-g2", 20000, owner_id="normal", generation=2)))
        await_cli(cli_process(iran, "plan", "--manifest", next_manifest), code=1, error="initial_create_only")
        await_cli(cli_process(iran, "apply", "--manifest", next_manifest, "--plan", apply[-1]),
                  code=1, error="initial_create_only")
        assert snapshot_digest(iran) == before and active_counts(iran)["units"] == 2
        print("PASS same request replay, changed request rejection, generation 2 rejection with identical snapshot", flush=True)

        for index, point in enumerate(("intent", "frps", "both"), 1):
            port = 20000 + 10 * index
            apply = prepare(iran, config(point, port))
            peer_for(point, port)

            def expected_cut(result):
                active = [unit["active_state"] for unit in result.get("units", [])]
                if active != {
                    "intent": ["inactive", "inactive"], "frps": ["active", "inactive"],
                    "both": ["active", "active"],
                }[point]:
                    return None
                if point == "both" and result["observation"] != "Present":
                    return None
                if point != "both" and result["observation"] != "Unverified":
                    return None
                assert result["reservations"] == 3, result
                return result

            cut = kill_manager(iran, point, point, apply, expected_cut)
            cut_counts = active_counts(iran)
            target_units = {"intent": 0, "frps": 1, "both": 2}[point]
            assert cut_counts == dict(units=2 * index + target_units,
                                      complete=index + (target_units == 2), partial=int(target_units == 1))
            if point == "frps":
                # Race two independently launched writers on the unfinished generation.
                resumes = [cli_process(iran, "resume", "--request", point) for _ in range(2)]
                replays = [cli_process(iran, *apply) for _ in range(2)]
                recovered = expect_result(await_cli(resumes[0]), point)
                for contender in resumes[1:] + replays:
                    assert await_cli(contender) == recovered
            else:
                recovered = expect_result(cli(iran, "resume", "--request", point), point)
            require_payload(iran, port + 1)
            recovered_counts = active_counts(iran)
            assert recovered_counts == dict(units=2 * (index + 1), complete=index + 1, partial=0)
            print(f"PASS SIGKILL {point}", json.dumps(dict(
                cut=summary(cut), recovered=summary(recovered), cut_counts=cut_counts, recovered_counts=recovered_counts)),
                flush=True)

        # Occupy a claim with an unrelated service before activation, then prove it
        # remains live and the operation cannot release any ambiguous claims.
        request, port = "foreign-bind", 20040
        apply = prepare(iran, config(request, port))
        peer_for(request, port)
        docker("exec", iran, "systemd-run", "--unit=m3a-external-bind", "/usr/bin/python3",
               "-c", EXTERNAL_BIND, str(port))
        ready(lambda: docker("exec", iran, "curl", "-fsS", f"http://127.0.0.1:{port}/"))
        external = docker("exec", iran, REAL_CTL, "show", "-p", "MainPID,InvocationID", "m3a-external-bind.service")
        blocked = expect_result(await_cli(cli_process(iran, *apply), code=1, error="occupied"),
                                request, "OutcomeUnknown", "Unverified")
        assert blocked["units"][0]["listeners"][0]["state"] == "other_or_unverified", blocked
        assert active_counts(iran)["units"] == 8
        assert external == docker("exec", iran, REAL_CTL, "show", "-p", "MainPID,InvocationID", "m3a-external-bind.service")
        assert docker("exec", iran, "curl", "-fsS", f"http://127.0.0.1:{port}/")
        print("PASS external listener stays alive and all claims remain reserved", json.dumps(summary(blocked)), flush=True)
        # The fixture releases its socket voluntarily and stays alive.
        docker("exec", iran, "touch", "/run/m3a-external-release")
        ready(lambda: docker("exec", iran, "test", "-f", "/run/m3a-external-released") == "", 10)
        expect_result(cli(iran, "resume", "--request", request), request)
        require_payload(iran, port + 1)
        assert external == docker("exec", iran, REAL_CTL, "show", "-p", "MainPID,InvocationID", "m3a-external-bind.service")

        request, port = "drift", 20050
        apply = prepare(iran, config(request, port))
        cut = kill_manager(iran, "intent", request,
                           apply, lambda state: state if state.get("units") else None)
        path = f"{STATE}/artifacts/{cut['artifact_digest']}/haproxy.cfg"
        previous = docker("exec", iran, "cat", path)
        put(iran, path, previous + "# drift\n")
        changed = cli(iran, "inspect", "--request", request)
        assert changed["stage"] == "Applying" and "artifact drift" in changed["detail"], changed
        drift = expect_result(await_cli(cli_process(iran, "resume", "--request", request), code=1, error="artifact drift"),
                              request, "OutcomeUnknown", "Unverified")
        assert active_counts(iran)["units"] == 10
        print("PASS artifact drift leaves all claims reserved and starts no engines", json.dumps(summary(drift)), flush=True)
        put(iran, path, previous)
        peer_for(request, port)
        expect_result(cli(iran, "resume", "--request", request), request)

        request = "fenced"
        apply = prepare(iran, config(request, 20060))
        kill_manager(iran, "intent", request, apply, lambda state: state if state.get("units") else None)
        docker("exec", iran, REAL_CTL, "mask", *names(request))
        masked = expect_result(cli(iran, "resume", "--request", request), request, "Reverted", "FencedAbsent")
        assert active_counts(iran)["units"] == 12
        print("PASS persistent masks prove fenced absence and release claims", json.dumps(summary(masked)), flush=True)

        # Order the real systemd start behind a separate, temporarily blocked job.
        request, port = "queued", 20070
        docker("exec", iran, REAL_CTL, "stop", "network-online.target")
        docker("exec", iran, "systemd-run", "--no-block", "--unit=m3a-start-blocker",
               "--property=Before=network-online.target", "--property=Type=oneshot", "/bin/sh", "-c",
               "while ! test -e /run/m3a-start-release; do sleep 0.05; done")
        apply = prepare(iran, config(request, port))
        peer_for(request, port)
        cut = kill_manager(iran, request, request, apply,
                           lambda state: state if state["units"][0].get("job") else None)
        cut_counts = active_counts(iran)
        assert cut_counts == dict(units=12, complete=6, partial=0)
        pending = cli_process(iran, "resume", "--request", request)
        retained = cli(iran, "inspect", "--request", request)
        assert retained["stage"] == "Applying" and retained["reservations"] == 3
        assert retained["units"][0].get("job"), retained
        docker("exec", iran, "touch", "/run/m3a-start-release")
        queued = expect_result(await_cli(pending), request)
        require_payload(iran, port + 1)
        recovered_counts = active_counts(iran)
        assert recovered_counts == dict(units=14, complete=7, partial=0)
        print("PASS queued systemd job spans manager SIGKILL and resumes with claims retained",
              json.dumps(dict(cut=summary(cut), recovered=summary(queued),
                              cut_counts=cut_counts, recovered_counts=recovered_counts)), flush=True)

        docker("exec", iran, "touch", "/run/m3a-session-release")
        ready(lambda: docker("exec", iran, "test", "-f", "/run/m3a-session-after") == "", 10)
        assert legacy_identity == docker("exec", iran, REAL_CTL, "show", "-p", "MainPID,InvocationID", "neo-haproxy.service")
        assert legacy_map_before == docker("exec", iran, "cat", legacy_map)
        print("PASS existing legacy-named HAProxy, route map and a non-target TCP session are preserved", flush=True)

        before = snapshot_digest(iran)
        invocation = docker("exec", iran, REAL_CTL, "show", "-p", "InvocationID", *names("normal"))
        docker("restart", "-t", "25", iran)
        boot(iran)
        recovered = ready(lambda: expect_if_present(cli(iran, "inspect", "--request", "normal")), 70)
        expect_result(recovered, "normal")
        expect_result(cli(iran, "inspect", "--request", "fenced"), "fenced", "Reverted", "FencedAbsent")
        require_payload(iran, 20001)
        assert snapshot_digest(iran) == before
        assert invocation != docker("exec", iran, REAL_CTL, "show", "-p", "InvocationID", *names("normal"))
        print("PASS systemd environment restart, fresh inspection and renewed peer payload",
              json.dumps(summary(recovered)), flush=True)


def expect_if_present(result):
    return result if result["observation"] == "Present" else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fixture", type=Path, required=True, help="directory with neo-tunnel, frps, frpc, haproxy")
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    args = parser.parse_args()
    run(args.image, args.fixture.resolve(strict=True), args.platform)
