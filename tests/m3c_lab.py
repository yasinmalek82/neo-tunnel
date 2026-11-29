"""Exercise two-host creation over mTLS against real systemd and pinned engines."""
import argparse
import contextlib
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from m3a_lab import (ECHO, EXTERNAL_BIND, INVENTORY, NEO, SESSION, STATE, TOKEN,
                     PAUSE, REAL_CTL, SYSTEMCTL_WRAPPER, arm_fault, await_cli,
                     boot, cli, names, put)
from m3b_lab import IRAN_NODE, PEER_NODE, certificates, read
from product_lab import docker, ready

ROOT = Path(__file__).resolve().parents[1]
ADMIN = "/etc/neo-tunnel-local"
AGENT = "/etc/neo-tunnel/agent.json"
CREATE_CONFIG = ADMIN + "/controller.json"
RELAY = r"""
import http.client
import http.server
from pathlib import Path
import socket
import ssl
import sys
import time

peer = sys.argv[1]
keys = "/etc/neo-tunnel-local/management/"
out = ssl.create_default_context(cafile=keys + "ca.crt")
out.load_cert_chain(keys + "iran.crt", keys + "iran.key")
out.verify_flags &= ~ssl.VERIFY_X509_STRICT
incoming = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=keys + "ca.crt")
incoming.load_cert_chain(keys + "peer.crt", keys + "peer.key")
incoming.verify_mode = ssl.CERT_REQUIRED
incoming.verify_flags &= ~ssl.VERIFY_X509_STRICT

class Relay(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        upstream = http.client.HTTPSConnection(peer, 18444, context=out, timeout=5)
        try:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            drop = Path("/run/m3c-drop")
            if drop.exists() and drop.read_text().strip() == "before-prepare" and self.path.endswith("/prepare"):
                drop.unlink()
                Path("/run/m3c-response-held").touch()
                time.sleep(4)
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            upstream.request(self.command, self.path, body)
            response = upstream.getresponse()
            data = response.read()
            drop = Path("/run/m3c-drop")
            if drop.exists() and self.path.endswith("/" + drop.read_text().strip()) and response.status == 200:
                drop.unlink()
                Path("/run/m3c-response-held").touch()
                time.sleep(4)
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            upstream.close()

server = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), Relay)
server.socket = incoming.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""

def identity(directory, role):
    base = f"{ADMIN}/{directory}"
    return dict(cert=f"{base}/{role}.crt", key=f"{base}/{role}.key", ca=f"{base}/ca.crt")


def install_certs(host, source, directory, roles):
    destination = f"{ADMIN}/{directory}" if directory != "agent" else "/etc/neo-tunnel/m3c-keys"
    docker("exec", host, "install", "-d", "-m", "0700", destination)
    for name in ("ca.crt", *(f"{role}.{ext}" for role in roles for ext in ("crt", "key"))):
        put(host, f"{destination}/{name}", (source / name).read_text())
    if directory == "agent":
        docker("exec", host, "chown", "-R", "root:neo", destination)
        docker("exec", host, "chmod", "0750", destination)
        docker("exec", host, "sh", "-ec", 'chmod 0640 "$1"/*', "sh", destination)
    return dict(cert=f"{destination}/peer.crt", key=f"{destination}/peer.key", ca=f"{destination}/ca.crt")


def process(iran, *args, config=CREATE_CONFIG, pidfile=""):
    cli_args = [NEO, "tunnel-create", *args, "--config", config]
    if pidfile:
        cli_args = ["sh", "-ec", 'printf "%s" "$$" > "$1"; shift; exec "$@"', "sh", pidfile, *cli_args]
    return subprocess.Popen(["docker", "exec", iran, *cli_args], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def invoke(iran, *args, config=CREATE_CONFIG, error=None):
    return await_cli(process(iran, *args, config=config), code=1 if error else 0, error=error)


def legacy(iran):
    route_map = "/etc/neo-tunnel/runtime/route.map"
    docker("exec", "-d", iran, "python3", "-c", ECHO)
    docker("exec", iran, "mkdir", "-p", "/etc/neo-tunnel/runtime")
    put(iran, route_map, "route old-peer\n")
    put(iran, "/tmp/m3c-legacy.cfg", """global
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
    docker("exec", iran, "systemd-run", "--unit=neo-haproxy", "/fixture/haproxy",
           "-db", "-f", "/tmp/m3c-legacy.cfg")
    docker("exec", "-d", iran, "python3", "-c", SESSION)
    ready(lambda: docker("exec", iran, "test", "-f", "/run/m3a-session-before") == "", 10)
    return route_map, docker("exec", iran, "systemctl", "show", "-p", "MainPID,InvocationID", "neo-haproxy.service")


def drop_ack(iran, action, args):
    marker = "/run/m3c-response-held"
    pidfile = "/run/m3c-create.pid"
    docker("exec", iran, "rm", "-f", marker, pidfile)
    put(iran, "/run/m3c-drop", action)
    pending = process(iran, *args, pidfile=pidfile)
    def held():
        if pending.poll() is not None:
            raise AssertionError(pending.communicate())
        return docker("exec", iran, "test", "-e", marker) == ""
    try:
        ready(held, 20)
    except AssertionError:
        if pending.poll() is not None:
            raise AssertionError(pending.communicate())
        raise
    docker("exec", iran, "sh", "-ec", 'kill -KILL "$1"', "sh",
           docker("exec", iran, "cat", pidfile).strip())
    await_cli(pending, code=137)


def run(image, fixture, platform):
    prefix = f"neo-m3c-{os.getpid()}"
    iran, peer, network = prefix + "-iran", prefix + "-peer", prefix + "-net"
    with contextlib.ExitStack() as cleanup:
        temp = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="neo-m3c-pki-")))
        management, carrier = temp / "management", temp / "carrier"
        management.mkdir()
        carrier.mkdir()
        management_pins = certificates(management, peer)
        certificates(carrier, iran)
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        for host in (iran, peer):
            docker("run", "-d", "--platform", platform, "--privileged", "--cgroupns=private", "--network", network,
                   "--name", host, "--tmpfs", "/run", "--tmpfs", "/run/lock", "-v", f"{fixture}:/input:ro", image)
            cleanup.callback(docker, "rm", "-f", host)
            boot(host)
            docker("exec", host, "sh", "-ec",
                   "install -d -m 0755 /fixture; install -m 0755 /input/neo-tunnel /input/backhaul-probe /input/frps /input/frpc /input/haproxy /fixture/")
            docker("exec", host, "install", "-d", "-m", "0700", ADMIN)
        cleanup.push(lambda *exc: lab_diagnostics(iran, peer, *exc))
        docker("exec", peer, "groupadd", "--system", "neo")
        docker("exec", peer, "useradd", "--system", "--gid", "neo", "neo")
        install_certs(iran, management, "management", ("iran", "peer", "other-client"))
        agent_identity = install_certs(peer, management, "agent", ("peer",))
        install_certs(iran, carrier, "carrier", ("peer",))
        install_certs(peer, carrier, "carrier", ("iran",))

        engine = {}
        for name in ("frps", "frpc", "haproxy"):
            with (fixture / name).open("rb") as binary:
                engine[name] = dict(path=f"/fixture/{name}", sha256=hashlib.file_digest(binary, "sha256").hexdigest())
        protected = [dict(purpose="legacy-ingress", listener=dict(namespace="host", address="127.0.0.1",
                                                                  protocol="tcp", port=19991))]
        put(iran, INVENTORY, json.dumps(dict(version=1, server_id=IRAN_NODE["server_id"],
                                            frps=engine["frps"], haproxy=engine["haproxy"], protected_listeners=protected)))
        put(peer, INVENTORY, json.dumps(dict(version=1, **PEER_NODE, controller=dict(node=IRAN_NODE, certificate_sha256=management_pins["iran"]), frpc=engine["frpc"])))
        docker("exec", peer, "install", "-d", "-m", "0700", ADMIN+"/peer")
        docker("exec", peer, "install", "-m", "0755", NEO, "/usr/local/bin/neo-tunnel")
        for path in (*sorted((ROOT / "examples/provision-systemd").glob("neo-provision-executor.*")),
                     ROOT / "examples/systemd/neo-agent.service"):
            put(peer, "/etc/systemd/system/"+path.name, path.read_text())
        agent = dict(listen="0.0.0.0:18444", state_dir="/var/lib/neo-tunnel/agent",
                     tool_cgroup="/sys/fs/cgroup/system.slice", identity=agent_identity,
                     remote_provisioning=dict(execute=True, node=PEER_NODE,
                                              controller=dict(node=IRAN_NODE, certificate_sha256=management_pins["iran"]),
                                              allow=["capabilities", "prepare", "inspect", "activate", "abort"]))
        put(peer, AGENT, json.dumps(agent))
        docker("exec", peer, "chown", "root:neo", AGENT)
        docker("exec", peer, "chmod", "0640", AGENT)
        docker("exec", peer, "systemctl", "daemon-reload")
        docker("exec", peer, "systemctl", "enable", "--now", "neo-provision-executor.socket", "neo-agent.service")
        docker("exec", peer, "systemd-run", "--unit=m3c-echo", "/fixture/backhaul-probe", "serve", "--listen", "127.0.0.1:19001")
        docker("exec", iran, "systemd-run", "--unit=m3c-relay", "python3", "-c", RELAY, peer)
        cfg = dict(endpoint="https://127.0.0.1:18443", state_dir=STATE, node=IRAN_NODE,
                   peer=dict(node=PEER_NODE, certificate_sha256=management_pins["peer"]), identity=identity("management", "iran"))
        put(iran, CREATE_CONFIG, json.dumps(cfg))
        address = docker("exec", iran, "hostname", "-i").strip()
        route_map, legacy_id = legacy(iran)

        def stage(request, port, service=19001):
            common = dict(version=1, request_id=request, owner_id=request, generation=1, token=TOKEN,
                          control=f"{address}:{port}", proxy_port=port+2)
            put(peer, f"{ADMIN}/peer/{request}.json", json.dumps(common | dict(service=f"127.0.0.1:{service}",
                tls=identity("carrier", "iran") | dict(server_name=iran))))
            source, preview = f"{ADMIN}/{request}.json", f"{ADMIN}/{request}.plan.json"
            put(iran, source, json.dumps(common | dict(ingress=f"127.0.0.1:{port+1}", tls=identity("carrier", "peer"))))
            plan = cli(peer, "peer-plan", "--request", request)
            assert plan["plan"]["kind"] == "create-peer" and not plan["plan"].get("claims") and TOKEN not in json.dumps(plan)
            put(iran, preview, json.dumps(plan))
            return "start", "--manifest", source, "--peer-plan", preview

        try:
            ready(lambda: json.loads(docker("exec", iran, NEO, "remote", "capabilities", "--config", CREATE_CONFIG)), 6)
        except AssertionError:
            docker("exec", iran, NEO, "remote", "capabilities", "--config", CREATE_CONFIG)
            raise
        first = stage("ack-recovery", 20000)
        resume = ("resume", "--request", "ack-recovery")
        snapshot_path = STATE + "/snapshot.json"
        drop_ack(iran, "before-prepare", first)
        first_iran_receipt = read(iran, snapshot_path)["operations"]["ack-recovery"]["receipt"]
        docker("exec", peer, "test", "!", "-e", snapshot_path)
        docker("exec", peer, "systemctl", "restart", "neo-agent", "neo-provision-executor")
        drop_ack(iran, "prepare", resume)
        peer_reserved = read(peer, snapshot_path)["operations"]["ack-recovery"]
        iran_reserved = read(iran, snapshot_path)["operations"]["ack-recovery"]
        assert peer_reserved["stage"] == iran_reserved["stage"] == "Reserved"
        assert iran_reserved["receipt"] == first_iran_receipt
        for role, receipt, want in (
            ("iran", peer_reserved["receipt"] | dict(fence=peer_reserved["receipt"]["fence"] + 1), "409"),
            ("other-client", peer_reserved["receipt"], "403"),
        ):
            trust = identity("management", role)
            code = docker("exec", iran, "curl", "-sS", "--max-time", "4", "--cert", trust["cert"],
                          "--key", trust["key"], "--cacert", trust["ca"],
                          "-o", "/dev/null", "-w", "%{http_code}", "-H", "Content-Type: application/json",
                          "-d", json.dumps(dict(target=PEER_NODE, receipt=receipt)),
                          f"https://{peer}:18444/v2/provision/activate").strip()
            assert want == code, code
        assert read(peer, snapshot_path)["operations"]["ack-recovery"] == peer_reserved
        drop_ack(iran, "activate", resume)
        peer_applied = read(peer, snapshot_path)["operations"]["ack-recovery"]
        assert peer_applied["stage"] == "Applied" and peer_applied["receipt"] == peer_reserved["receipt"]
        assert read(iran, snapshot_path)["operations"]["ack-recovery"] == iran_reserved
        pending = process(iran, *resume)
        one = invoke(iran, *resume)
        two = await_cli(pending)
        assert one == two and one["result"] == "Ready" and one["peer_receipt"] == peer_reserved["receipt"]
        assert one["iran_receipt"] == iran_reserved["receipt"]
        source = f"{ADMIN}/ack-recovery.json"
        staged = read(iran, source)
        put(iran, source, json.dumps(staged | dict(token=TOKEN+"-changed")))
        invoke(iran, *first, error="different plan")
        put(iran, source, json.dumps(staged))
        assert invoke(iran, *first) == one
        invoke(iran, "abort", "--request", "ack-recovery", error="before Ready")
        print("PASS Iran-only reserve, lost Prepare and Activate replies, stale receipt rejection, certificate pinning and concurrent resume", flush=True)

        docker("restart", "-t", "25", peer)
        boot(peer)
        docker("exec", peer, "systemd-run", "--unit=m3c-echo", "/fixture/backhaul-probe", "serve", "--listen", "127.0.0.1:19001")
        ready(lambda: json.loads(docker("exec", iran, NEO, "tunnel-create", *resume,
                                        "--config", CREATE_CONFIG)) == one, 30)
        print("PASS peer reboot, renewed end-to-end challenge and same receipts", flush=True)

        blocked = stage("blocked", 20010)
        docker("exec", "-d", iran, "python3", "-c", EXTERNAL_BIND, "20011")
        ready(lambda: ":4E2B " in docker("exec", iran, "cat", "/proc/net/tcp"), 8)
        before = invoke(iran, *blocked, error="reserved by runtime")
        assert before["result"] == "OutcomeUnknown" and before["peer_stage"] == "Reserved"
        docker("exec", iran, "touch", "/run/m3a-external-release")
        ready(lambda: docker("exec", iran, "test", "-e", "/run/m3a-external-released") == "", 8)
        assert invoke(iran, "resume", "--request", "blocked")["result"] == "Ready"
        print("PASS external listener blocks activation and preserves reserves until retry", flush=True)

        no_service = stage("abort-fresh", 20020, service=19002)
        result = invoke(iran, *no_service, error="end-to-end probe")
        assert result["result"] == "OutcomeUnknown" and result["peer_stage"] == result["iran_stage"] == "Applied"
        aborted = invoke(iran, "abort", "--request", "abort-fresh")
        assert aborted["result"] == "Aborted" and aborted["peer_stage"] == aborted["iran_stage"] == "Reverted"
        assert invoke(iran, "abort", "--request", "abort-fresh") == aborted
        invoke(iran, "resume", "--request", "abort-fresh", error="was aborted")
        print("PASS probe failure, explicit durable abort, repeat abort and refusal to resume", flush=True)

        queued = stage("abort-queued", 20030)
        docker("exec", iran, "mv", "/usr/bin/systemctl", REAL_CTL)
        wrapper = SYSTEMCTL_WRAPPER.replace('[b"local", b"apply"]', '[b"tunnel-create", b"start"]')
        put(iran, "/usr/bin/systemctl", wrapper)
        docker("exec", iran, "chmod", "0755", "/usr/bin/systemctl")
        docker("exec", iran, REAL_CTL, "stop", "network-online.target")
        docker("exec", iran, "systemd-run", "--no-block", "--unit=m3a-start-blocker",
               "--property=Before=network-online.target", "--property=Type=oneshot",
               "/bin/sh", "-c", "while ! test -e /run/m3a-start-release; do sleep 0.05; done")
        arm_fault(iran, "queued", "abort-queued")
        pending = process(iran, *queued)
        stopped = ready(lambda: read(iran, PAUSE), 15)
        original = cli(iran, "inspect", "--request", "abort-queued")
        assert original["stage"] == "Applying" and original["units"][0].get("job"), original
        docker("exec", iran, "sh", "-ec", 'kill -KILL "$1"', "sh", str(stopped["manager"]))
        docker("exec", iran, "rm", "-f", "/run/m3a-fault.json")
        await_cli(pending, code=137)
        aborted_queued = invoke(iran, "abort", "--request", "abort-queued")
        assert aborted_queued["result"] == "Aborted"
        docker("exec", iran, "touch", "/run/m3a-start-release")
        final = cli(iran, "inspect", "--request", "abort-queued")
        assert final["observation"] == "FencedAbsent" and final["reservations"] == 0, final
        for unit in names("abort-queued"):
            assert docker("exec", iran, REAL_CTL, "show", "-p", "LoadState", "--value", unit).strip() == "masked"
        print("PASS abort cancels a real queued systemd start after controller death and releases fenced claims", flush=True)

        assert docker("exec", iran, "cat", route_map) == "route old-peer\n"
        assert docker("exec", iran, "systemctl", "show", "-p", "MainPID,InvocationID", "neo-haproxy.service") == legacy_id
        docker("exec", iran, "touch", "/run/m3a-session-release")
        ready(lambda: docker("exec", iran, "test", "-e", "/run/m3a-session-after") == "", 12)
        print("PASS legacy HAProxy route map, invocation and original TCP stream preserved", flush=True)

        docker("restart", "-t", "25", iran)
        boot(iran)
        docker("exec", iran, "systemd-run", "--unit=m3c-relay", "python3", "-c", RELAY, peer)
        ready(lambda: json.loads(docker("exec", iran, NEO, "tunnel-create", *resume,
                                        "--config", CREATE_CONFIG)) == one, 40)
        assert cli(iran, "inspect", "--request", "abort-queued")["observation"] == "FencedAbsent"
        print("PASS Iran reboot restores the ready tunnel and preserves the queued-start fence", flush=True)


def lab_diagnostics(iran, peer, exc, *_):
    if exc is not None:
        for host in (iran, peer):
            with contextlib.suppress(RuntimeError):
                log = docker("exec", host, "journalctl", "--no-pager", "-n", "55", "-u", "neo-agent",
                             "-u", "neo-provision-executor", "-u", "m3c-relay", "-u", "neo-m3a-*")
                print(log.replace(TOKEN, "[fixture token]"), file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    options = parser.parse_args()
    run(options.image, options.fixture.resolve(), options.platform)
