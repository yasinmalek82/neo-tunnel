"""Verify authenticated Prepare and lost-ACK recovery on two systemd hosts."""
import argparse
import contextlib
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

from m3a_lab import ECHO, INVENTORY, NEO, STATE, TOKEN, boot, cli as local_cli, manifest, prepare, put
from product_lab import docker, ready


KEYS = "/var/lib/m3b-keys"
AGENT = "/var/lib/m3b-agent"
CONTROLLER = "/var/lib/m3b-controller"
SNAPSHOT = f"{AGENT}/remote-provision/snapshot.json"
PEER_NODE = dict(server_id="peer-lab", incarnation="peer-02")
IRAN_NODE = dict(server_id="iran-lab", incarnation="iran-01")
ALL = ["capabilities", "prepare", "inspect"]

# A transparent record relay. Once the TLS 1.3 client sends its encrypted
# handshake flight, suppress all further server bytes for this connection.
# TLS is terminated only by the real agent and controller.
RELAY = r"""
import asyncio, sys
from pathlib import Path

async def bridge(client, downstream):
    armed = Path("/run/m3b-drop-next")
    drop = armed.exists()
    if drop:
        armed.unlink()
    stopped = False
    upstream, server = await asyncio.open_connection(sys.argv[1], 18444)
    async def requests():
        nonlocal stopped
        while True:
            header = await client.readexactly(5)
            body = await client.readexactly(int.from_bytes(header[3:5], "big"))
            if drop and header[0] == 23:
                stopped = True
            server.write(header + body)
            await server.drain()
    async def replies():
        while data := await upstream.read(16384):
            if stopped:
                Path("/run/m3b-encrypted-response-dropped").touch()
            else:
                downstream.write(data)
                await downstream.drain()
    tasks = [asyncio.create_task(fn()) for fn in (requests, replies)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for stream in (server, downstream):
            stream.close()

async def main():
    async with await asyncio.start_server(bridge, "127.0.0.1", 18443) as server:
        await server.serve_forever()

asyncio.run(main())
"""

SESSION = r"""
import socket, time
from pathlib import Path

with socket.create_connection(("127.0.0.1", 20001), 5) as conn:
    conn.settimeout(5)
    reader = conn.makefile("rb")
    for number in range(11):
        deadline = time.monotonic() + 150
        while not Path(f"/run/m3b-check-{number}").exists():
            assert time.monotonic() < deadline
            time.sleep(0.05)
        line = f"m3b-legacy-session-{number}\n".encode()
        conn.sendall(line)
        assert reader.readline() == b"peer:" + line
        Path(f"/run/m3b-checked-{number}").touch()
"""


def certificates(directory, peer):
    def openssl(*args):
        return subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True).stdout

    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=M3b-Lab-CA", "-days", "1",
            "-addext", "basicConstraints=critical,CA:TRUE")
    pins = {}
    for name, role in (("iran", "client"), ("peer", "server"), ("other-client", "client"), ("other-peer", "server")):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
        ext = Path(directory) / "ext"
        ext.write_text(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage={role}Auth\n"
                       f"subjectAltName=DNS:{peer},IP:127.0.0.1\n")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", f"{name}.crt", "-days", "1", "-extfile", "ext")
        pins[name] = hashlib.sha256(openssl("x509", "-in", f"{name}.crt", "-outform", "DER")).hexdigest()
    return pins


def identity(role):
    return dict(cert=f"{KEYS}/{role}.crt", key=f"{KEYS}/{role}.key", ca=f"{KEYS}/ca.crt")


def command(container, *args, pid_tag=None):
    cmd = [NEO, "remote", *args]
    if pid_tag:
        cmd = ["sh", "-ec", 'printf "%s" "$$" > "$1"; shift; exec "$@"', "sh",
               f"/run/m3b-controller-{pid_tag}.pid", *cmd]
    return subprocess.Popen(["docker", "exec", container, *cmd],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(proc, error=None):
    try:
        stdout, stderr = proc.communicate(timeout=50)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    if error is None:
        assert proc.returncode == 0, (stdout, stderr)
    else:
        assert proc.returncode != 0 and error in stderr, (stdout, stderr)
    return json.loads(stdout) if stdout else None


def read(container, path):
    return json.loads(docker("exec", container, "cat", path))


def start_tunnel(iran, peer, fixture):
    docker("exec", iran, "install", "-d", "-m", "0700", "/etc/neo-tunnel-local")
    pins = {}
    for name in ("frps", "haproxy"):
        with (fixture / name).open("rb") as binary:
            pins[name] = dict(path=f"/fixture/{name}", sha256=hashlib.file_digest(binary, "sha256").hexdigest())
    put(iran, INVENTORY, json.dumps(dict(version=1, server_id="iran-local-lab", **pins)))
    docker("exec", "-d", peer, "python3", "-c", ECHO)
    path = "/tmp/m3b-existing-frpc.toml"
    put(peer, path, f"""serverAddr = "{iran}"
serverPort = 20000
loginFailExit = false
auth.token = "{TOKEN}"
[[proxies]]
name = "existing"
type = "tcp"
localIP = "127.0.0.1"
localPort = 19000
remotePort = 20002
""")
    docker("exec", peer, "systemd-run", "--unit=m3b-existing-frpc", "/fixture/frpc", "-c", path)
    address = docker("exec", iran, "hostname", "-i").strip()
    args = prepare(iran, manifest("existing", 20000, address))
    result = local_cli(iran, *args)
    assert result["result"] == "Applied", result
    # A single connection must answer every numbered probe.
    docker("exec", "-d", iran, "python3", "-c", SESSION)
    return result


def run(image, fixture, platform):
    prefix = f"neo-m3b-{os.getpid()}"
    iran, peer, network = prefix + "-iran", prefix + "-peer", prefix + "-net"
    with contextlib.ExitStack() as cleanup:
        certs = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="neo-m3b-pki-")))
        pins = certificates(certs, peer)
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        for host, roles in ((iran, ("iran", "other-client")), (peer, ("peer", "other-peer"))):
            docker("run", "-d", "--platform", platform, "--privileged", "--cgroupns=private", "--network", network,
                   "--name", host, "--tmpfs", "/run", "--tmpfs", "/run/lock", "-v", f"{fixture}:/input:ro", image)
            cleanup.callback(docker, "rm", "-f", host)
            boot(host)
            docker("exec", host, "sh", "-ec",
                   "install -d -m 0755 /fixture; install -m 0755 /input/neo-tunnel /input/frps /input/frpc /input/haproxy /fixture/")
            docker("exec", host, "install", "-d", "-m", "0700", KEYS)
            for filename in ("ca.crt", *(f"{name}.{ext}" for name in roles for ext in ("crt", "key"))):
                put(host, f"{KEYS}/{filename}", (certs / filename).read_text())

        existing = start_tunnel(iran, peer, fixture)
        local_snapshot = read(iran, STATE + "/snapshot.json")

        def session(number):
            docker("exec", iran, "touch", f"/run/m3b-check-{number}")
            ready(lambda: docker("exec", iran, "test", "-f", f"/run/m3b-checked-{number}") == "", 10)

        agent_runs = 0

        def agent(allow=None, *, role="peer", port=18444, state=AGENT):
            nonlocal agent_runs
            agent_runs += 1
            path = f"/tmp/m3b-{role}.agent.json"
            config = dict(listen=f"0.0.0.0:{port}", state_dir=state, identity=identity(role),
                          tool_cgroup="/sys/fs/cgroup/system.slice")
            if allow is not None:
                config["remote_provisioning"] = dict(node=PEER_NODE, controller=dict(
                    node=IRAN_NODE, certificate_sha256=pins["iran"]), allow=allow)
            put(peer, path, json.dumps(config))
            unit = f"m3b-agent-{role}-{agent_runs}"
            docker("exec", peer, "systemd-run", f"--unit={unit}", NEO, "agent", "--config", path)
            return unit

        def config(name, **changes):
            path = f"/tmp/m3b-{name}.json"
            value = dict(endpoint="https://127.0.0.1:18443", state_dir=CONTROLLER, node=IRAN_NODE,
                         peer=dict(node=PEER_NODE, certificate_sha256=pins["peer"]), identity=identity("iran"))
            put(iran, path, json.dumps(value | changes))
            return path

        def invoke(name, *args, cfg=None, error=None):
            return finish(command(iran, name, "--config", cfg or primary, *args), error)

        def write_plan(request, revision, *, owner=None, port=22000):
            value = dict(request_id=request, server_id=PEER_NODE["server_id"], owner_id=owner or request,
                         expected_revision=revision, generation=1, artifact_digest="a" * 64,
                         claims=[dict(purpose="backend", listener=dict(
                             namespace="host", address="127.0.0.1", protocol="tcp", port=port))])
            path = f"/tmp/{request}.plan"
            put(iran, path, json.dumps(value))
            digest = docker("exec", iran, NEO, "remote", "digest", "--plan", path).strip()
            return value, path, digest

        def probe_http(port, path, *, role="iran", body=None, status=200):
            args = ["curl", "-sS", "--max-time", "3", "--cert", identity(role)["cert"],
                    "--key", identity(role)["key"], "--cacert", identity(role)["ca"], "-w", "\n%{http_code}"]
            if body is not None:
                args += ["-H", "Content-Type: application/json", "--data-binary", json.dumps(body)]
            raw = docker("exec", iran, *args, f"https://{peer}:{port}{path}")
            data, code = raw.rsplit("\n", 1)
            if code != str(status):
                raise RuntimeError(f"HTTP {code} != {status}: {data}")
            return data

        primary = config("primary")
        session(0)
        legacy_only = agent(role="other-peer", port=18445, state="/var/lib/m3b-other-agent")
        ready(lambda: probe_http(18445, "/v1/resources") != "")
        assert probe_http(18445, "/v2/provision/capabilities", status=404)
        wrong_peer = config("wrong-peer", endpoint=f"https://{peer}:18445")
        invoke("capabilities", cfg=wrong_peer, error="peer certificate pin mismatch")
        docker("exec", peer, "systemctl", "stop", legacy_only + ".service")

        unit = agent(ALL)
        ready(lambda: probe_http(18444, "/v1/resources") != "")
        docker("exec", "-d", iran, "python3", "-c", RELAY, peer)
        ready(lambda: probe_http(18444, "/v2/provision/capabilities") != "")
        assert invoke("capabilities") == dict(version=2, peer=PEER_NODE,
                                               controller=IRAN_NODE, operations=ALL, revision=0)
        wrong_client = config("wrong-client", identity=identity("other-client"))
        invoke("capabilities", cfg=wrong_client, error="forbidden")
        print("PASS mutual pinning, trusted CA with wrong leaves, opt-in, and legacy /v1", flush=True)
        session(1)

        value, path, digest = write_plan("ack-lost", 0)
        old_target = PEER_NODE | {"incarnation": "peer-01"}
        old_peer = config("old-target", peer=dict(node=old_target, certificate_sha256=pins["peer"]),
                          state_dir=CONTROLLER + "-old")
        invoke("capabilities", cfg=old_peer, error="unexpected remote capability identity")
        stale = invoke("prepare", "--plan", path, "--digest", digest, cfg=old_peer, error="wrong_target")
        assert stale["outcome"] == "Unknown"
        changed = value | {"artifact_digest": "b" * 64}
        assert json.loads(probe_http(18444, "/v2/provision/prepare", body=dict(
            target=PEER_NODE, plan=changed, plan_digest=digest), status=400))["code"] == "plan_digest_mismatch"
        assert invoke("capabilities")["revision"] == 0
        print("PASS stale incarnation and changed digest rejected on the peer before reserve", flush=True)
        session(2)

        peer_pid = docker("exec", peer, "systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        docker("exec", iran, "touch", "/run/m3b-drop-next")
        lost = command(iran, "prepare", "--config", primary, "--plan", path, "--digest", digest, pid_tag="lost")
        disk = ready(lambda: read(peer, SNAPSHOT), 12)
        assert list(disk["operations"]) == ["ack-lost"] and len(disk["reservations"]) == 1, disk
        assert read(iran, f"{CONTROLLER}/ack-lost.json")["outcome"] == "Unknown"
        assert invoke("status", "--request", "ack-lost")["outcome"] == "Unknown"
        assert lost.poll() is None, "journal reader did not finish while the Prepare RPC was in flight"
        ready(lambda: docker("exec", iran, "test", "-f", "/run/m3b-encrypted-response-dropped") == "", 5)
        session(3)
        unknown = finish(lost, "Client.Timeout")
        assert unknown["outcome"] == "Unknown" and "prepared" not in unknown
        assert invoke("status", "--request", "ack-lost") == unknown
        session(4)

        docker("exec", peer, "systemctl", "kill", "--signal=SIGKILL", unit + ".service")
        ready(lambda: docker("exec", peer, "systemctl", "show", "-p", "MainPID", "--value", unit).strip() == "0")
        # A separate process restarts against the same filesystem. Prepare is
        # denied until the test has shown that Inspect alone recovered the ACK.
        unit = agent(["capabilities", "inspect"])
        ready(lambda: probe_http(18444, "/v1/resources") != "")
        assert peer_pid != docker("exec", peer, "systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        assert invoke("capabilities")["operations"] == ["capabilities", "inspect"]
        assert json.loads(probe_http(18444, "/v2/provision/prepare", body=dict(
            target=PEER_NODE, plan=value, plan_digest=digest), status=403))["code"] == "forbidden"
        recovered = finish(command(iran, "resume", "--config", primary, "--request", "ack-lost", pid_tag="resumed"))
        controller_pids = [docker("exec", iran, "cat", f"/run/m3b-controller-{tag}.pid") for tag in ("lost", "resumed")]
        assert controller_pids[0] != controller_pids[1]
        receipt = disk["operations"]["ack-lost"]["receipt"]
        assert recovered["outcome"] == "Prepared" and recovered["prepared"]["operation"]["receipt"] == receipt
        assert recovered["prepared"]["claims"] == value["claims"]
        assert read(peer, SNAPSHOT) == disk
        print("PASS dropped ACK, fresh controller and agent, Inspect only, unchanged peer snapshot",
              json.dumps(dict(receipt=receipt, reservations=len(disk["reservations"]),
                              controller_pids=controller_pids)), flush=True)
        session(5)

        docker("exec", peer, "systemctl", "stop", unit + ".service")
        unit = agent(ALL)
        ready(lambda: probe_http(18444, "/v1/resources") != "")
        repeat = config("repeat", state_dir=CONTROLLER + "-repeat")
        assert invoke("prepare", "--plan", path, "--digest", digest, cfg=repeat) == recovered
        _, changed_path, changed_digest = write_plan("ack-lost", 0, owner="different")
        invoke("prepare", "--plan", changed_path, "--digest", changed_digest, error="request ID is already bound")
        external_conflict = config("different", state_dir=CONTROLLER + "-different")
        invoke("prepare", "--plan", changed_path, "--digest", changed_digest,
               cfg=external_conflict, error="request_mismatch")
        assert read(peer, SNAPSHOT) == disk
        print("PASS same request replays the same peer receipt and changed request is rejected locally and remotely", flush=True)
        session(6)

        args = []
        for request in ("race-a", "race-b"):
            _, path, digest = write_plan(request, 1, port=22001)
            args.append(command(iran, "prepare", "--config", primary, "--plan", path, "--digest", digest))
        results = []
        for proc in args:
            out, err = proc.communicate(timeout=45)
            if proc.returncode != 0:
                assert "stale_revision" in err, (out, err)
            results.append(json.loads(out)["outcome"])
        assert sorted(results) == ["Prepared", "Unknown"], results
        _, path, digest = write_plan("overlap", 2, port=22001)
        invoke("prepare", "--plan", path, "--digest", digest, error="port_conflict")
        observed = read(peer, SNAPSHOT)
        assert observed["revision"] == 2 and len(observed["operations"]) == len(observed["reservations"]) == 2
        print("PASS concurrent conflict admits one reservation and current-revision overlap is rejected", flush=True)

        session(7)
        _, path, digest = write_plan("before-send", 2, port=22002)
        offline = config("offline", endpoint="https://127.0.0.1:18446")
        intent = invoke("prepare", "--plan", path, "--digest", digest, cfg=offline, error="connection refused")
        assert intent["outcome"] == "Unknown" and read(peer, SNAPSHOT) == observed
        assert invoke("resume", "--request", "before-send")["outcome"] == "Prepared"
        final = read(peer, SNAPSHOT)
        assert final["revision"] == 3 and len(final["reservations"]) == 3
        print("PASS Inspect miss retries the exact durable intent and reserves once", flush=True)
        for number in range(8, 11):
            session(number)
        assert local_cli(iran, "inspect", "--request", "existing") == existing
        assert read(iran, STATE + "/snapshot.json") == local_snapshot
        print("PASS one existing TCP session carried payload across every phase", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    args = parser.parse_args()
    run(args.image, args.fixture.resolve(strict=True), args.platform)
