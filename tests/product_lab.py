"""Install the release on two disposable, isolated systemd containers."""
import argparse
import contextlib
import json
import os
import re
import subprocess
import time
from pathlib import Path


def docker(*args, data=None, timeout=90):
    run = subprocess.run(["docker", *args], input=data, capture_output=True, text=True, timeout=timeout)
    if run.returncode:
        # The setup command includes a temporary enrollment secret.
        detail = re.sub(r"(neo-tunnel://)[^'\s]+", r"\1REDACTED", run.stderr + run.stdout)
        raise RuntimeError(f"Docker {args[0]} failed ({run.returncode})\n{detail}")
    return run.stdout


def ready(check, timeout=70):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if result := check():
                return result
        except (RuntimeError, ValueError):
            pass
        time.sleep(1)
    raise AssertionError("timed out waiting for test service")


def run(image, bundle, upgrade_from=None):
    key = f"neo-product-{os.getpid()}"
    network, iran, foreign = key + "-net", key + "-iran", key + "-foreign"
    with contextlib.ExitStack() as cleanup:
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        initial = "/neo-previous" if upgrade_from else "/neo-release"
        mounts = ["-v", f"{bundle}:/neo-release:ro"]
        if upgrade_from:
            mounts.extend(["-v", f"{upgrade_from}:/neo-previous:ro"])
        for name in (iran, foreign):
            docker("run", "-d", "--privileged", "--cgroupns=private", "--network", network,
                   "--name", name, "--tmpfs", "/run", "--tmpfs", "/run/lock",
                   *mounts, image)
            cleanup.callback(docker, "rm", "-f", name)
            ready(lambda: docker("exec", name, "systemctl", "show", "-p", "SystemState", "--value").strip()
                  in ("running", "degraded"))
        try:
            docker("exec", iran, "bash", f"{initial}/install.sh", "--bundle", initial, "--install-only")
            docker("exec", "-d", foreign, "python3", "-m", "http.server", "14443", "--bind", "127.0.0.1")
            udp_fixture = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 14443))
while True:
    data, source = s.recvfrom(2048)
    s.sendto(b"sweden:" + data, source)
"""
            docker("exec", "-d", foreign, "python3", "-c", udp_fixture)
            options = f"{iran}\nno\n16443\n14443\n"
            if not upgrade_from:
                options += "yes\n"
            result = docker("exec", "-i", iran, "neo-tunnel", "setup-iran", data=options + "yes\n")
            assert result.isascii(), "installer printed non-ASCII text"
            link = re.search(r"'(neo-tunnel://[^']+)'", result).group(1)
            # Keep the temporary token out of command arguments.
            install = ["exec", "-i", foreign, "bash", f"{initial}/install.sh",
                       "--bundle", initial, "--join-stdin"]
            response = docker(*install, data=link + "\n")
            assert response.isascii(), "foreign installer printed non-ASCII text"

            def status():
                snapshot = json.loads(docker("exec", iran, "neo-tunnel", "status", "--json"))
                if not snapshot["iran"] or not snapshot["peer"]:
                    return None
                health = snapshot["path_health"]
                if all(health.get(k, {}).get("state") == "UP" for k in ("primary", "standby")):
                    return snapshot
                return None

            ready(status)
            docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:16443/")
            print("PASS clean install, one-time join, working TCP traffic, TCP/TLS + QUIC and both agents", flush=True)

            ready_status = docker("exec", iran, "neo-tunnel", "status")
            assert ready_status.isascii() and "Ready" in ready_status
            docker(*install, data=link + "\n")
            ready(status)
            print("PASS idempotent foreign reinstall and ASCII terminal status", flush=True)

            if upgrade_from:
                units = ["neo-frp@frps-primary.service", "neo-frp@frps-standby.service", "neo-haproxy.service"]
                before = docker("exec", iran, "systemctl", "show", "--property=MainPID", *units)
                docker("exec", iran, "bash", "/neo-release/install.sh", "--bundle", "/neo-release", "--install-only")
                after = docker("exec", iran, "systemctl", "show", "--property=MainPID", *units)
                assert before == after, (before, after)
                assert docker("exec", iran, "cat", "/usr/local/share/neo-tunnel/install-version").strip() == "v0.2.2"
                probe_unit = ["systemctl", "show", "--property=MainPID", "neo-probe.service"]
                probe_before = docker("exec", foreign, *probe_unit)
                docker("exec", foreign, "bash", "/neo-release/install.sh", "--bundle", "/neo-release", "--install-only")
                probe_after = docker("exec", foreign, *probe_unit)
                assert probe_after not in (probe_before, "MainPID=0\n"), (probe_before, probe_after)
                downloaded = docker("exec", foreign, "curl", "-fsS", "-o", "/dev/null", "-w", "%{size_download}",
                                    "http://127.0.0.1:18080/speed")
                assert int(downloaded) == 512 << 10, downloaded
                docker("exec", iran, "neo-tunnel", "enable-udp")
                docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:16443/")
                print("PASS upgrade preserves running Iran data-plane processes and TCP forwarding", flush=True)

            ready(status)
            check = docker("exec", iran, "neo-tunnel", "first-check")
            assert "Primary UDP round trip: Ready" in check, check

            def udp_echo(port):
                code = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.sendto(b"test", ("127.0.0.1", int(sys.argv[1])))
    assert s.recv(1024) == b"sweden:test"
"""
                docker("exec", iran, "python3", "-c", code, str(port))

            udp_echo(16443)
            print("PASS first connection checks and UDP application reply on the TCP customer port", flush=True)
            docker("exec", iran, "neo-tunnel", "ingress", "16444", "local")
            ready(lambda: docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:16444/"))
            udp_echo(16444)
            docker("exec", iran, "neo-tunnel", "pilot", "mark-cutover")
            docker("exec", iran, "neo-tunnel", "ingress", "rollback")
            ready(lambda: docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:16443/"))
            udp_echo(16443)
            print("PASS staged ingress move and rollback for both protocols", flush=True)

            def pilot_status():
                return json.loads(docker("exec", iran, "neo-tunnel", "pilot", "status", "--json"))

            ready(lambda: pilot_status()["peer_minutes"] > 0, 85)
            first = pilot_status()
            assert first["active"], first
            docker("exec", iran, "neo-tunnel", "pilot", "stop")
            stopped = pilot_status()
            assert not stopped["active"] and stopped["pilot"]["auto_disabled"], stopped

            def dashboard_time():
                raw = docker("exec", iran, "cat", "/var/lib/neo-tunnel/controller/dashboard.json")
                return json.loads(raw)["at"]

            before_restart = dashboard_time()
            docker("exec", iran, "systemctl", "restart", "neo-watch.service")
            ready(lambda: dashboard_time() != before_restart, 30)
            after_restart = pilot_status()
            assert after_restart == stopped, after_restart
            print("PASS automatic pilot and persistent opt-out after watcher restart", flush=True)
            docker("exec", iran, "neo-tunnel", "pilot", "export")
            # Enable a local receiving spool without starting a Telegram worker
            # or contacting a real bot. The transfer still uses live mTLS/frp.
            docker("exec", foreign, "install", "-o", "neo", "-g", "neo", "-m", "0600",
                   "/dev/null", "/var/lib/neo-tunnel/agent/telegram.json")
            ready(lambda: docker("exec", foreign, "test", "-s",
                                 f"/var/lib/neo-tunnel/agent/job-{stopped['pilot']['id']}-final") == "", 100)
            print("PASS sanitized final report reaches Sweden over the authenticated management path", flush=True)
            panel = docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:8787/")
            assert 'dir="rtl"' in panel and "/report" in panel and ("TCP/TLS" in panel or "QUIC" in panel)
            report = docker("exec", iran, "tar", "-xOzf", "/var/lib/neo-tunnel/controller/pilot-report.tar.gz", "summary.json")
            assert json.loads(report)["peer_minutes"] > 0 and json.loads(report)["cutover_at"], report
            print("PASS persistent pilot, sanitized bundle and private RTL dashboard", flush=True)
            def usage():
                raw = docker("exec", iran, "systemctl", "show", "neo-dashboard.service",
                             "-p", "MemoryCurrent", "-p", "CPUUsageNSec")
                return {key: int(value) for key, value in (line.split("=") for line in raw.splitlines())}

            before, started = usage(), time.monotonic()
            for _ in range(2):
                docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:8787/")
                time.sleep(5)
            after = usage()
            rss = after["MemoryCurrent"]
            cpu = (after["CPUUsageNSec"] - before["CPUUsageNSec"]) / 1e9 / (time.monotonic() - started) * 100
            assert rss < 32 << 20 and cpu < 1.0, (rss, cpu)
            print(f"PASS dashboard service budget ({rss / (1<<20):.1f} MiB, {cpu:.3f}% of one core)", flush=True)

            docker("exec", "-i", iran, "neo-tunnel", "uninstall", data="no\n")
            docker("exec", iran, "curl", "-fsS", "http://127.0.0.1:16443/")
            docker("exec", iran, "systemd-run", "--unit=neo-unrelated", "/bin/sleep", "300")
            for name in (iran, foreign):
                docker("exec", "-i", name, "neo-tunnel", "uninstall", data="UNINSTALL\n")
                docker("exec", name, "sh", "-ec", """
                    for path in /etc/neo-tunnel /var/lib/neo-tunnel /var/lib/neo-tunnel-admin \\
                        /usr/local/bin/neo-tunnel /usr/local/bin/backhaul-probe \\
                        /usr/local/share/neo-tunnel /usr/local/libexec/neo-tunnel \\
                        /usr/local/libexec/neo-frp-run /etc/systemd/system/neo-*.service \\
                        /etc/systemd/system/neo.slice /etc/systemd/system/multi-user.target.wants/neo-*; do
                        test ! -e "$path" && test ! -L "$path" || exit 1
                    done
                    test -z "$(systemctl list-units --no-legend 'neo-frp@*.service' neo-agent.service neo-enrollment.service)"
                """)
                if name == iran:
                    docker("exec", iran, "systemctl", "is-active", "neo-unrelated.service")
                    docker("exec", foreign, "systemctl", "is-active", "neo-frp@frpc-primary.service")
                    docker("exec", iran, "bash", "/neo-release/install.sh", "--bundle", "/neo-release", "--install-only")
            docker("exec", foreign, "curl", "-fsS", "http://127.0.0.1:14443/")
            print("PASS uninstall cancellation, local removal on both roles, unrelated services and reinstall", flush=True)
        except Exception:
            for name in (iran, foreign):
                try:
                    output = docker("exec", name, "journalctl", "--no-pager", "-n", "85", "-u", "neo-*")
                    print(re.sub(r"(neo-tunnel://)[^'\s]+", r"\1REDACTED", output))
                except RuntimeError:
                    pass
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="neo-tunnel-systemd:debian13")
    parser.add_argument("--bundle", type=Path, default=Path("build/release"))
    parser.add_argument("--upgrade-from", type=Path, help="install v0.2.1 before upgrading to the new bundle")
    args = parser.parse_args()
    prior = args.upgrade_from.resolve(strict=True) if args.upgrade_from else None
    run(args.image, args.bundle.resolve(strict=True), prior)
