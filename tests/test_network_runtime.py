import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from p4net import Network


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "network"))

import topology as lab  # noqa: E402


OFFLOAD_FEATURES = (
    "rx-checksumming",
    "tx-checksumming",
    "scatter-gather",
    "tcp-segmentation-offload",
    "generic-segmentation-offload",
    "generic-receive-offload",
    "large-receive-offload",
)


def wait_until(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
    return True


class NetworkRuntimeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise RuntimeError("network runtime tests require root privileges")

    def assert_runtime_clean(self, log_dir, switch_pids=()):
        self.assertFalse(log_dir.exists())
        for pid in switch_pids:
            self.assertTrue(
                wait_until(lambda: not Path(f"/proc/{pid}").exists()),
                f"switch process {pid} is still running",
            )
        for name in lab.HOSTS:
            self.assertFalse(Path(f"/run/netns/{name}").exists())
        for link in lab.topology.links:
            for endpoint in (link.a, link.b):
                self.assertFalse(Path(f"/sys/class/net/{endpoint.iface_name}").exists())
        for spec in lab.SWITCHES.values():
            for address, port in (
                ("127.0.0.1", spec["grpc_port"]),
                ("0.0.0.0", spec["thrift_port"]),
            ):
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind((address, port))

    def assert_offloads_disabled(self, output):
        for feature in OFFLOAD_FEATURES:
            self.assertIn(f"{feature}: off".encode(), output)

    def test_start_configure_verify_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            net = Network(lab.topology, external_controller=True, log_dir=Path(directory))
            for _ in range(2):
                with net:
                    self.assertEqual(set(net.hosts), set(lab.HOSTS))
                    self.assertEqual(set(net.switches), set(lab.SWITCHES))
                    switch_pids = {switch.bmv2.pid for switch in net.switches.values()}
                    self.assertEqual(len(switch_pids), 4)
                    self.assertEqual(lab.configure_network(net).count("configured and verified"), 4)
                    self.assertEqual(lab.run_controller(verify_only=True).count("verified ports"), 4)

                    for name, spec in lab.SWITCHES.items():
                        bm = net.switch(name).bmv2
                        self.assertTrue(bm.is_running())
                        self.assertEqual(bm.device_id, spec["device_id"])
                        self.assertEqual(bm.grpc_address, f"127.0.0.1:{spec['grpc_port']}")
                        self.assertEqual(bm.thrift_port, spec["thrift_port"])
                        with socket.create_connection(("127.0.0.1", bm.thrift_port), timeout=1):
                            pass
                        args = Path(f"/proc/{bm.pid}/cmdline").read_bytes().split(b"\0")
                        for _, endpoint, _ in lab.topology.neighbors_of(name):
                            self.assertIn(f"{endpoint.port}@{endpoint.iface_name}".encode(), args)
                            self.assert_offloads_disabled(
                                subprocess.check_output(["ethtool", "-k", endpoint.iface_name])
                            )

                    for name, spec in lab.HOSTS.items():
                        host = net.host(name)
                        interface = f"{name}-eth0"
                        self.assertTrue(host.namespace.exists)
                        self.assertEqual(host.interfaces, {interface: spec["address"]})
                        link = host.exec(
                            ["ip", "link", "show", "dev", interface], capture_output=True,
                        ).stdout
                        self.assertIn(spec["mac"].encode(), link)
                        address = host.exec(
                            ["ip", "-4", "-o", "address", "show", "dev", interface],
                            capture_output=True,
                        ).stdout
                        self.assertIn(spec["address"].encode(), address)
                        route = host.exec(
                            ["ip", "-4", "route", "show", spec["peer_prefix"]],
                            capture_output=True,
                        ).stdout
                        self.assertIn(f"dev {interface}".encode(), route)
                        neighbor = host.exec(
                            ["ip", "neighbor", "show", spec["peer_address"], "dev", interface],
                            capture_output=True,
                        ).stdout
                        self.assertIn(spec["peer_mac"].encode(), neighbor)
                        self.assertIn(b"PERMANENT", neighbor)
                        offloads = host.exec(["ethtool", "-k", interface], capture_output=True).stdout
                        self.assert_offloads_disabled(offloads)

                self.assertFalse(net.is_running)
        self.assert_runtime_clean(Path(directory), switch_pids)

    def test_controller_failure_cleans_all_resources(self):
        with tempfile.TemporaryDirectory() as directory:
            log_dir = Path(directory) / "logs"
            broken_build = Path(directory) / "build"
            broken_build.mkdir()
            (broken_build / "controller").symlink_to(lab.BUILD / "controller")
            with self.assertRaisesRegex(RuntimeError, r"controller exited .*p4info"):
                with Network(lab.topology, external_controller=True, log_dir=log_dir) as net:
                    switch_pids = {switch.bmv2.pid for switch in net.switches.values()}
                    self.assertEqual(len(switch_pids), 4)
                    with patch.object(lab, "BUILD", broken_build):
                        lab.configure_network(net)
        self.assert_runtime_clean(log_dir, switch_pids)

    def test_launcher_cleans_on_signal(self):
        for signum, during_startup in (
            (signal.SIGTERM, True),
            (signal.SIGTERM, False),
            (signal.SIGHUP, False),
        ):
            with self.subTest(signal=signum, during_startup=during_startup):
                with tempfile.TemporaryDirectory() as directory:
                    with subprocess.Popen(
                        [sys.executable, str(ROOT / "network" / "run.py"), "--no-shell"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env={**os.environ, "TMPDIR": directory},
                    ) as process:
                        try:
                            if during_startup:
                                self.assertTrue(wait_until(lambda: Path("/run/netns/h1").exists()))
                            else:
                                ready, _, _ = select.select([process.stdout], [], [], 10)
                                self.assertTrue(ready, "launcher did not configure the network")
                                self.assertIn(b"configured and verified", process.stdout.readline())
                            log_dirs = list(Path(directory).glob("p4-source-routing-*"))
                            self.assertEqual(len(log_dirs), 1)
                            process.send_signal(signum)
                            output, error = process.communicate(timeout=10)
                            self.assertEqual(process.returncode, 128 + signum, (output, error))
                        finally:
                            if process.poll() is None:
                                process.terminate()
                                try:
                                    process.communicate(timeout=10)
                                except subprocess.TimeoutExpired:
                                    process.kill()
                    self.assert_runtime_clean(log_dirs[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
