import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "network"))

from topology import topology  # noqa: E402


class TopologyContractTest(unittest.TestCase):
    def test_hosts(self):
        self.assertEqual(
            {name: (host.ip, host.mac) for name, host in topology.hosts.items()},
            {
                "h1": ("10.0.1.1/24", "00:00:00:00:01:01"),
                "h2": ("10.0.4.1/24", "00:00:00:00:04:01"),
            },
        )

    def test_controller_inventory(self):
        self.assertEqual(
            {
                name: (switch.device_id, switch.grpc_port, switch.thrift_port)
                for name, switch in topology.switches.items()
            },
            {
                "s1": (1, 50051, 9091),
                "s2": (2, 50052, 9092),
                "s3": (3, 50053, 9093),
                "s4": (4, 50054, 9094),
            },
        )

    def test_link_port_map(self):
        topology.validate()
        self.assertEqual(
            [(link.a.node, link.a.port, link.b.node, link.b.port) for link in topology.links],
            [
                ("h1", 0, "s1", 1),
                ("s1", 2, "s2", 1),
                ("s1", 3, "s3", 1),
                ("s2", 2, "s4", 2),
                ("s3", 2, "s4", 3),
                ("s4", 1, "h2", 0),
            ],
        )
        for link in topology.links:
            for endpoint in (link.a, link.b):
                self.assertEqual(endpoint.iface_name, f"{endpoint.node}-eth{endpoint.port}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
