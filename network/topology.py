import subprocess
from pathlib import Path

from p4net.topo import Topology


BUILD = Path(__file__).resolve().parents[1] / "build"
CONTROLLER_TIMEOUT = 25
OFFLOAD_OPTIONS = (
    "rx", "off", "tx", "off", "sg", "off", "tso", "off",
    "gso", "off", "gro", "off", "lro", "off",
)

HOSTS = {
    "h1": {
        "address": "10.0.1.1/24",
        "mac": "00:00:00:00:01:01",
        "peer_prefix": "10.0.4.0/24",
        "peer_address": "10.0.4.1",
        "peer_mac": "00:00:00:00:04:01",
    },
    "h2": {
        "address": "10.0.4.1/24",
        "mac": "00:00:00:00:04:01",
        "peer_prefix": "10.0.1.0/24",
        "peer_address": "10.0.1.1",
        "peer_mac": "00:00:00:00:01:01",
    },
}

SWITCHES = {
    "s1": {"device_id": 1, "grpc_port": 50051, "thrift_port": 9091},
    "s2": {"device_id": 2, "grpc_port": 50052, "thrift_port": 9092},
    "s3": {"device_id": 3, "grpc_port": 50053, "thrift_port": 9093},
    "s4": {"device_id": 4, "grpc_port": 50054, "thrift_port": 9094},
}

LINKS = (
    ("h1", 0, "s1", 1),
    ("s1", 2, "s2", 1),
    ("s1", 3, "s3", 1),
    ("s2", 2, "s4", 2),
    ("s3", 2, "s4", 3),
    ("s4", 1, "h2", 0),
)


def build_topology():
    result = Topology()
    for name, spec in HOSTS.items():
        result.add_host(name, ip=spec["address"], mac=spec["mac"])
    for name, spec in SWITCHES.items():
        result.add_switch(name, **spec, log_level="warn")
    for a, port_a, b, port_b in LINKS:
        result.add_link(a, b, port_a=port_a, port_b=port_b)
    return result


topology = build_topology()


def configure_interfaces(net):
    for name, spec in HOSTS.items():
        host = net.host(name)
        interface = f"{name}-eth0"
        host.exec(["ip", "route", "replace", spec["peer_prefix"], "dev", interface])
        host.exec([
            "ip", "neighbor", "replace", spec["peer_address"], "lladdr",
            spec["peer_mac"], "nud", "permanent", "dev", interface,
        ])
        for scope in ("all", "default"):
            host.exec(["sysctl", "-qw", f"net.ipv6.conf.{scope}.disable_ipv6=1"])
        host.exec(["ethtool", "--offload", interface, *OFFLOAD_OPTIONS])

    # BMv2 processes and switch-side interfaces live in the root namespace.
    for link in net.topology.links:
        for endpoint in (link.a, link.b):
            if endpoint.node in net.switches:
                subprocess.run(
                    ["ethtool", "--offload", endpoint.iface_name, *OFFLOAD_OPTIONS],
                    check=True,
                )


def run_controller(*, verify_only=False):
    command = [
        str(BUILD / "controller"),
        "--p4info", str(BUILD / "source_routing.p4info.txtpb"),
        "--device-config", str(BUILD / "source_routing.json"),
        "--timeout", f"{CONTROLLER_TIMEOUT}s",
    ]
    if verify_only:
        command.append("--verify-only")
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=CONTROLLER_TIMEOUT + 5,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"controller exited with status {result.returncode}: {detail}")
    return result.stdout.strip()


def configure_network(net):
    configure_interfaces(net)
    return run_controller()


def setup(net):
    print(configure_network(net), flush=True)
