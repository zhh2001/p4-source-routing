import os
import signal
import sys
import tempfile
from pathlib import Path

from p4net.cli.main import main as p4net_main


def exit_on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    # Host commands use the same Python environment as the launcher under sudo.
    python_dir = Path(sys.executable).absolute().parent
    os.environ["PATH"] = str(python_dir) + os.pathsep + os.environ["PATH"]
    signal.signal(signal.SIGTERM, exit_on_signal)
    signal.signal(signal.SIGHUP, exit_on_signal)

    topology_file = Path(__file__).with_name("topology.py").resolve()
    with tempfile.TemporaryDirectory(prefix="p4-source-routing-") as log_dir:
        return p4net_main([
            *sys.argv[1:], "--external-controller", "--log-dir", log_dir,
            str(topology_file),
        ])


if __name__ == "__main__":
    sys.exit(main())
