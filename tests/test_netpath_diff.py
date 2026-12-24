"""Unit tests for multi-hop Cisco IOS + FortiGate reachability and diffing."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netpath_diff.parser import load_topology_dir, parse_cisco_ios
from netpath_diff.solver import NetworkModel, diff_topologies


class TestNetpathDiff(unittest.TestCase):
    def test_before_topology_enforces_segmentation(self) -> None:
        model = NetworkModel(load_topology_dir(ROOT / "samples" / "before"))
        dmz_db = model.trace_flow("10.20.0.10", "10.10.0.10", "tcp", 5432)
        self.assertEqual(dmz_db.verdict, "PERMIT")
        self.assertEqual([h.device for h in dmz_db.hops], ["R-EDGE", "FW-CORE", "R-DATA"])

        guest_db = model.trace_flow("10.30.0.10", "10.10.0.10", "tcp", 5432)
        self.assertEqual(guest_db.verdict, "DENY")
        self.assertIn("FW-CORE", guest_db.summary)

        guest_ssh = model.trace_flow("10.30.0.10", "10.10.0.10", "tcp", 22)
        self.assertEqual(guest_ssh.verdict, "DENY")
        self.assertIn("R-EDGE", guest_ssh.summary)

    def test_diff_catches_new_guest_to_db_exposure(self) -> None:
        before = NetworkModel(load_topology_dir(ROOT / "samples" / "before"))
        after = NetworkModel(load_topology_dir(ROOT / "samples" / "after"))
        diffs = diff_topologies(before, after)

        exposed = [d for d in diffs if d.change_type == "NEWLY_EXPOSED"]
        self.assertEqual(len(exposed), 1)
        self.assertEqual(exposed[0].src_net, "10.30.0.0/24")
        self.assertEqual(exposed[0].dst_net, "10.10.0.0/24")
        self.assertEqual(exposed[0].dst_port, 5432)

    def test_loop_detection(self) -> None:
        r1 = parse_cisco_ios(
            "hostname R1\ninterface Gi0/0\n ip address 10.1.0.1 255.255.255.0\ninterface Gi0/1\n ip address 172.16.9.1 255.255.255.252\nip route 10.99.0.0 255.255.255.0 172.16.9.2\n",
            "R1.ios",
        )
        r2 = parse_cisco_ios(
            "hostname R2\ninterface Gi0/0\n ip address 172.16.9.2 255.255.255.252\nip route 10.99.0.0 255.255.255.0 172.16.9.1\n",
            "R2.ios",
        )
        model = NetworkModel({"R1": r1, "R2": r2})
        res = model.trace_flow("10.1.0.50", "10.99.0.10", "tcp", 443)
        self.assertEqual(res.verdict, "LOOP")


if __name__ == "__main__":
    unittest.main()
