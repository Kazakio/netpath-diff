#!/usr/bin/env python3
"""netpath-diff CLI: offline multi-hop Cisco/FortiGate reachability tracer, differ, and invariant verifier."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional, Tuple

from netpath_diff.parser import load_topology_dir
from netpath_diff.solver import NetworkModel, diff_topologies


def _parse_ports_arg(raw: str) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if "/" in item:
            proto, port_s = item.split("/", 1)
            out.append((proto.lower(), int(port_s)))
        else:
            out.append(("tcp", int(item)))
    return out


def cmd_trace(args: argparse.Namespace) -> int:
    model = NetworkModel(load_topology_dir(args.configs))
    res = model.trace_flow(args.src, args.dst, args.proto, args.port)
    print(f"Trace {res.src_ip} -> {res.dst_ip} ({res.proto}/{res.dst_port}) :: {res.verdict}")
    print(f"Summary: {res.summary}")
    for i, hop in enumerate(res.hops, start=1):
        rule = f" [{hop.matched_rule}]" if hop.matched_rule else ""
        print(f"  hop {i}: {hop.device} ({hop.in_intf or '-'} -> {hop.out_intf or '-'}) => {hop.decision}{rule}")
    return 0 if res.verdict == "PERMIT" else 1


def cmd_diff(args: argparse.Namespace) -> int:
    before = NetworkModel(load_topology_dir(args.before))
    after = NetworkModel(load_topology_dir(args.after))
    ports = _parse_ports_arg(args.ports) if args.ports else None
    diffs = diff_topologies(before, after, ports=ports)

    exposed = [d for d in diffs if d.change_type == "NEWLY_EXPOSED"]
    broken = [d for d in diffs if d.change_type == "BROKEN_PATH"]

    print(f"netpath-diff :: {args.before}  ->  {args.after}")
    print(f"Changes: {len(diffs)} total | {len(exposed)} NEWLY EXPOSED | {len(broken)} BROKEN")
    print("=" * 94)
    if not diffs:
        print("No reachability changes detected across edge subnets.")
    for d in diffs:
        print(f"[{d.change_type:<13}] {d.src_net} -> {d.dst_net} ({d.proto}/{d.dst_port}) : {d.before_verdict} -> {d.after_verdict}")
        print(f"  before: {d.before_summary}")
        print(f"  after : {d.after_summary}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps([asdict(d) for d in diffs], indent=2) + "\n", encoding="utf-8")

    if args.fail_on_exposed and exposed:
        return 1
    return 0


def cmd_assert(args: argparse.Namespace) -> int:
    model = NetworkModel(load_topology_dir(args.configs))
    spec = json.loads(args.invariants.read_text(encoding="utf-8"))
    rules = spec.get("assertions", [])

    failures = 0
    print(f"netpath-diff policy assertions :: {args.configs} ({len(rules)} rules)")
    print("-" * 90)
    for item in rules:
        name = item.get("name", "unnamed")
        expected = str(item["expect"]).upper()  # "PERMIT" or "DENY"
        res = model.trace_flow(item["src"], item["dst"], item.get("proto", "tcp"), int(item.get("port", 80)))
        ok = (res.verdict == "PERMIT") if expected == "PERMIT" else (res.verdict != "PERMIT")
        tag = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{tag}] {name:<42} expected={expected:<6} actual={res.verdict:<8} ({res.summary})")

    return 1 if failures else 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_tr = sub.add_parser("trace", help="Trace a single multi-hop flow through Cisco/FortiGate configs")
    p_tr.add_argument("configs", type=Path)
    p_tr.add_argument("--src", required=True)
    p_tr.add_argument("--dst", required=True)
    p_tr.add_argument("--proto", default="tcp")
    p_tr.add_argument("--port", type=int, default=443)

    p_df = sub.add_parser("diff", help="Compare reachability between before/ and after/ config folders")
    p_df.add_argument("before", type=Path)
    p_df.add_argument("after", type=Path)
    p_df.add_argument("--ports", default=None, help="Comma-separated ports, e.g. tcp/22,tcp/443,tcp/5432")
    p_df.add_argument("--json", dest="json_out", type=Path)
    p_df.add_argument("--fail-on-exposed", action="store_true", help="Exit 1 if any DENY->PERMIT path opens")

    p_as = sub.add_parser("assert", help="Verify must-allow / must-block segmentation assertions JSON")
    p_as.add_argument("configs", type=Path)
    p_as.add_argument("invariants", type=Path)

    args = ap.parse_args(argv)
    if args.cmd == "trace":
        return cmd_trace(args)
    if args.cmd == "diff":
        return cmd_diff(args)
    return cmd_assert(args)


if __name__ == "__main__":
    raise SystemExit(main())
