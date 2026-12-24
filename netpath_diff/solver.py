"""Multi-hop L3 forwarding graph, ACL/firewall evaluator, and before/after reachability differ."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from netpath_diff.parser import DeviceConfig, Interface, PolicyRule


@dataclass
class HopEvent:
    device: str
    in_intf: Optional[str]
    out_intf: Optional[str]
    decision: str  # "PERMIT" | "DENY" | "DELIVERED" | "NO_ROUTE" | "LOOP"
    matched_rule: str = ""


@dataclass
class TraceResult:
    src_ip: str
    dst_ip: str
    proto: str
    dst_port: int
    verdict: str  # "PERMIT" | "DENY" | "NO_ROUTE" | "LOOP"
    hops: List[HopEvent] = field(default_factory=list)
    summary: str = ""


@dataclass
class PathDiffItem:
    src_net: str
    dst_net: str
    proto: str
    dst_port: int
    before_verdict: str
    after_verdict: str
    change_type: str  # "NEWLY_EXPOSED" | "BROKEN_PATH" | "CHANGED"
    before_summary: str
    after_summary: str


class NetworkModel:
    """In-memory routed L3 topology built directly from parsed device configs."""

    def __init__(self, devices: Dict[str, DeviceConfig]) -> None:
        self.devices = devices
        self.ip_to_owner: Dict[ipaddress.IPv4Address, Tuple[str, str]] = {}
        self.subnet_members: Dict[ipaddress.IPv4Network, List[Tuple[str, str, ipaddress.IPv4Address]]] = {}

        for host, dev in devices.items():
            for if_name, intf in dev.interfaces.items():
                if intf.shutdown:
                    continue
                self.ip_to_owner[intf.ip] = (host, if_name)
                self.subnet_members.setdefault(intf.network, []).append((host, if_name, intf.ip))

    def edge_subnets(self) -> List[ipaddress.IPv4Network]:
        """Return LAN/edge subnets (subnets with only one router/firewall interface attached)."""
        nets = [net for net, members in self.subnet_members.items() if len(members) == 1]
        return sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen))

    def _find_source_device(self, src_ip: ipaddress.IPv4Address) -> Optional[Tuple[str, Interface]]:
        best: Optional[Tuple[int, str, Interface]] = None
        for host, dev in self.devices.items():
            for intf in dev.interfaces.values():
                if intf.shutdown:
                    continue
                if src_ip in intf.network:
                    cand = (intf.network.prefixlen, host, intf)
                    if best is None or cand[0] > best[0]:
                        best = cand
        return (best[1], best[2]) if best else None

    def _eval_acl(
        self,
        rules: List[PolicyRule],
        src_ip: ipaddress.IPv4Address,
        dst_ip: ipaddress.IPv4Address,
        proto: str,
        dst_port: int,
        acl_name: str,
    ) -> Tuple[str, str]:
        for rule in rules:
            if rule.matches(src_ip, dst_ip, proto, dst_port):
                return ("PERMIT" if rule.action == "permit" else "DENY"), rule.rule_id
        return "DENY", f"{acl_name}#implicit-deny"

    def _eval_fortigate_policy(
        self,
        dev: DeviceConfig,
        src_ip: ipaddress.IPv4Address,
        dst_ip: ipaddress.IPv4Address,
        proto: str,
        dst_port: int,
        in_intf: str,
        out_intf: str,
    ) -> Tuple[str, str]:
        for rule in dev.firewall_policies:
            if rule.matches(src_ip, dst_ip, proto, dst_port, src_intf=in_intf, dst_intf=out_intf):
                return ("PERMIT" if rule.action == "permit" else "DENY"), rule.rule_id
        return "DENY", "policy#implicit-deny"

    def _lookup_route(
        self,
        dev: DeviceConfig,
        dst_ip: ipaddress.IPv4Address,
    ) -> Tuple[Optional[Interface], Optional[ipaddress.IPv4Address], bool]:
        """Longest-prefix-match lookup returning (egress_intf, next_hop_ip, is_connected)."""
        # 1) Connected routes always beat static routes of equal prefix length.
        best_conn: Optional[Interface] = None
        for intf in dev.interfaces.values():
            if not intf.shutdown and dst_ip in intf.network:
                if best_conn is None or intf.network.prefixlen > best_conn.network.prefixlen:
                    best_conn = intf

        best_static = None
        for rt in dev.static_routes:
            if dst_ip in rt.prefix:
                if best_static is None or rt.prefix.prefixlen > best_static.prefix.prefixlen:
                    best_static = rt

        if best_conn and (best_static is None or best_conn.network.prefixlen >= best_static.prefix.prefixlen):
            return best_conn, None, True

        if best_static is not None:
            for intf in dev.interfaces.values():
                if not intf.shutdown and best_static.next_hop in intf.network:
                    return intf, best_static.next_hop, False

        return None, None, False

    def trace_flow(self, src_ip_str: str, dst_ip_str: str, proto: str = "tcp", dst_port: int = 80) -> TraceResult:
        src_ip = ipaddress.IPv4Address(src_ip_str)
        dst_ip = ipaddress.IPv4Address(dst_ip_str)
        proto_l = proto.lower()

        start = self._find_source_device(src_ip)
        if start is None:
            return TraceResult(
                src_ip=src_ip_str,
                dst_ip=dst_ip_str,
                proto=proto_l,
                dst_port=dst_port,
                verdict="NO_ROUTE",
                summary=f"no device owns source subnet for {src_ip_str}",
            )

        cur_host, in_intf = start
        visited: Set[str] = set()
        hops: List[HopEvent] = []

        while True:
            if cur_host in visited:
                hops.append(HopEvent(device=cur_host, in_intf=in_intf.name, out_intf=None, decision="LOOP"))
                return TraceResult(
                    src_ip=src_ip_str,
                    dst_ip=dst_ip_str,
                    proto=proto_l,
                    dst_port=dst_port,
                    verdict="LOOP",
                    hops=hops,
                    summary=f"routing loop at {cur_host}",
                )
            visited.add(cur_host)
            dev = self.devices[cur_host]

            # Ingress Cisco ACL check
            if dev.vendor == "cisco_ios" and in_intf.in_acl and in_intf.in_acl in dev.acls:
                dec, rule_id = self._eval_acl(dev.acls[in_intf.in_acl], src_ip, dst_ip, proto_l, dst_port, in_intf.in_acl)
                if dec == "DENY":
                    hops.append(HopEvent(cur_host, in_intf.name, None, "DENY", f"in:{rule_id}"))
                    return TraceResult(
                        src_ip=src_ip_str,
                        dst_ip=dst_ip_str,
                        proto=proto_l,
                        dst_port=dst_port,
                        verdict="DENY",
                        hops=hops,
                        summary=f"denied by {cur_host} ({in_intf.name} in {rule_id})",
                    )

            out_intf, next_hop, is_conn = self._lookup_route(dev, dst_ip)
            if out_intf is None:
                hops.append(HopEvent(cur_host, in_intf.name, None, "NO_ROUTE"))
                return TraceResult(
                    src_ip=src_ip_str,
                    dst_ip=dst_ip_str,
                    proto=proto_l,
                    dst_port=dst_port,
                    verdict="NO_ROUTE",
                    hops=hops,
                    summary=f"no route to {dst_ip_str} on {cur_host}",
                )

            # FortiGate zone/interface firewall policy check
            matched_rule = ""
            if dev.vendor == "fortigate":
                dec, rule_id = self._eval_fortigate_policy(dev, src_ip, dst_ip, proto_l, dst_port, in_intf.name, out_intf.name)
                matched_rule = rule_id
                if dec == "DENY":
                    hops.append(HopEvent(cur_host, in_intf.name, out_intf.name, "DENY", rule_id))
                    return TraceResult(
                        src_ip=src_ip_str,
                        dst_ip=dst_ip_str,
                        proto=proto_l,
                        dst_port=dst_port,
                        verdict="DENY",
                        hops=hops,
                        summary=f"denied by {cur_host} ({in_intf.name}->{out_intf.name} {rule_id})",
                    )

            # Egress Cisco ACL check
            if dev.vendor == "cisco_ios" and out_intf.out_acl and out_intf.out_acl in dev.acls:
                dec, rule_id = self._eval_acl(dev.acls[out_intf.out_acl], src_ip, dst_ip, proto_l, dst_port, out_intf.out_acl)
                matched_rule = f"out:{rule_id}"
                if dec == "DENY":
                    hops.append(HopEvent(cur_host, in_intf.name, out_intf.name, "DENY", matched_rule))
                    return TraceResult(
                        src_ip=src_ip_str,
                        dst_ip=dst_ip_str,
                        proto=proto_l,
                        dst_port=dst_port,
                        verdict="DENY",
                        hops=hops,
                        summary=f"denied by {cur_host} ({out_intf.name} out {rule_id})",
                    )

            if is_conn:
                hops.append(HopEvent(cur_host, in_intf.name, out_intf.name, "DELIVERED", matched_rule))
                path_str = " -> ".join(h.device for h in hops)
                return TraceResult(
                    src_ip=src_ip_str,
                    dst_ip=dst_ip_str,
                    proto=proto_l,
                    dst_port=dst_port,
                    verdict="PERMIT",
                    hops=hops,
                    summary=f"permitted via {path_str}" + (f" ({matched_rule})" if matched_rule else ""),
                )

            assert next_hop is not None
            owner = self.ip_to_owner.get(next_hop)
            if owner is None:
                hops.append(HopEvent(cur_host, in_intf.name, out_intf.name, "NO_ROUTE", f"unresolved next-hop {next_hop}"))
                return TraceResult(
                    src_ip=src_ip_str,
                    dst_ip=dst_ip_str,
                    proto=proto_l,
                    dst_port=dst_port,
                    verdict="NO_ROUTE",
                    hops=hops,
                    summary=f"next-hop {next_hop} not found in snapshot",
                )

            hops.append(HopEvent(cur_host, in_intf.name, out_intf.name, "PERMIT", matched_rule))
            next_host, next_in_name = owner
            cur_host = next_host
            in_intf = self.devices[next_host].interfaces[next_in_name]


def _representative_host(net: ipaddress.IPv4Network) -> str:
    """Pick a deterministic non-gateway host IP inside a subnet for matrix probing."""
    hosts = list(net.hosts())
    if len(hosts) >= 10:
        return str(hosts[9])
    if hosts:
        return str(hosts[-1])
    return str(net.network_address)


def diff_topologies(
    before: NetworkModel,
    after: NetworkModel,
    ports: Optional[List[Tuple[str, int]]] = None,
) -> List[PathDiffItem]:
    """Compare every edge-subnet pair across ports and return all reachability changes."""
    probe_ports = ports or [
        ("tcp", 22),
        ("udp", 53),
        ("tcp", 80),
        ("tcp", 443),
        ("tcp", 3389),
        ("tcp", 5432),
    ]
    subnets = sorted(
        set(before.edge_subnets()) | set(after.edge_subnets()),
        key=lambda n: (int(n.network_address), n.prefixlen),
    )

    diffs: List[PathDiffItem] = []
    for src_net in subnets:
        for dst_net in subnets:
            if src_net == dst_net:
                continue
            src_ip = _representative_host(src_net)
            dst_ip = _representative_host(dst_net)
            for proto, port in probe_ports:
                res_b = before.trace_flow(src_ip, dst_ip, proto, port)
                res_a = after.trace_flow(src_ip, dst_ip, proto, port)
                if res_b.verdict != res_a.verdict:
                    if res_b.verdict != "PERMIT" and res_a.verdict == "PERMIT":
                        ctype = "NEWLY_EXPOSED"
                    elif res_b.verdict == "PERMIT" and res_a.verdict != "PERMIT":
                        ctype = "BROKEN_PATH"
                    else:
                        ctype = "CHANGED"
                    diffs.append(
                        PathDiffItem(
                            src_net=str(src_net),
                            dst_net=str(dst_net),
                            proto=proto,
                            dst_port=port,
                            before_verdict=res_b.verdict,
                            after_verdict=res_a.verdict,
                            change_type=ctype,
                            before_summary=res_b.summary,
                            after_summary=res_a.summary,
                        )
                    )
    return diffs
