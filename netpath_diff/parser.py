"""Vendor config parsers for Cisco IOS and FortiGate CLI snapshots."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


PORT_ALIASES = {
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "dns": 53,
    "www": 80,
    "http": 80,
    "https": 443,
    "smb": 445,
    "mysql": 3306,
    "rdp": 3389,
    "postgres": 5432,
    "postgresql": 5432,
    "http-alt": 8080,
}

FORTI_SERVICE_PRESETS: Dict[str, List[Tuple[str, int, int]]] = {
    "ALL": [("any", 0, 65535)],
    "ANY": [("any", 0, 65535)],
    "PING": [("icmp", 0, 65535)],
    "ALL_ICMP": [("icmp", 0, 65535)],
    "SSH": [("tcp", 22, 22)],
    "TELNET": [("tcp", 23, 23)],
    "DNS": [("udp", 53, 53), ("tcp", 53, 53)],
    "HTTP": [("tcp", 80, 80)],
    "HTTPS": [("tcp", 443, 443)],
    "SMB": [("tcp", 445, 445)],
    "MYSQL": [("tcp", 3306, 3306)],
    "RDP": [("tcp", 3389, 3389)],
    "POSTGRES": [("tcp", 5432, 5432)],
    "POSTGRESQL": [("tcp", 5432, 5432)],
}


@dataclass
class Interface:
    name: str
    ip: ipaddress.IPv4Address
    network: ipaddress.IPv4Network
    shutdown: bool = False
    in_acl: Optional[str] = None
    out_acl: Optional[str] = None
    description: str = ""


@dataclass
class StaticRoute:
    prefix: ipaddress.IPv4Network
    next_hop: ipaddress.IPv4Address


@dataclass
class PolicyRule:
    rule_id: str
    action: str  # "permit" | "deny"
    proto: str  # "ip" | "any" | "tcp" | "udp" | "icmp"
    src_net: ipaddress.IPv4Network
    dst_net: ipaddress.IPv4Network
    dst_port_min: int = 0
    dst_port_max: int = 65535
    src_intf: Optional[str] = None  # FortiGate zone/interface scope
    dst_intf: Optional[str] = None
    raw: str = ""

    def matches(
        self,
        src_ip: ipaddress.IPv4Address,
        dst_ip: ipaddress.IPv4Address,
        proto: str,
        dst_port: int,
        src_intf: Optional[str] = None,
        dst_intf: Optional[str] = None,
    ) -> bool:
        if self.src_intf and self.src_intf.lower() != "any" and src_intf and self.src_intf.lower() != src_intf.lower():
            return False
        if self.dst_intf and self.dst_intf.lower() != "any" and dst_intf and self.dst_intf.lower() != dst_intf.lower():
            return False
        if self.proto not in ("ip", "any") and self.proto != proto.lower():
            return False
        if src_ip not in self.src_net or dst_ip not in self.dst_net:
            return False
        if proto.lower() in ("tcp", "udp"):
            if not (self.dst_port_min <= dst_port <= self.dst_port_max):
                return False
        return True


@dataclass
class DeviceConfig:
    hostname: str
    vendor: str  # "cisco_ios" | "fortigate"
    source_file: str
    interfaces: Dict[str, Interface] = field(default_factory=dict)
    static_routes: List[StaticRoute] = field(default_factory=list)
    acls: Dict[str, List[PolicyRule]] = field(default_factory=dict)
    firewall_policies: List[PolicyRule] = field(default_factory=list)
    ospf_enabled: bool = False


def _wildcard_to_net(ip_str: str, wc_str: str) -> ipaddress.IPv4Network:
    wc_int = int(ipaddress.IPv4Address(wc_str))
    mask_int = wc_int ^ 0xFFFFFFFF
    mask_str = str(ipaddress.IPv4Address(mask_int))
    return ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)


def _parse_port_token(tok: str) -> int:
    low = tok.lower()
    if low in PORT_ALIASES:
        return PORT_ALIASES[low]
    return int(tok)


def _consume_cisco_addr(tokens: List[str], idx: int) -> Tuple[ipaddress.IPv4Network, int]:
    tok = tokens[idx].lower()
    if tok == "any":
        return ipaddress.IPv4Network("0.0.0.0/0"), idx + 1
    if tok == "host" and idx + 1 < len(tokens):
        return ipaddress.IPv4Network(f"{tokens[idx + 1]}/32"), idx + 2
    if idx + 1 < len(tokens):
        return _wildcard_to_net(tokens[idx], tokens[idx + 1]), idx + 2
    return ipaddress.IPv4Network(f"{tokens[idx]}/32"), idx + 1


def _parse_cisco_ace(tokens: List[str], rule_id: str, raw: str, *, extended: bool) -> Optional[PolicyRule]:
    if not tokens:
        return None
    # Strip optional sequence number
    if tokens[0].isdigit():
        tokens = tokens[1:]
    if not tokens or tokens[0].lower() not in ("permit", "deny"):
        return None
    action = tokens[0].lower()
    idx = 1

    if not extended:
        src_net, _ = _consume_cisco_addr(tokens, idx)
        return PolicyRule(
            rule_id=rule_id,
            action=action,
            proto="ip",
            src_net=src_net,
            dst_net=ipaddress.IPv4Network("0.0.0.0/0"),
            raw=raw,
        )

    if idx >= len(tokens):
        return None
    proto = tokens[idx].lower()
    idx += 1
    src_net, idx = _consume_cisco_addr(tokens, idx)
    # Skip optional source port qualifier
    if idx < len(tokens) and tokens[idx].lower() in ("eq", "gt", "lt", "neq"):
        idx += 2
    elif idx < len(tokens) and tokens[idx].lower() == "range":
        idx += 3

    if idx >= len(tokens):
        return None
    dst_net, idx = _consume_cisco_addr(tokens, idx)

    pmin, pmax = 0, 65535
    if idx < len(tokens):
        op = tokens[idx].lower()
        if op == "eq" and idx + 1 < len(tokens):
            p = _parse_port_token(tokens[idx + 1])
            pmin = pmax = p
        elif op == "range" and idx + 2 < len(tokens):
            pmin = _parse_port_token(tokens[idx + 1])
            pmax = _parse_port_token(tokens[idx + 2])
        elif op == "gt" and idx + 1 < len(tokens):
            pmin = min(65535, _parse_port_token(tokens[idx + 1]) + 1)
        elif op == "lt" and idx + 1 < len(tokens):
            pmax = max(0, _parse_port_token(tokens[idx + 1]) - 1)

    return PolicyRule(
        rule_id=rule_id,
        action=action,
        proto=proto,
        src_net=src_net,
        dst_net=dst_net,
        dst_port_min=pmin,
        dst_port_max=pmax,
        raw=raw,
    )


def parse_cisco_ios(text: str, source_file: str) -> DeviceConfig:
    hostname = Path(source_file).stem
    dev = DeviceConfig(hostname=hostname, vendor="cisco_ios", source_file=source_file)

    cur_if: Optional[str] = None
    cur_if_data: Dict[str, object] = {}
    cur_acl: Optional[str] = None
    cur_acl_ext = True

    def flush_if() -> None:
        nonlocal cur_if, cur_if_data
        if cur_if and "ip" in cur_if_data and "net" in cur_if_data:
            dev.interfaces[cur_if] = Interface(
                name=cur_if,
                ip=cur_if_data["ip"],  # type: ignore[arg-type]
                network=cur_if_data["net"],  # type: ignore[arg-type]
                shutdown=bool(cur_if_data.get("shutdown", False)),
                in_acl=cur_if_data.get("in_acl"),  # type: ignore[arg-type]
                out_acl=cur_if_data.get("out_acl"),  # type: ignore[arg-type]
                description=str(cur_if_data.get("description", "")),
            )
        cur_if = None
        cur_if_data = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            if line.startswith("!"):
                flush_if()
                cur_acl = None
            continue

        is_indented = raw_line[:1].isspace()
        if not is_indented:
            flush_if()
            cur_acl = None

            m_host = re.match(r"^hostname\s+(\S+)", line, re.I)
            if m_host:
                dev.hostname = m_host.group(1)
                continue

            m_if = re.match(r"^interface\s+(\S+)", line, re.I)
            if m_if:
                cur_if = m_if.group(1)
                cur_if_data = {}
                continue

            if re.match(r"^router\s+ospf\b", line, re.I):
                dev.ospf_enabled = True
                continue

            m_route = re.match(r"^ip\s+route\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)", line, re.I)
            if m_route:
                net = ipaddress.IPv4Network(f"{m_route.group(1)}/{m_route.group(2)}", strict=False)
                nh = ipaddress.IPv4Address(m_route.group(3))
                dev.static_routes.append(StaticRoute(prefix=net, next_hop=nh))
                continue

            m_nacl = re.match(r"^ip\s+access-list\s+(extended|standard)\s+(\S+)", line, re.I)
            if m_nacl:
                cur_acl_ext = m_nacl.group(1).lower() == "extended"
                cur_acl = m_nacl.group(2)
                dev.acls.setdefault(cur_acl, [])
                continue

            m_numacl = re.match(r"^access-list\s+(\d+)\s+(.+)$", line, re.I)
            if m_numacl:
                acl_num = m_numacl.group(1)
                is_ext = int(acl_num) >= 100
                rule_idx = len(dev.acls.setdefault(acl_num, [])) + 1
                rule = _parse_cisco_ace(m_numacl.group(2).split(), f"ACL-{acl_num}#{rule_idx}", line, extended=is_ext)
                if rule:
                    dev.acls[acl_num].append(rule)
                continue

        else:
            if cur_if is not None:
                m_ip = re.match(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", line, re.I)
                if m_ip:
                    ip = ipaddress.IPv4Address(m_ip.group(1))
                    net = ipaddress.IPv4Network(f"{m_ip.group(1)}/{m_ip.group(2)}", strict=False)
                    cur_if_data["ip"] = ip
                    cur_if_data["net"] = net
                elif line.lower() == "shutdown":
                    cur_if_data["shutdown"] = True
                elif line.lower() == "no shutdown":
                    cur_if_data["shutdown"] = False
                elif line.lower().startswith("description "):
                    cur_if_data["description"] = line[12:].strip()
                else:
                    m_ag = re.match(r"^ip\s+access-group\s+(\S+)\s+(in|out)", line, re.I)
                    if m_ag:
                        cur_if_data[f"{m_ag.group(2).lower()}_acl"] = m_ag.group(1)
            elif cur_acl is not None:
                if line.lower().startswith("remark "):
                    continue
                rule_idx = len(dev.acls[cur_acl]) + 1
                rule = _parse_cisco_ace(line.split(), f"{cur_acl}#{rule_idx}", line, extended=cur_acl_ext)
                if rule:
                    dev.acls[cur_acl].append(rule)

    flush_if()
    return dev


def _unquote_tokens(line: str) -> List[str]:
    return [t.strip('"') for t in re.findall(r'"[^"]*"|\S+', line)]


def parse_fortigate(text: str, source_file: str) -> DeviceConfig:
    dev = DeviceConfig(hostname=Path(source_file).stem, vendor="fortigate", source_file=source_file)

    section: Optional[str] = None
    cur_edit: Optional[str] = None
    cur_fields: Dict[str, List[str]] = {}

    addr_book: Dict[str, ipaddress.IPv4Network] = {"all": ipaddress.IPv4Network("0.0.0.0/0")}
    svc_book: Dict[str, List[Tuple[str, int, int]]] = dict(FORTI_SERVICE_PRESETS)
    raw_policies: List[Tuple[str, Dict[str, List[str]]]] = []

    def commit_edit() -> None:
        nonlocal cur_edit, cur_fields
        if cur_edit is None:
            return
        if section == "system interface":
            ip_toks = cur_fields.get("ip", [])
            if len(ip_toks) >= 2:
                ip = ipaddress.IPv4Address(ip_toks[0])
                net = ipaddress.IPv4Network(f"{ip_toks[0]}/{ip_toks[1]}", strict=False)
                down = cur_fields.get("status", ["up"])[0].lower() == "down"
                dev.interfaces[cur_edit] = Interface(
                    name=cur_edit,
                    ip=ip,
                    network=net,
                    shutdown=down,
                    description=" ".join(cur_fields.get("alias", [])),
                )
        elif section == "router static":
            dst = cur_fields.get("dst", [])
            gw = cur_fields.get("gateway", [])
            if gw:
                net = (
                    ipaddress.IPv4Network(f"{dst[0]}/{dst[1]}", strict=False)
                    if len(dst) >= 2
                    else ipaddress.IPv4Network(0)
                )
                dev.static_routes.append(StaticRoute(prefix=net, next_hop=ipaddress.IPv4Address(gw[0])))
        elif section == "firewall address":
            sub = cur_fields.get("subnet", [])
            if len(sub) >= 2:
                addr_book[cur_edit] = ipaddress.IPv4Network(f"{sub[0]}/{sub[1]}", strict=False)
        elif section == "firewall service custom":
            entries: List[Tuple[str, int, int]] = []
            for proto_key, proto in (("tcp-portrange", "tcp"), ("udp-portrange", "udp")):
                for rng in cur_fields.get(proto_key, []):
                    if "-" in rng:
                        a, b = rng.split("-", 1)
                        entries.append((proto, int(a), int(b)))
                    elif rng.isdigit():
                        p = int(rng)
                        entries.append((proto, p, p))
            if entries:
                svc_book[cur_edit.upper()] = entries
        elif section == "firewall policy":
            raw_policies.append((cur_edit, dict(cur_fields)))
        cur_edit = None
        cur_fields = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        toks = _unquote_tokens(line)
        if not toks:
            continue
        cmd = toks[0].lower()

        if cmd == "config":
            section = " ".join(t.lower() for t in toks[1:])
            cur_edit = None
            cur_fields = {}
        elif cmd == "edit" and len(toks) >= 2:
            commit_edit()
            cur_edit = toks[1]
            cur_fields = {}
        elif cmd == "set" and len(toks) >= 3:
            key = toks[1].lower()
            vals = toks[2:]
            if section == "system global" and key == "hostname":
                dev.hostname = vals[0]
            else:
                cur_fields[key] = vals
        elif cmd == "next":
            commit_edit()
        elif cmd == "end":
            commit_edit()
            section = None

    for pol_id, fields in raw_policies:
        if fields.get("status", ["enable"])[0].lower() == "disable":
            continue
        raw_action = fields.get("action", ["deny"])[0].lower()
        action = "permit" if raw_action == "accept" else "deny"
        src_intfs = fields.get("srcintf", ["any"])
        dst_intfs = fields.get("dstintf", ["any"])
        src_addrs = fields.get("srcaddr", ["all"])
        dst_addrs = fields.get("dstaddr", ["all"])
        services = fields.get("service", ["ALL"])

        for si in src_intfs:
            for di in dst_intfs:
                for sa in src_addrs:
                    snet = addr_book.get(sa, addr_book.get(sa.lower(), ipaddress.IPv4Network("0.0.0.0/0")))
                    for da in dst_addrs:
                        dnet = addr_book.get(da, addr_book.get(da.lower(), ipaddress.IPv4Network("0.0.0.0/0")))
                        for svc in services:
                            specs = svc_book.get(svc.upper(), [("any", 0, 65535)])
                            for proto, pmin, pmax in specs:
                                dev.firewall_policies.append(
                                    PolicyRule(
                                        rule_id=f"policy#{pol_id}",
                                        action=action,
                                        proto=proto,
                                        src_net=snet,
                                        dst_net=dnet,
                                        dst_port_min=pmin,
                                        dst_port_max=pmax,
                                        src_intf=si,
                                        dst_intf=di,
                                        raw=f"policy {pol_id}: {si}->{di} {sa}->{da} {svc} {raw_action}",
                                    )
                                )
    return dev


def load_topology_dir(folder: Path) -> Dict[str, DeviceConfig]:
    """Load every Cisco IOS (.ios/.cfg/.txt) and FortiGate (.conf/.fgt) config in a directory."""
    if not folder.is_dir():
        raise FileNotFoundError(f"Config directory not found: {folder}")
    devices: Dict[str, DeviceConfig] = {}
    for p in sorted(folder.iterdir()):
        if not p.is_file() or p.suffix.lower() not in (".ios", ".cfg", ".txt", ".conf", ".fgt"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "config firewall policy" in text or "config system interface" in text:
            dev = parse_fortigate(text, p.name)
        else:
            dev = parse_cisco_ios(text, p.name)
        devices[dev.hostname] = dev
    return devices
