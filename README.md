# netpath-diff

[![CI](https://github.com/Kazakio/netpath-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/Kazakio/netpath-diff/actions/workflows/ci.yml)

Offline multi-hop reachability tracer and change-diff checker for Cisco IOS and FortiGate configs. Pure Python 3.10+, zero external dependencies.

Single-file ACL linters tell you if one rule looks ugly, but they can't tell you if a quick change on `FW-CORE` accidentally lets `VLAN-30-GUEST` reach a production database 3 hops away because an old Cisco ACL on `R-EDGE` already allowed port 5432. I wanted a tiny offline Batfish-style reachability diff I could run in seconds before touching a lab or firewall.

## What it does

- Reads a folder of Cisco IOS (`.ios`/`.cfg`/`.txt`) and FortiGate (`.conf`/`.fgt`) configs and infers the L3 neighbor graph directly from interface IP/masks.
- Traces flows hop-by-hop using longest-prefix-match routing, evaluating Cisco inbound/outbound ACLs and FortiGate zone/interface policies (including implicit deny and loop detection).
- **`diff`** compares `before/` and `after/` snapshots across every edge-subnet pair and lists every `NEWLY_EXPOSED` (`DENY -> PERMIT`) or `BROKEN_PATH` (`PERMIT -> DENY/NO_ROUTE`) change.
- **`assert`** verifies a JSON file of `must-allow` / `must-block` segmentation rules in CI.

## Usage

```bash
# 1. Diff a 3-device network (R-EDGE -> FW-CORE -> R-DATA) before vs after a firewall edit
python cli.py diff samples/before samples/after --fail-on-exposed

# 2. Trace a single flow hop-by-hop
python cli.py trace samples/before --src 10.20.0.10 --dst 10.10.0.10 --proto tcp --port 5432

# 3. Check segmentation invariants against a config snapshot
python cli.py assert samples/before samples/invariants.json

# 4. Run unit tests
python -m unittest discover -s tests -v
```

### Sample diff output

```text
netpath-diff :: samples/before  ->  samples/after
Changes: 1 total | 1 NEWLY EXPOSED | 0 BROKEN
==============================================================================================
[NEWLY_EXPOSED] 10.30.0.0/24 -> 10.10.0.0/24 (tcp/5432) : DENY -> PERMIT
  before: denied by FW-CORE (port1->port2 policy#20)
  after : permitted via R-EDGE -> FW-CORE -> R-DATA
```

In `samples/after/FW-CORE.conf`, someone inserted troubleshooting `policy 5` with `set srcaddr "all"` above `policy 20`. Because `R-EDGE` still had a stale `permit ... eq 5432` line in `GUEST-IN`, that one FortiGate edit silently opened Guest VLAN (`10.30.0.0/24`) -> Prod DB (`10.10.0.0/24:5432`).

## Limitations / TODO

- Models connected + static routes right now (no full OSPF/BGP RIB convergence or NAT translation yet).
- Assumes stateless unidirectional ACL evaluation; TCP `established` / stateful return-traffic tracking is simplified.
- Only IPv4 configs are parsed currently.
- See [`SECURITY.md`](SECURITY.md).
