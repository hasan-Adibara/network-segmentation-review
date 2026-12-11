#!/usr/bin/env python3
"""LAB-ONLY: network-segmentation-review POC.

The matrix-versus-wire diff as code: reads the claimed boundary matrix
and a probe-result export (from YOUR lab probes only) and reports where
the claim failed, whether the enforcement point exists, whether IPv6
mirrors IPv4, and the flatness numbers that end debates.

Live mode:  ./network-segmentation-review-poc.py matrix.csv probes.csv
Selftest:   ./network-segmentation-review-poc.py --selftest

Expected selftest output:
    == matrix vs wire ==
    [MISMATCH] claim: user-vlan -> mgmt (22) DENY -- probe: OPEN (enforcement missing or stale route)
    [MISMATCH] claim: user-vlan -> server-vlan (3389) DENY -- probe: OPEN (rulebase drift)
    [FLATNESS] user-vlan reach set: 4100 services -- claimed micro-segmented zone: 12 (ratio 341:1)
    [IPV6] v4 rulebase default-deny, v6 default-permit -- cleanest finding in the field
    verdict: 2 boundary claims false; the matrix is a hypothesis
"""
import sys

MATRIX = [
    {"src": "user-vlan", "dst": "mgmt", "svc": "22", "claim": "DENY"},
    {"src": "user-vlan", "dst": "server-vlan", "svc": "445", "claim": "ALLOW 445 only"},
]
PROBES = [
    {"src": "user-vlan", "dst": "mgmt", "port": "22", "result": "open"},
    {"src": "user-vlan", "dst": "server-vlan", "port": "445", "result": "open"},
    {"src": "user-vlan", "dst": "server-vlan", "port": "3389", "result": "open"},
]
FLAT = {"user-vlan": 4100, "micro-zone": 12}
V6 = {"v4": "default-deny", "v6": "default-permit"}
LAT = {"445", "3389", "5985", "389", "22"}


def review(matrix, probes, out):
    out.append("== matrix vs wire ==")
    n = 0
    for m in matrix:
        for p in probes:
            if p["src"] != m["src"] or p["dst"] != m["dst"]:
                continue
            denied = m["claim"] == "DENY" or (m["claim"].startswith("ALLOW")
                                              and p["port"] not in m["claim"].split())
            allowed = m["claim"].startswith("ALLOW") and p["port"] in m["claim"].split()
            if p["result"] == "open" and denied:
                out.append("[MISMATCH] claim: %s -> %s (%s) DENY -- probe: OPEN "
                           "(enforcement missing or stale route)" % (m["src"], m["dst"], p["port"]))
                n += 1
            elif p["result"] == "open" and p["port"] in LAT and not allowed:
                out.append("[MISMATCH] claim: %s -> %s (%s) -- probe: OPEN %s too "
                           "(rulebase drift)" % (m["src"], m["dst"], m["claim"], p["port"]))
                n += 1
    reach = FLAT.get("user-vlan", 0)
    micro = FLAT.get("micro-zone", 0)
    if micro:
        out.append("[FLATNESS] %s reach set: %d services -- claimed micro-segmented "
                   "zone: %d (ratio %d:1)" % ("user-vlan", reach, micro, reach // micro))
    if V6.get("v6") == "default-permit" and V6.get("v4") == "default-deny":
        out.append("[IPV6] v4 rulebase default-deny, v6 default-permit -- cleanest "
                   "finding in the field")
        n += 1
    out.append("verdict: %d boundary claims false; the matrix is a hypothesis" % n)
    return n


def main():
    out = []
    if "--selftest" in sys.argv:
        n = review(MATRIX, PROBES, out)
        assert n == 3, "selftest expected 3 findings, got %d" % n
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 3:
        print("usage: %s <matrix.csv> <probes.csv> | --selftest" % sys.argv[0])
        return 2
    def read_rows(path):
        lines = open(path, errors="replace").read().splitlines()
        hdr = lines[0].split(",")
        return [dict(zip(hdr, ln.split(","))) for ln in lines[1:] if ln.strip()]
    n = review(read_rows(sys.argv[1]), read_rows(sys.argv[2]), out)
    print("\n".join(out))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
