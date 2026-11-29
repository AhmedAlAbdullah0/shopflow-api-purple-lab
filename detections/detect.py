#!/usr/bin/env python3
"""
Detection engine for the ShopFlow Purple-Team lab.

Reads the JSON access log produced by the vulnerable API and applies the same
logic expressed in the Sigma / Splunk rules, emitting a real alert for every
match. This proves the detections fire against the captured attack evidence.

Usage:
    python3 detect.py ../vulnerable-api/shopflow_access.log
"""

import json
import re
import sys
import urllib.parse
from collections import defaultdict


def load(path):
    events = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


ALERTS = []


def alert(rule, severity, mitre, e, detail):
    ALERTS.append({"rule": rule, "severity": severity, "mitre": mitre})
    print(f"[{severity.upper():8}] {rule}")
    print(f"           MITRE   : {mitre}")
    print(f"           src_ip  : {e.get('src_ip')}   user: {e.get('user')}")
    print(f"           evidence: {detail}")
    print()


def run(events):
    # DET-06 state: distinct object reads per src_ip
    obj_reads = defaultdict(set)
    # DET-03 state: which src_ips produced a real login
    logged_in = set()
    for e in events:
        if e.get("event") == "login_success":
            logged_in.add(e.get("src_ip"))

    for e in events:
        q = urllib.parse.unquote(e.get("query", "") or "")
        ev = e.get("event")

        # DET-01 SQL injection
        if re.search(r"(?i)(union\s+select|or\s+1=1|'\s*or\s*'|--|/\*|%27|')", q) and ev == "product_search":
            if re.search(r"(?i)(union|select|--|')", q):
                alert("DET-01 SQL Injection in query string", "high",
                      "T1190 Exploit Public-Facing Application", e, q)

        # DET-02 JWT alg:none
        if e.get("jwt_alg") == "none":
            alert("DET-02 Forged JWT (alg:none accepted)", "critical",
                  "T1548 Abuse Elevation Control Mechanism", e,
                  f"{e.get('method')} {e.get('path')} status={e.get('status')}")

        # DET-03 privileged admin access (stateless variant: role=admin claim)
        if ev == "admin_list" and e.get("status") == 200:
            user = str(e.get("user"))
            if "'role': 'admin'" in user:
                note = "no prior login from this source" if e.get("src_ip") not in logged_in \
                    else "token role=admin"
                alert("DET-03 Privileged admin access via forged/elevated token", "high",
                      "T1078 Valid Accounts / T1548", e, note)

        # DET-04 mass assignment
        if ev == "user_update":
            fw = e.get("fields_written", []) or []
            hit = [f for f in fw if f in ("role", "balance")]
            if hit:
                alert("DET-04 Mass assignment of privileged fields", "high",
                      "T1548 Abuse Elevation Control Mechanism", e,
                      f"fields_written={fw}")

        # DET-05 SSRF
        if ev == "ssrf_fetch":
            if re.search(r"(?i)(file:|169\.254\.169\.254|localhost|127\.0\.0\.1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)", q):
                alert("DET-05 SSRF to internal/file resource", "critical",
                      "T1552.005 Cloud Instance Metadata API", e, q)

        # DET-06 BOLA enumeration: a source sweeping many distinct object IDs,
        # regardless of 200/404 (the sweep itself is the signal).
        if ev in ("user_read", "order_read"):
            obj_reads[e["src_ip"]].add(e["path"])
            if len(obj_reads[e["src_ip"]]) == 6:  # fire once when crossing threshold
                alert("DET-06 Object-ID enumeration (possible BOLA)", "medium",
                      "T1087 Account Discovery", e,
                      f"{len(obj_reads[e['src_ip']])} distinct objects read")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "../vulnerable-api/shopflow_access.log"
    events = load(path)
    print("=" * 72)
    print(f"  DETECTION RUN over {len(events)} events from {path}")
    print("=" * 72 + "\n")
    run(events)
    print("=" * 72)
    sev = defaultdict(int)
    for a in ALERTS:
        sev[a["severity"]] += 1
    print(f"  {len(ALERTS)} alerts fired  |  " +
          "  ".join(f"{k}:{v}" for k, v in sorted(sev.items())))
    print("=" * 72)
