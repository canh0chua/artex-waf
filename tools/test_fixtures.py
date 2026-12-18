#!/usr/bin/env python3
"""Fixture sanity harness: run sample requests against rule matchers.

This is a rule-logic test harness for the fixtures in fixtures/. It checks
that each malicious fixture trips its intended matcher and each benign
fixture trips nothing. It does not exercise AWS/Cloudflare engines
themselves - deploy rules in count/log mode and validate with real sampled
requests before promoting to block.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures"

# Mirrors of the repo rule matchers (single source of truth is the rule
# files; these are test-local simplifications kept in sync manually).
UA_BLOCK = ("artex-enrich", "artex-selfupdate", "ARTEX-Nuclei-Fingerprint",
            "ARTEX-CredHunter")
UA_BLOCK_CONTAINS = ("ArtEx/1.0", "scopeweaver", "spa-api-recon",
                     "kartex", "artex-ai", "evil-artex", "4rt3x", "k1_artex",
                     "artex_verify_first", "artex-ultra", "antifox", "diting", "baize", "artex-cc", "codescan-artex", "artext", "artex-advloop", "wsartex", "prtseek", "artex-forensics", "proofline", "artex-iot", "ARTEX' UNION")
UA_LOG = ("norma/", "ayven", "spectrum")
PATH_PROBE = re.compile(r"(?i)(\.env$|/etc/shadow|id_rsa|\.aws/credentials|web\.config|\.ssh/|\.git/config)")
SQL_MARKER = "ARTEX' UNION SELECT 1--"


def classify(req: dict) -> set:
    hits = set()
    ua = req.get("headers", {}).get("user-agent", "")
    path = req.get("path", "")
    body = req.get("body", "")
    if any(ua.lower().startswith(s.lower()) for s in UA_BLOCK):
        hits.add("ua-block")
    if any(s.lower() in ua.lower() for s in UA_BLOCK_CONTAINS):
        hits.add("ua-block")
    if any(s.lower() in ua.lower() for s in UA_LOG):
        hits.add("ua-log")
    if PATH_PROBE.search(path):
        hits.add("secret-probe")
    if SQL_MARKER in body or SQL_MARKER in path:
        hits.add("sql-marker")
    return hits


def main() -> int:
    failures = 0
    for f in sorted(FIX.glob("*.json")):
        cases = json.loads(f.read_text())
        for case in cases:
            hits = classify(case["request"])
            expected = set(case.get("expect", []))
            status = "OK" if hits == expected else "FAIL"
            if hits != expected:
                failures += 1
            print(f"{status} {f.name}:{case['name']} -> {sorted(hits) or 'no hits'}")
    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
