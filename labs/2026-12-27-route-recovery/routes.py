"""Offline comparison of one peer's expected and observed advertisements."""
import ipaddress
import json
import re
import sys

def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate key")
    return data

def compare(raw):
    if len(raw) > 65536:
        raise ValueError("size")
    doc = json.loads(raw, object_pairs_hook=unique)
    if type(doc) != dict or set(doc) != {"peer", "expected", "observed", "dependencies"}:
        raise ValueError("schema")
    peer = doc["peer"]
    def label(x):
        return isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,48}", x)
    if not label(peer):
        raise ValueError("peer")
    def prefixes(items):
        if type(items) != list:
            raise ValueError("list")
        for p in items:
            if not isinstance(p, str) or "%" in p or str(ipaddress.ip_network(p)) != p:
                raise ValueError("canonical CIDR required")
        if len(set(items)) != len(items):
            raise ValueError("duplicate")
        return set(items)
    expected, observed = map(prefixes, (doc["expected"], doc["observed"]))
    deps = doc["dependencies"]
    if not expected or type(deps) != dict:
        raise ValueError("inventory")
    missing = expected - observed
    affected = {}
    for service, routes in deps.items():
        if not label(service) or not routes or not prefixes(routes) <= expected:
            raise ValueError("dependency")
        if missing.intersection(routes):
            affected[service] = sorted(missing.intersection(routes))
    return dict(peer=peer, count_equal=len(expected)==len(observed),
                missing=sorted(missing), extra=sorted(observed-expected),
                review=affected, decision="HOLD" if expected != observed else "MATCH")

if __name__ == "__main__":
    try:
        result = compare(sys.stdin.buffer.read(65537))
    except (ValueError, RecursionError, OSError):
        sys.exit("Invalid or oversized snapshot")
    print(json.dumps(result, sort_keys=True))
    sys.exit(2 if result["decision"] == "HOLD" else 0)
