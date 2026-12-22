"""Assess only self-created loopback TCP endpoints against an exposure policy."""
from contextlib import ExitStack, contextmanager
import errno
import json
import socket

HOST = "127.0.0.1"
POLICY = {"approved-service": "open", "admin-service": "closed", "legacy-service": "closed"}


@contextmanager
def fixture(remediated):
    """Reserve ephemeral ports; only the approved service listens after remediation."""
    with ExitStack() as stack:
        ports = {}
        for name in POLICY:
            server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            server.bind((HOST, 0))
            if name == "approved-service" or (name == "admin-service" and not remediated):
                server.listen(8)
            ports[name] = server.getsockname()[1]
        yield ports


def observe(port):
    """A single bounded TCP connection attempt to an owned fixture endpoint."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            result = client.connect_ex((HOST, port))
        if result == 0:
            return "open"
        if result == errno.ECONNREFUSED:
            return "closed"
        return "unknown"
    except OSError:
        return "unknown"


def evaluate(observed):
    if set(observed) != set(POLICY):
        raise ValueError("incomplete or unexpected inventory")
    results = []
    for service, expected in POLICY.items():
        state = observed[service]
        if state not in {"open", "closed", "unknown"}:
            raise ValueError("invalid observed state")
        outcome = "inconclusive" if state == "unknown" else ("pass" if state == expected else "finding")
        results.append({"service": service, "expected": expected, "observed": state,
                        "outcome": outcome})
    return {"services": results,
            "findings": sum(row["outcome"] == "finding" for row in results),
            "inconclusive": sum(row["outcome"] == "inconclusive" for row in results)}


def run():
    reports = {}
    for remediated in (False, True):
        with fixture(remediated) as ports:
            report = evaluate({name: observe(port) for name, port in ports.items()})
        reports["revised" if remediated else "original"] = report
    return {"scope": "three self-created loopback endpoints", **reports}


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
    revised = report["revised"]
    raise SystemExit(2 if revised["inconclusive"] else int(bool(revised["findings"])))
