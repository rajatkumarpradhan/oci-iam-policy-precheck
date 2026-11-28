"""Command line: python -m policy_sim run-all POLICY_JSON REQUESTS_JSON"""
import sys

from .engine import audit
from .model import ModelError, load_policy, load_requests

USAGE = "usage: python -m policy_sim run-all POLICY_JSON REQUESTS_JSON"


def run_all(policy_path, requests_path, out=None):
    out = out or sys.stdout
    policy = load_policy(policy_path)
    requests = load_requests(requests_path)
    findings = audit(policy, requests)
    out.write("IAM policy simulation - %d statement(s), %d request(s)\n"
              % (len(policy["statements"]), len(requests)))
    for f in findings:
        out.write(f.line() + "\n")
    hard = sum(1 for f in findings if f.severity in ("CRITICAL", "HIGH"))
    if hard:
        out.write("RESULT: simulation failed - %d CRITICAL/HIGH / %d total "
                  "finding(s) (exit code 2)\n" % (hard, len(findings)))
        return 2
    out.write("RESULT: policy matches expectations (exit code 0)\n")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 3 or argv[0] != "run-all":
        print(USAGE, file=sys.stderr)
        return 3
    try:
        return run_all(argv[1], argv[2])
    except ModelError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 3
