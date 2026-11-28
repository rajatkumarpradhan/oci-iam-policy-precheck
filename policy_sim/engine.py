"""Evaluate policy statements against requests (all inputs simulated).

Verb hierarchy: inspect < read < use < manage. A statement granting a higher
verb also grants every lower verb. 'all-resources' matches any resource type.
Compartment scope includes the full subtree of the statement's compartment.
Where-conditions support one form: target.attr = 'value' (single equality).
"""

VERB_RANK = {"inspect": 0, "read": 1, "use": 2, "manage": 3}


def in_subtree(compartment, scope, tree):
    """True if compartment is scope itself or descends from it."""
    current = compartment
    while current is not None:
        if current == scope:
            return True
        current = tree.get(current)
    return False


def _where_ok(where, attrs):
    if not where:
        return True
    if "=" not in where:
        return False  # unsupported form never matches; fail closed
    left, right = where.split("=", 1)
    left = left.strip()
    right = right.strip().strip("'").strip('"')
    if not left.startswith("target."):
        return False
    key = left[len("target."):]
    return str(attrs.get(key)) == right


def allowed(statement, request, tree):
    if request["user_groups"] and statement["group"] not in request["user_groups"]:
        return False
    if not request["user_groups"]:
        return False  # a request with no groups matches nothing
    if VERB_RANK.get(request["verb"], -1) < 0:
        return False
    if VERB_RANK[statement["verb"]] < VERB_RANK[request["verb"]]:
        return False
    if statement["resource"] not in ("all-resources", request["resource"]):
        return False
    if not in_subtree(request["compartment"], statement["compartment"], tree):
        return False
    return _where_ok(statement["where"], request["attrs"])


def decide(request, statements, tree):
    """A request is allowed when any statement grants it (union semantics)."""
    return any(allowed(s, request, tree) for s in statements)


class Finding:
    def __init__(self, rule, severity, message):
        self.rule = rule
        self.severity = severity
        self.message = message

    def line(self):
        return "[%-8s] %s %s" % (self.severity, self.rule, self.message)


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def audit(policy, requests):
    """Compare simulated decisions with expectations; flag mismatches and risk."""
    statements = policy["statements"]
    tree = policy["compartments"]
    findings = []

    for i, req in enumerate(requests):
        got = decide(req, statements, tree)
        want = req["expect"]
        label = "request %d (%s %s in %s)" % (
            i, req["verb"], req["resource"], req["compartment"])
        if want == "allow" and not got:
            findings.append(Finding("SIM001", "CRITICAL",
                "%s must be allowed but no statement grants it; "
                "the team is locked out" % label))
        elif want == "deny" and got:
            grant = next(s for s in statements
                         if allowed(s, req, tree))
            findings.append(Finding("SIM002", "HIGH",
                "%s must be denied but group '%s' has a granting statement; "
                "access is wider than intended" % (label, grant["group"])))

    manage_all = [s for s in statements
                  if s["verb"] == "manage" and s["resource"] == "all-resources"
                  and not s["where"]]
    for s in manage_all:
        findings.append(Finding("SIM003", "HIGH",
            "group '%s' can manage all-resources in '%s' with no where clause; "
            "this is effectively tenancy admin" % (s["group"], s["compartment"])))

    for s in statements:
        if not any(s["group"] in r["user_groups"] for r in requests):
            findings.append(Finding("SIM004", "LOW",
                "statement for group '%s' is never exercised by the request "
                "log; add a request so the simulator actually covers it"
                % s["group"]))

    order = lambda f: SEV_ORDER.get(f.severity, 9)
    return sorted(findings, key=order)
