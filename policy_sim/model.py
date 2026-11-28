"""Load and validate a policy document plus a request log (simulated inputs)."""
import json

VERBS = ("inspect", "read", "use", "manage")
RESOURCE_RE = __import__("re").compile(r"^[a-z][a-z0-9-]{1,63}$")


class ModelError(ValueError):
    pass


def _statement(raw, idx):
    if not isinstance(raw, dict):
        raise ModelError("statement %d is not an object" % idx)
    for field in ("group", "verb", "resource", "compartment"):
        if not isinstance(raw.get(field), str) or not raw[field].strip():
            raise ModelError("statement %d missing field %r" % (idx, field))
    if raw["verb"] not in VERBS:
        raise ModelError("statement %d has unknown verb %r" % (idx, raw["verb"]))
    if not RESOURCE_RE.match(raw["resource"]) and raw["resource"] != "all-resources":
        raise ModelError("statement %d has bad resource %r" % (idx, raw["resource"]))
    where = raw.get("where")
    if where is not None and not isinstance(where, str):
        raise ModelError("statement %d where must be a string" % idx)
    return {
        "group": raw["group"],
        "verb": raw["verb"],
        "resource": raw["resource"],
        "compartment": raw["compartment"],
        "where": where,
    }


def load_policy(path):
    """Load the policy document: {statements: [...], compartments: {child: parent}}."""
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise ModelError("missing file: %s" % path)
    except json.JSONDecodeError as exc:
        raise ModelError("bad JSON in %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("statements"), list):
        raise ModelError("policy doc needs a 'statements' list")
    compartments = doc.get("compartments", {})
    if not isinstance(compartments, dict):
        raise ModelError("'compartments' must be an object mapping child to parent")
    return {
        "statements": [_statement(s, i) for i, s in enumerate(doc["statements"])],
        "compartments": compartments,
    }


def load_requests(path):
    """Load the synthetic request log: {requests: [{user_groups, verb, resource, compartment, attrs, expect}]}"""
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise ModelError("missing file: %s" % path)
    except json.JSONDecodeError as exc:
        raise ModelError("bad JSON in %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("requests"), list):
        raise ModelError("request log needs a 'requests' list")
    out = []
    for i, r in enumerate(doc["requests"]):
        if not isinstance(r, dict):
            raise ModelError("request %d is not an object" % i)
        for field in ("user_groups", "verb", "resource", "compartment"):
            if field not in r:
                raise ModelError("request %d missing field %r" % (i, field))
        if not isinstance(r["user_groups"], list):
            raise ModelError("request %d user_groups must be a list" % i)
        expect = r.get("expect")
        if expect is not None and expect not in ("allow", "deny"):
            raise ModelError("request %d expect must be 'allow' or 'deny'" % i)
        out.append({
            "user_groups": list(r["user_groups"]),
            "verb": r["verb"],
            "resource": r["resource"],
            "compartment": r["compartment"],
            "attrs": r.get("attrs", {}),
            "expect": expect,
        })
    return out
