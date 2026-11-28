# oci-iam-policy-precheck

**Category: custom portfolio tool.** This is the portfolio half of the daily
pair. It is not wired to built-in OCI services; it is a standalone offline
tool.

## Problem it solves

Before an IAM policy change lands in a tenancy, teams want to know: will the
people who must keep working still be allowed, and will the people who must
stay out actually be denied? Getting this wrong either locks a team out or
quietly widens access. This tool simulates OCI-style policy statements against
a recorded request log, offline, and fails the gate on any mismatch.

## What it checks

- **SIM001 (CRITICAL)** - a request marked `expect: allow` is denied by the
  policy (a lockout).
- **SIM002 (HIGH)** - a request marked `expect: deny` is granted; the finding
  names the group whose statement grants it.
- **SIM003 (HIGH)** - a statement grants `manage all-resources` with no
  `where` clause (effectively tenancy admin).
- **SIM004 (LOW)** - a group in the policy is never exercised by the request
  log, so the simulator has no coverage for it.

## Evaluation semantics

- Verb hierarchy: `inspect < read < use < manage`; a higher grant includes
  every lower verb.
- `all-resources` matches any resource type.
- Compartment scope covers the statement's compartment and its whole subtree
  (`compartments` maps child to parent).
- `where` supports one form: `target.<attr> = 'value'` (single equality).
  Unsupported forms fail closed (never match).
- Union semantics: one granting statement allows the request.
- A request with no groups is denied.

## Honest limits

- All inputs are **simulated JSON files**. Nothing calls a live OCI tenancy,
  and the evaluation mirrors OCI IAM concepts but is not Oracle's real
  evaluator.
- The `where` support is a small subset of OCI's condition syntax (one
  equality only).

## Layout

```
policy_sim/   model.py (loading/validation) engine.py (evaluation) cli.py
examples/     policy/requests pairs: messy (gate fails) and clean (gate passes)
tests/        25 unit tests (model, engine, cli)
```

## Run

```
python -m policy_sim run-all examples/policy_messy.json examples/requests_messy.json
# 2 findings, exit 2
python -m policy_sim run-all examples/policy_clean.json examples/requests_clean.json
# clean, exit 0
```

Exit codes: 0 = policy matches expectations; 2 = CRITICAL/HIGH finding;
3 = usage or input error.

## Test

```
python -m unittest discover -s tests
# Ran 25 tests - OK
```

CI runs the same commands on Python 3.10-3.12 and replays both demo gates.
