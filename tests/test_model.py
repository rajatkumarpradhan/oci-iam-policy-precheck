import json
import os
import tempfile
import unittest

from policy_sim.model import ModelError, load_policy, load_requests


def _write(payload):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(payload, fh)
    return path


class TestLoad(unittest.TestCase):
    def test_load_ok(self):
        p = load_policy("examples/policy_messy.json")
        self.assertEqual(len(p["statements"]), 5)
        self.assertEqual(p["compartments"]["prod-db"], "prod")
        r = load_requests("examples/requests_messy.json")
        self.assertEqual(len(r), 6)

    def test_rejects_missing_file(self):
        with self.assertRaises(ModelError):
            load_policy("/no/such.json")

    def test_rejects_bad_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.write(fd, b"{nope")
        os.close(fd)
        with self.assertRaises(ModelError):
            load_policy(path)

    def test_rejects_missing_statements(self):
        with self.assertRaises(ModelError):
            load_policy(_write({"nope": []}))

    def test_rejects_unknown_verb(self):
        with self.assertRaises(ModelError):
            load_policy(_write({"statements": [
                {"group": "g", "verb": "destroy", "resource": "x-y",
                 "compartment": "root"}]}))

    def test_rejects_missing_field(self):
        with self.assertRaises(ModelError):
            load_policy(_write({"statements": [
                {"group": "g", "verb": "read", "compartment": "root"}]}))

    def test_rejects_bad_expect(self):
        with self.assertRaises(ModelError):
            load_requests(_write({"requests": [
                {"user_groups": ["g"], "verb": "read", "resource": "objects",
                 "compartment": "dev", "expect": "maybe"}]}))


if __name__ == "__main__":
    unittest.main()
