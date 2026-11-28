import unittest

from policy_sim.engine import audit, decide, in_subtree
from policy_sim.model import load_policy, load_requests


class TestSubtree(unittest.TestCase):
    TREE = {"prod": "root", "prod-db": "prod", "dev": "root"}

    def test_self_in_scope(self):
        self.assertTrue(in_subtree("prod", "prod", self.TREE))

    def test_child_in_scope(self):
        self.assertTrue(in_subtree("prod-db", "root", self.TREE))

    def test_sibling_out_of_scope(self):
        self.assertFalse(in_subtree("dev", "prod", self.TREE))

    def test_unknown_compartment_out(self):
        self.assertFalse(in_subtree("ghost", "root", self.TREE))


class TestVerbHierarchy(unittest.TestCase):
    TREE = {"prod": "root"}

    def _req(self, verb):
        return {"user_groups": ["g"], "verb": verb, "resource": "objects",
                "compartment": "prod", "attrs": {}, "expect": None}

    def _stmt(self, verb):
        return {"group": "g", "verb": verb, "resource": "objects",
                "compartment": "root", "where": None}

    def test_manage_grants_read(self):
        self.assertTrue(decide(self._req("read"), [self._stmt("manage")],
                               self.TREE))

    def test_read_does_not_grant_manage(self):
        self.assertFalse(decide(self._req("manage"), [self._stmt("read")],
                                self.TREE))

    def test_inspect_is_lowest(self):
        self.assertFalse(decide(self._req("read"), [self._stmt("inspect")],
                                self.TREE))


class TestMessy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = audit(load_policy("examples/policy_messy.json"),
                             load_requests("examples/requests_messy.json"))

    def test_contractor_grant_flagged(self):
        f = [x for x in self.findings if x.rule == "SIM002"]
        self.assertEqual(len(f), 1)
        self.assertIn("contractors", f[0].message)

    def test_admin_scope_flagged(self):
        f = [x for x in self.findings if x.rule == "SIM003"]
        self.assertEqual(len(f), 1)
        self.assertIn("contractors", f[0].message)

    def test_sorted_critical_first(self):
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        keys = [order[f.severity] for f in self.findings]
        self.assertEqual(keys, sorted(keys))

    def test_total_count(self):
        self.assertEqual(len(self.findings), 2)

    def test_no_lockout_in_messy(self):
        self.assertFalse(any(f.rule == "SIM001" for f in self.findings))


class TestClean(unittest.TestCase):
    def test_clean_pair_has_no_findings(self):
        self.assertEqual(audit(load_policy("examples/policy_clean.json"),
                               load_requests("examples/requests_clean.json")),
                         [])


class TestWhere(unittest.TestCase):
    def test_where_equality_enforced(self):
        policy = load_policy("examples/policy_clean.json")
        req = {"user_groups": ["auditors"], "verb": "read",
               "resource": "objects", "compartment": "prod",
               "attrs": {"tag": "internal"}, "expect": "deny"}
        self.assertFalse(decide(req, policy["statements"],
                                policy["compartments"]))


if __name__ == "__main__":
    unittest.main()
