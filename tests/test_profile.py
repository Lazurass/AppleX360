import json
import os
import tempfile
import unittest

from x360.pipeline import StageNotBuilt, load_profile

ROOT = os.path.join(os.path.dirname(__file__), "..")


class ProfileTests(unittest.TestCase):
    def test_deadpool_profile_and_hints(self):
        p = load_profile(os.path.join(ROOT, "profiles/deadpool-usa.json"))
        self.assertEqual(p["furthest_stage"], "lift")
        self.assertEqual(p["_hint_count"], 0)
        self.assertEqual(
            p["_hints"]["unresolved_counts_last_run"]["stubs_total"], 782)

    def test_bad_stage_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.json")
            json.dump({"furthest_stage": "playable-ish"}, open(path, "w"))
            with self.assertRaises(StageNotBuilt):
                load_profile(path)

    def test_hint_cap_divergence_guard(self):
        with tempfile.TemporaryDirectory() as d:
            json.dump({"caps": {"max_hints": 1},
                       "entry_points": [{"address": "0x82000000"},
                                        {"address": "0x82000004"}]},
                      open(os.path.join(d, "p.hints.json"), "w"))
            path = os.path.join(d, "p.json")
            json.dump({"furthest_stage": "lift",
                       "hints_file": "profiles/p.hints.json"},
                      open(path, "w"))
            with self.assertRaises(StageNotBuilt):
                load_profile(path)


if __name__ == "__main__":
    unittest.main()
