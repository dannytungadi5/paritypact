"""The control run: break the guard on purpose and require the harness to notice."""

import unittest

from paritypact import fuzz


class InjectionTests(unittest.TestCase):
    def test_a_one_wei_quota_slip_is_caught(self):
        summary = fuzz.run(
            "spec/cohort-136.yaml", cases=200, seed=3, inject="quota_off_by_one", verbose=False
        )
        self.assertGreater(summary["mismatches"], 0)
        self.assertTrue(any(row["category"] == "quota_exact" and row["mismatches"] for row in summary["by_category"]))

    def test_a_gas_cap_slip_is_caught(self):
        summary = fuzz.run(
            "spec/cohort-136.yaml", cases=200, seed=3, inject="gas_cap_off_by_one", verbose=False
        )
        self.assertGreater(summary["mismatches"], 0)

    def test_a_clean_run_has_no_mismatches(self):
        summary = fuzz.run("spec/cohort-136.yaml", cases=200, seed=3, verbose=False)
        self.assertEqual(summary["mismatches"], 0)


if __name__ == "__main__":
    unittest.main()
