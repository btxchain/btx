# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""External allocation arithmetic; not a native financial execution test."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
from seicurity_allocation import cumulative_allocation, delta


class ApplicationAllocationTests(unittest.TestCase):
    def test_cumulative_rounding_and_residual(self):
        self.assertEqual(cumulative_allocation(5000).platform_minor_units, 1750)
        self.assertEqual(cumulative_allocation(1).suppliers_minor_units, 1)
        increments = [delta(value - 1, value) for value in range(1, 101)]
        self.assertEqual(sum(value.platform_minor_units for value in increments), 35)
        self.assertEqual(sum(value.suppliers_minor_units for value in increments), 65)

    def test_bad_or_rolled_back_customer_amount_refused(self):
        for value in [True, -1, 0.35, 1 << 63]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                cumulative_allocation(value)
        with self.assertRaises(ValueError):
            delta(100, 99)


if __name__ == "__main__":
    unittest.main()
