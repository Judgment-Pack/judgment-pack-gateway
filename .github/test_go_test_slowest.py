"""go_test_slowest.py on a small `go test -v` log. Run from the repository root:
python3 .github/test_go_test_slowest.py"""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import go_test_slowest as g

LOG = """=== RUN   TestA
--- PASS: TestA (1.50s)
=== RUN   TestB
=== RUN   TestB/one
    --- PASS: TestB/one (9.00s)
--- PASS: TestB (9.10s)
2026-12-28T14:45:00.7440992Z --- FAIL: TestC (3.25s)
--- SKIP: TestD (0.00s)
    --- SKIP: TestD/inner (0.00s)
ok  	gateway	14.000s
""".splitlines(True)


class Slowest(unittest.TestCase):
    def test_orders_top_level_tests_only(self):
        rows, total = g.slowest(LOG, 20)
        self.assertEqual([r[1] for r in rows], ['TestB', 'TestC', 'TestA', 'TestD'])
        self.assertEqual(rows[1], (3.25, 'TestC', 'FAIL'))
        self.assertAlmostEqual(total, 13.85)

    def test_top_cuts(self):
        rows, _ = g.slowest(LOG, 2)
        self.assertEqual([r[1] for r in rows], ['TestB', 'TestC'])

    def test_table(self):
        rows, total = g.slowest(LOG, 1)
        text = g.table(rows, total, 'T')
        self.assertIn('| 9.10 | `TestB` | PASS |', text)
        self.assertNotIn('TestC', text)

    def test_empty_log(self):
        self.assertEqual(g.slowest([], 20), ([], 0))


if __name__ == '__main__':
    unittest.main()
