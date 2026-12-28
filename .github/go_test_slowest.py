#!/usr/bin/env python3
"""go_test_slowest.py LOG [--top N]: the slowest tests of a `go test -v` log, as a Markdown table.

Reads the `--- PASS|FAIL|SKIP: Name (1.23s)` lines of LOG. Top-level tests only: a subtest's time is
inside its parent's. Prints a table of the N slowest (twenty by default) and the sum of the top-level
times. Standard library only.
"""
import argparse
import re
import sys

RESULT = re.compile(r'^\s*--- (PASS|FAIL|SKIP): (\S+) \(([0-9]+(?:\.[0-9]+)?)s\)\s*$')
STAMP = re.compile(r'^\d{4}-\d\d-\d\dT[0-9:.]+Z ')


def slowest(lines, top=20):
    """(rows, total): rows are (seconds, name, outcome) of the top-level tests, slowest first."""
    seen = []
    for line in lines:
        m = RESULT.match(STAMP.sub('', line.rstrip('\n'), count=1))
        if m and '/' not in m.group(2):
            seen.append((float(m.group(3)), m.group(2), m.group(1)))
    seen.sort(key=lambda r: (-r[0], r[1]))
    return seen[:top], sum(r[0] for r in seen)


def table(rows, total, title):
    out = ['### %s' % title, '', '| seconds | test | outcome |', '| ---: | --- | --- |']
    out += ['| %.2f | `%s` | %s |' % r for r in rows]
    out += ['', 'Top-level tests summed: %.0f s' % total, '']
    return '\n'.join(out)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('log')
    ap.add_argument('--top', type=int, default=20)
    ap.add_argument('--title', default='The slowest tests')
    args = ap.parse_args(argv)
    with open(args.log, encoding='utf-8', errors='replace') as f:
        rows, total = slowest(f, args.top)
    sys.stdout.write(table(rows, total, '%s (%d)' % (args.title, args.top)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
