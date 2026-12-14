#!/usr/bin/env python3
"""
linux-deb-depends.py: let the .deb install on releases from before the 64-bit time_t renames.

jpackage writes Depends from the libraries of the machine that builds, and CI builds on Ubuntu
24.04, where the 2024 time_t transition renamed some packages by adding "t64" (libasound2t64,
libpng16-16t64). Debian 12 and Ubuntu 22.04 only have the old names, so a .deb that names the new
ones cannot be installed there, by hand or from the apt repository.

This rewrites each such dependency as "either name": libasound2t64 | libasound2. Newer releases
take the first, older ones the second. A version constraint is carried to both. A dependency that
already offers an alternative is left alone, so running this twice changes nothing.

Usage: tools/linux-deb-depends.py <path to DEBIAN/control>     (rewritten in place)
"""

import re
import sys

FIELDS = ("Depends", "Pre-Depends", "Recommends")
TERM = re.compile(r"^(?P<name>[a-z0-9][a-z0-9.+-]*?)t64(?P<rest>(?::[a-z0-9-]+)?(?:\s*\(.*\))?)$")


def either_name(term):
    stripped = term.strip()
    if "|" in stripped:
        return term
    match = TERM.match(stripped)
    if not match:
        return term
    lead = term[: len(term) - len(term.lstrip())]
    return f"{lead}{stripped} | {match.group('name')}{match.group('rest')}"


def rewrite(control):
    out = []
    changed = []
    for line in control.split("\n"):
        field, colon, value = line.partition(":")
        if colon and field in FIELDS:
            terms = value.split(",")
            new_terms = [either_name(term) for term in terms]
            changed += [new.strip() for old, new in zip(terms, new_terms) if old != new]
            line = field + colon + ",".join(new_terms)
        out.append(line)
    return "\n".join(out), changed


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip())
    path = sys.argv[1]
    with open(path, encoding="utf-8") as f:
        control = f.read()
    rewritten, changed = rewrite(control)
    if rewritten != control:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(rewritten)
    for term in changed:
        print(f"either name: {term}")
    if not changed:
        print("no t64 dependency to rewrite")


if __name__ == "__main__":
    main()
