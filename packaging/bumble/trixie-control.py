"""Adapt python-bumble's debian/control (sid) to trixie's debhelper 13.

Usage: python3 -I trixie-control.py debian/control
"""
import sys

path = sys.argv[1]
s = open(path, encoding="utf-8").read()
for old, new in [
    ("debhelper-compat (= 14)", "debhelper-compat (= 13)"),
    ("Depends:\n python3-typing-extensions,\n",
     "Depends:\n python3-typing-extensions,\n ${python3:Depends},\n ${misc:Depends},\n"),
]:
    if s.count(old) != 1:
        sys.exit(f"{path}: expected exactly one {old!r}; the Debian packaging changed")
    s = s.replace(old, new)
open(path, "w", encoding="utf-8").write(s)
