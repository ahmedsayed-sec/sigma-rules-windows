#!/usr/bin/env python3
"""Check every Sigma rule in this folder for the required structure.

Needs PyYAML (pip install pyyaml). This is a lightweight sanity check, not a
replacement for sigma-cli (`sigma check`), which validates against the spec.
"""
import glob
import re
import sys
import uuid

import yaml

REQUIRED = ["title", "id", "status", "description", "logsource", "detection", "level"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}


def check(path):
    errors = []
    with open(path, encoding="utf-8") as fh:
        rule = yaml.safe_load(fh)
    for key in REQUIRED:
        if key not in rule:
            errors.append(f"missing '{key}'")
    try:
        uuid.UUID(str(rule.get("id")))
    except ValueError:
        errors.append("id is not a UUID")
    if rule.get("level") not in LEVELS:
        errors.append(f"bad level {rule.get('level')!r}")
    if rule.get("status") not in STATUSES:
        errors.append(f"bad status {rule.get('status')!r}")
    det = rule.get("detection", {})
    cond = det.get("condition")
    if not cond:
        errors.append("detection has no condition")
    else:
        names = {k for k in det if k != "condition"}
        used = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cond)) - {"and", "or", "not", "of", "them", "all", "1"}
        missing = {u for u in used if u not in names}
        if missing:
            errors.append(f"condition refers to undefined selections: {sorted(missing)}")
    for tag in rule.get("tags", []):
        if not re.fullmatch(r"attack\.[a-z0-9_.]+", tag):
            errors.append(f"odd tag {tag!r}")
    return errors


def main():
    bad = 0
    files = sorted(glob.glob("*.yml"))
    for f in files:
        errs = check(f)
        print(("FAIL " if errs else "ok   ") + f + ("  " + "; ".join(errs) if errs else ""))
        bad += bool(errs)
    print(f"{len(files) - bad}/{len(files)} rules passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
