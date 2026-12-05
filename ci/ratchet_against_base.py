"""CI ratchet: compare this tree's rubric against the BASE branch's baseline.

    python ci/ratchet_against_base.py BASE_CAPABILITY_JSON

Comparing against the pull request's own capability.json lets a PR weaken
the rubric and rewrite the baseline in the same diff, and the gate passes.
So the comparison baseline is the base branch's file, fetched by the
workflow, never the PR's.

When the base file is an older schema (a deliberate format change in this
PR), it cannot be loaded as a baseline. Then the PR's new-format
capability.json must be no weaker than the base's on every field both
formats share (covered classes, checkpoints, separations, policy), and the
current rubric is ratcheted against the PR's file. Either way, exit 0 only
when nothing regressed.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

PACK = "packs.flight_v1:FLIGHT_V1"
RUBRIC = "examples.flight_rubric:written_v2"
TOL = 0.1


def shared_regressions(base: dict, cur: dict) -> list[str]:
    out = []
    for name, c in base.get("classes", {}).items():
        now = cur["classes"].get(name)
        if c.get("covered") and not (now and now["covered"]):
            out.append(f"class {name} was covered on the base branch and is not now")
        if now and now["best_separation"] < c.get("best_separation", 0) - TOL:
            out.append(f"class {name} best separation dropped")
    for cid, c in base.get("checkpoints", {}).items():
        now = cur["checkpoints"].get(cid)
        if now is None:
            out.append(f"checkpoint {cid} is gone from the baseline")
        elif now["separation"] < c.get("separation", 0) - TOL:
            out.append(f"checkpoint {cid} separation dropped")
    if base.get("policy") != cur["policy"]:
        out.append("policy differs from the base branch's")
    if base.get("rubric_id") != cur["rubric_id"]:
        out.append("rubric id differs from the base branch's")
    return out


def main(argv: list[str]) -> int:
    from deadcheck.ratchet import SCHEMA, load
    sys.stdout.reconfigure(line_buffering=True)   # keep order with subprocess output
    if len(argv) != 1:
        print("usage: ratchet_against_base.py BASE_CAPABILITY_JSON", file=sys.stderr)
        return 2
    base_path = pathlib.Path(argv[0])
    base = json.loads(base_path.read_text())
    if base.get("schema") == SCHEMA:
        print(f"ratchet against the base branch's baseline ({base_path})")
        return subprocess.run(["deadcheck", "ratchet", "--pack", PACK,
                               "--rubric", RUBRIC, "--baseline",
                               str(base_path)]).returncode
    print(f"NOTICE: the base baseline is schema {base.get('schema')!r} and this "
          f"tree speaks {SCHEMA}: a format migration. Checking the new "
          "capability.json against the base on every shared field.")
    cur = load("capability.json")
    bad = shared_regressions(base, cur)
    for b in bad:
        print(f"  REGRESSION vs base: {b}")
    if bad:
        return 1
    return subprocess.run(["deadcheck", "ratchet", "--pack", PACK, "--rubric",
                           RUBRIC, "--baseline", "capability.json"]).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
