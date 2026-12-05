"""The command every certificate's replay block names.

    python -I -m deadcheck.recompute <certificate-dir>
    deadcheck recompute <certificate-dir> [<certificate-dir> ...]

Run it from OUTSIDE the bundle with a deadcheck you installed yourself. `-I`
keeps the current directory and PYTHON* variables off the import path, so a
module shipped inside a bundle can never be imported by the check of that
bundle.

**WHAT THIS PROVES, and the limit is the point.** It does NOT re-run the
rubric: predicates are code and are not in the bundle, so no bundle can be
replayed into a fresh score. What it does (deadcheck.bundle) is re-derive
every derived field from the raw counts the bundle recorded and its recorded
policy, re-hash every evidence file, and rebuild the certificate page, the
projections and the manifest from assay.json, requiring byte equality.

So a bundle that passes here is internally consistent, not independently
reproduced: THE RAW COUNTS ARE THE ISSUER'S WORD. Counts that were invented
but agree with each other pass here. `deadcheck replay`, run from your own
checkout at the stamped commit, re-runs the rubric and re-earns them. Saying more than that would be the overclaim this package exists
to catch, and the certificate's `replay.expected` says the same thing.

Exit 0 consistent, 1 inconsistent or rejected, 2 nothing to check (no
arguments, a path that is not a directory, or a directory with no assay.json).
"""

from __future__ import annotations

import pathlib
import sys

from .bundle import check_bundle, recompute  # noqa: F401  (recompute re-exported)
from .textsafe import plain


def check(target: pathlib.Path) -> tuple[int, str]:
    """Verify one certificate directory (or the assay.json inside one)."""
    target = pathlib.Path(target)
    d = target.parent if target.name == "assay.json" and not target.is_dir() else target
    # every name printed below is attacker-chosen: escaped to one plain line
    shown = plain(str(d))
    if not d.exists():
        return 2, f"no such bundle: {shown}"
    if not d.is_dir():
        return 2, f"{shown} is not a certificate directory"
    if not (d / "assay.json").exists() and not (d / "assay.json").is_symlink():
        return 2, f"no assay.json in {shown}: not a certificate bundle"
    name = plain(d.resolve().name or str(d.resolve()))
    aj, _man, bad = check_bundle(d)
    if not bad:
        n = len(aj["classes"])
        return 0, (f"consistent: {n}/{n} classes recomputed identical\n"
                   "  derived values follow from the recorded counts and the "
                   "evidence re-hashes.\n  This is internal consistency, not an "
                   "independent re-run: the raw counts are the issuer's word "
                   "until\n  `deadcheck replay` re-earns them from a checkout "
                   "at the stamped commit.")
    if any("zero defect classes" in b for b in bad):
        head = (f"EMPTY: {name} records zero defect classes. Nothing was "
                "measured, so nothing can be consistent.")
    else:
        head = (f"INCONSISTENT: {len(bad)} discrepanc"
                f"{'y' if len(bad) == 1 else 'ies'} in {name}")
    lines = [head] + [f"  {plain(b, 400)}" for b in bad]
    lines.append("  this bundle does not follow from its own recorded counts")
    return 1, "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("deadcheck: usage: python -I -m deadcheck.recompute "
              "<certificate-dir> [...]", file=sys.stderr)
        return 2
    worst = 0
    for a in args:
        try:
            code, report = check(pathlib.Path(a))
        except Exception as exc:                      # noqa: BLE001
            # `python -I -m deadcheck.recompute` does not go through the CLI's
            # handler. A crash here is the tool failing (2), never a "1" that
            # a CI step would read as a correctly rejected bundle.
            code, report = 2, f"could not check {plain(str(a))}: {type(exc).__name__}: {plain(str(exc))}"
        # a refusal (2) is not a result: stderr, prefixed like every refusal
        if code == 2:
            print(f"deadcheck: {report}", file=sys.stderr)
        else:
            print(report)
        worst = max(worst, code)
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
