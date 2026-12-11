"""The ratchet: a rubric may not quietly lose the ability to catch something.

Snapshot a rubric's measured capability, commit the snapshot, and compare every
later edit against it. Losing a defect class turns the build red and names what
stopped being detected.

The hard part is not the diff. It is that the obvious ratchet is trivial to
satisfy dishonestly, in three ways this module refuses to be fooled by:

  1. DELETE THE SPECIMEN THAT CATCHES YOU. Coverage rises, the residual
     shrinks, and the rubric got worse. The baseline therefore fingerprints the
     MATERIAL, and specimens that disappeared are reported as a finding in
     their own right rather than quietly improving the score. Keeping the id
     and stripping its label is the same move, so a relabeled specimen is a
     regression too, and the baseline's fingerprint must match its own
     specimens block.

  2. ADD A DEFECT CLASS. Coverage legitimately falls, because the material got
     harder. Scoring that as a regression teaches people to stop adding
     material, which is the exact opposite of what this is for. New classes are
     surfaced and are NOT regressions.

  3. NO BASELINE AT ALL. A ratchet with nothing to compare against must not
     report green. `compare` cannot be called without a baseline, and
     `RatchetReport.ok` is never True for a comparison that did not happen.

THE BASELINE IS TRUSTED INPUT. Its covered flags and separations are the
numbers you committed, and nothing in this module can tell an honest
baseline from one edited by hand to be easier to pass. load() refuses a
baseline that contradicts itself (coverage that does not match its covered
flags, a covered class below its own policy, a fingerprint that does not match
its specimens block), and compare() also fails on a class whose best
separation fell, but a hand edit that keeps every number consistent will be
believed. Protect the committed baseline the way you protect the code: review
changes to it, or regenerate it with --write in CI from a trusted commit.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from .assay import Assay
from .model import AssayError, SpecimenSet

SCHEMA = 1


def _r(x: float) -> float:
    """Round before storing. Float noise across runs is not a regression, and a
    ratchet that fires on it gets switched off within a week."""
    return round(x, 4)


def _fingerprint_of(labels: dict[str, list[str]]) -> str:
    lines = [f"{sid}:{','.join(sorted(labels[sid]))}" for sid in sorted(labels)]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def material_fingerprint(specimens: SpecimenSet) -> str:
    """Identity of the MATERIAL: which specimens, carrying which defects.

    Scores computed over different material are not comparable, so this is what
    tells a later run whether it is looking at the same question.
    """
    return _fingerprint_of({s.id: sorted(s.defects) for s in specimens.specimens})


def capability(assay: Assay, specimens: SpecimenSet) -> dict:
    """A serializable snapshot of what a rubric could measurably do."""
    return {
        "schema": SCHEMA,
        "rubric_id": assay.rubric_id,
        "specimen_set_id": assay.specimen_set_id,
        "material": material_fingerprint(specimens),
        "specimens": {s.id: sorted(s.defects)
                      for s in sorted(specimens.specimens, key=lambda s: s.id)},
        "policy": {"min_separation": assay.policy.min_separation,
                   "max_false_alarm_rate": assay.policy.max_false_alarm_rate},
        "coverage": _r(assay.coverage),
        "classes": {c.defect_class: {"covered": c.covered,
                                     "best_separation": _r(c.best_separation)}
                    for c in assay.classes},
        "checkpoints": {c.checkpoint_id: {"separation": _r(c.separation),
                                          "untested": c.untested}
                        for c in assay.checkpoints},
    }


def _finite(x) -> bool:
    """A real, finite number. Never raises: an int too large for a float is
    refused rather than crashing math.isfinite with OverflowError."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    try:
        return math.isfinite(x)
    except OverflowError:
        return False


def save(cap: dict, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cap, indent=1, sort_keys=True) + "\n")


def load(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise AssayError(
            f"no baseline at {p}. A ratchet with nothing to compare against "
            "cannot pass; write one with `save(capability(...))` and commit it.")
    from .recompute import loads as strict_loads
    try:
        text = p.read_text()
    except (OSError, UnicodeDecodeError) as exc:
        # A directory, a permission error or bad bytes: a refusal (exit 2)
        # with a sentence, not a traceback.
        raise AssayError(f"baseline at {p} cannot be read: {exc}") from exc
    try:
        # The strict reader: NaN, overflowing numbers and duplicate keys are
        # refused. A duplicate "checkpoints" key shows a reviewer one block
        # while Python compares against the other.
        cap = strict_loads(text)
    except (ValueError, RecursionError) as exc:
        # A refusal (exit 2), not a traceback that shares exit 1 with
        # "regression" and leaves CI unable to tell the two apart.
        raise AssayError(f"baseline at {p} is not readable JSON: {exc}") from exc
    if not isinstance(cap, dict):
        raise AssayError(f"baseline at {p} is not a JSON object")
    if cap.get("schema") != SCHEMA:
        raise AssayError(
            f"baseline at {p} is schema {cap.get('schema')!r}, this build "
            f"speaks {SCHEMA}. Regenerate it deliberately rather than letting "
            "a version skew read as a clean comparison.")
    # Point 3 again: a baseline with nothing in it is no baseline. Every one of
    # these is compared against, and a missing or empty one makes that part of
    # the comparison not happen while still reading green.
    for key in ("classes", "checkpoints", "specimens"):
        if not isinstance(cap.get(key), dict) or not cap[key]:
            raise AssayError(
                f"baseline at {p} has no {key!r}. A comparison against an empty "
                f"{key} block did not happen, and a ratchet must not report "
                "green for it. Regenerate the baseline with --write.")
    for key in ("rubric_id", "material"):
        if not isinstance(cap.get(key), str):
            raise AssayError(f"baseline at {p} has no {key!r}")
    if not _finite(cap.get("coverage")):
        raise AssayError(f"baseline at {p} has no finite numeric 'coverage'")
    for name, b in cap["classes"].items():
        if not isinstance(b, dict) or not isinstance(b.get("covered"), bool):
            raise AssayError(f"baseline at {p}: class {name!r} has no boolean "
                             "'covered'")
    for cid, b in cap["checkpoints"].items():
        sep = b.get("separation") if isinstance(b, dict) else None
        if not _finite(sep):
            raise AssayError(f"baseline at {p}: checkpoint {cid!r} has no "
                             "finite 'separation'")
    for sid, labels in cap["specimens"].items():
        if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
            raise AssayError(f"baseline at {p}: specimen {sid!r} labels are "
                             "not a list of defect classes")
    # The fingerprint must be the fingerprint OF the specimens it sits beside,
    # or a hand-edited specimens block could hide a deletion or a relabel.
    if _fingerprint_of(cap["specimens"]) != cap["material"]:
        raise AssayError(
            f"baseline at {p}: 'material' does not match its own 'specimens' "
            "block. The baseline was edited by hand; regenerate it with --write.")

    cov = cap["coverage"]
    if not math.isfinite(cov) or cov < 0 or cov > 1:
        raise AssayError(
            f"baseline at {p} has coverage {cov!r}, which is not a finite "
            "value in [0, 1].")

    present = sorted({d for labels in cap["specimens"].values() for d in labels})
    got = sorted(cap["classes"])
    if got != present:
        raise AssayError(
            f"baseline at {p}: classes {got} do not match the defect classes "
            f"in its own specimens {present}. A comparison against a different "
            "set of classes did not happen. Regenerate the baseline with --write.")

    n = len(cap["classes"])
    want_cov = sum(1 for b in cap["classes"].values() if b["covered"]) / n
    if not abs(want_cov - cov) <= 1e-4:
        raise AssayError(
            f"baseline at {p}: coverage {cov} does not match the covered "
            f"fraction {want_cov} of its own classes.")

    any_measured = False
    for cid, b in cap["checkpoints"].items():
        if not isinstance(b, dict):
            raise AssayError(f"baseline at {p}: checkpoint {cid!r} is not an object")
        if not isinstance(b.get("untested"), bool):
            raise AssayError(
                f"baseline at {p}: checkpoint {cid!r} has untested "
                f"{b.get('untested')!r}, not a bool.")
        sep = b["separation"]
        if not (-1.0 - 1e-12 <= float(sep) <= 1.0 + 1e-12):
            raise AssayError(
                f"baseline at {p}: checkpoint {cid!r} has separation {sep!r} "
                "outside [-1, 1].")
        if not b["untested"]:
            any_measured = True
    if not any_measured:
        raise AssayError(
            f"baseline at {p}: every checkpoint is untested, so a comparison "
            "of detection did not happen. Regenerate the baseline with --write.")

    pol = cap.get("policy")
    if not isinstance(pol, dict):
        raise AssayError(f"baseline at {p} has no policy object")
    for key, lo, hi, left, right in (
            ("min_separation", 0.0, 1.0, False, True),
            ("max_false_alarm_rate", 0.0, 1.0, True, False)):
        v = pol.get(key)
        if not _finite(v):
            raise AssayError(f"baseline at {p}: policy.{key} is {v!r}")
        ok = (v > lo if not left else v >= lo) and (v < hi if not right else v <= hi)
        if not ok:
            raise AssayError(
                f"baseline at {p}: policy.{key}={v!r} is out of range")
    # The one cross-check a baseline allows: a covered class must have a best
    # separation that reaches its own policy. The scores themselves are
    # trusted input (see the module docstring); this only catches a covered
    # flag that contradicts the numbers beside it.
    for name, b in cap["classes"].items():
        bs = b.get("best_separation")
        if bs is not None and (not _finite(bs) or not -1.0 - 1e-12 <= bs <= 1.0 + 1e-12):
            raise AssayError(f"baseline at {p}: class {name!r} best_separation is "
                             f"{bs!r}, not a separation in [-1, 1]")
        if b["covered"] and bs is not None and bs < pol["min_separation"] - 1e-4:
            raise AssayError(
                f"baseline at {p}: class {name!r} is covered with best_separation "
                f"{bs}, below its policy min_separation {pol['min_separation']}. "
                "The baseline contradicts itself; regenerate it with --write.")
    return cap


@dataclass(frozen=True)
class RatchetReport:
    rubric_id: str
    lost_classes: tuple[str, ...]          # covered before, not now: REGRESSION
    gained_classes: tuple[str, ...]
    new_decoration: tuple[str, ...]        # separated before, not now: REGRESSION
    separation_drops: tuple[tuple[str, float, float], ...]
    removed_specimens: tuple[str, ...]     # material deleted: FINDING
    new_classes: tuple[str, ...]           # material got harder: not a regression
    added_specimens: tuple[str, ...]
    material_changed: bool
    coverage_before: float
    coverage_after: float
    policy_changed: bool
    # Same specimen id, different labels: REGRESSION. Stripping the label off
    # the specimen that catches you is point 1 with the id kept.
    relabeled_specimens: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = ()
    # In the baseline, not in the rubric now: REGRESSION. A baseline whose ids
    # share nothing with the rubric compared nothing, and must not read green.
    removed_checkpoints: tuple[str, ...] = ()
    # Measured in one run and untested in the other, on the same material:
    # REGRESSION. Either the targets changed or the baseline was edited to
    # skip a checkpoint's comparison; both need a deliberate --write.
    untested_flips: tuple[tuple[str, bool, bool], ...] = ()
    # A class's best separation fell by more than the tolerance: REGRESSION.
    # Catches a weaker class even when the baseline's covered flag and the
    # checkpoint that carried it were edited away together.
    class_drops: tuple[tuple[str, float, float], ...] = ()

    @property
    def regressions(self) -> tuple[str, ...]:
        out = [f"lost detection of {c}" for c in self.lost_classes]
        out += [f"{c} became decoration" for c in self.new_decoration]
        out += [f"{c} separation {b:+.2f} -> {a:+.2f}"
                for c, b, a in self.separation_drops]
        out += [f"specimen {s} was removed from the material"
                for s in self.removed_specimens]
        out += [f"specimen {s} was relabeled {list(b)} -> {list(a)}"
                for s, b, a in self.relabeled_specimens]
        out += [f"checkpoint {c} is in the baseline but not in the rubric"
                for c in self.removed_checkpoints]
        out += [f"checkpoint {c} was {'untested' if b else 'measured'} in the "
                f"baseline and is {'untested' if a else 'measured'} now, so its "
                "separation was not compared"
                for c, b, a in self.untested_flips]
        out += [f"class {c} best separation {b:+.2f} -> {a:+.2f}"
                for c, b, a in self.class_drops]
        return tuple(out)

    @property
    def ok(self) -> bool:
        return not self.regressions

    def summary(self) -> str:
        if self.ok:
            head = f"RATCHET OK · {self.rubric_id}"
        else:
            head = (f"RATCHET FAILED · {self.rubric_id} · "
                    f"{len(self.regressions)} regression"
                    f"{'' if len(self.regressions) == 1 else 's'}")
        lines = [head, f"  coverage {self.coverage_before:.0%} -> "
                       f"{self.coverage_after:.0%}"]
        for r in self.regressions:
            lines.append(f"  REGRESSION: {r}")
        for c in self.gained_classes:
            lines.append(f"  gained: {c}")
        if self.new_classes:
            lines.append("  material got harder, these classes are new and are "
                         "NOT regressions: " + ", ".join(self.new_classes))
        if self.added_specimens:
            lines.append(f"  added specimens: {', '.join(self.added_specimens)}")
        if self.material_changed:
            lines.append("  material changed since the baseline (fingerprint "
                         "differs); every change is listed above")
        if self.policy_changed:
            lines.append("  WARNING: the coverage policy changed, so these two "
                         "numbers answer slightly different questions.")
        return "\n".join(lines)


def compare(baseline: dict, assay: Assay, specimens: SpecimenSet,
            separation_tolerance: float = 0.1) -> RatchetReport:
    """Diff a current assay against a committed baseline.

    `separation_tolerance` is how far a checkpoint's separation may slip before
    it counts as a regression. It exists so that rewording a predicate does not
    fail the build over noise, and it is a named argument rather than a constant
    because loosening it is a decision someone should have to make on purpose.
    """
    if baseline["rubric_id"] != assay.rubric_id:
        raise AssayError(
            f"baseline is for rubric {baseline['rubric_id']!r}, this assay is "
            f"{assay.rubric_id!r}. Comparing them would answer a question "
            "nobody asked.")

    b_classes = baseline["classes"]
    # Required, never defaulted: load() refuses a baseline without it, and an
    # empty default here is exactly how a deletion read as RATCHET OK.
    if "specimens" not in baseline or not isinstance(baseline["specimens"], dict):
        raise AssayError(
            "baseline has no 'specimens' block; a comparison of the material "
            "did not happen.")
    b_specs = baseline["specimens"]
    b_pol_raw = baseline.get("policy")
    if b_pol_raw is not None and not isinstance(b_pol_raw, dict):
        raise AssayError("baseline policy is not an object")
    now_specs = {s.id: sorted(s.defects) for s in specimens.specimens}
    now_classes = {c.defect_class: c for c in assay.classes}
    now_cps = {c.checkpoint_id: c for c in assay.checkpoints}

    # Lost only counts where the class is still IN the material. A class that
    # vanished because its specimens were deleted is caught by removed_specimens
    # instead, which is the honest place for it.
    lost = tuple(sorted(
        name for name, b in b_classes.items()
        if b["covered"] and name in now_classes and not now_classes[name].covered))
    gained = tuple(sorted(
        name for name, c in now_classes.items()
        if c.covered and not b_classes.get(name, {}).get("covered", False)))
    new_classes = tuple(sorted(set(now_classes) - set(b_classes)))

    same_material = material_fingerprint(specimens) == baseline["material"]
    drops, decoration, removed_cps, flips = [], [], [], []
    for cid, b in baseline["checkpoints"].items():
        cur = now_cps.get(cid)
        if cur is None:
            removed_cps.append(cid)
            continue
        # Measured -> untested is a regression on any material: retargeting a
        # checkpoint away plus one added clean specimen used to read OK.
        # Untested -> measured only counts on the same material.
        if bool(b.get("untested")) != cur.untested and (same_material or cur.untested):
            flips.append((cid, bool(b.get("untested")), cur.untested))
        if cur.untested or b.get("untested"):
            continue
        before, after = b["separation"], _r(cur.separation)
        if before > 0 and after <= 0:
            decoration.append(cid)
        elif after < before - separation_tolerance:
            drops.append((cid, before, after))

    class_drops = []
    for name, b in b_classes.items():
        before = b.get("best_separation")
        if name in now_classes and _finite(before):
            after = _r(now_classes[name].best_separation)
            if after < before - separation_tolerance:
                class_drops.append((name, before, after))

    removed = tuple(sorted(set(b_specs) - set(now_specs)))
    added = tuple(sorted(set(now_specs) - set(b_specs)))
    relabeled = tuple(sorted(
        (sid, tuple(sorted(b_specs[sid])), tuple(now_specs[sid]))
        for sid in set(b_specs) & set(now_specs)
        if sorted(b_specs[sid]) != now_specs[sid]))
    b_pol = baseline.get("policy", {})

    return RatchetReport(
        rubric_id=assay.rubric_id,
        lost_classes=lost,
        gained_classes=gained,
        new_decoration=tuple(sorted(decoration)),
        separation_drops=tuple(sorted(drops)),
        removed_specimens=removed,
        new_classes=new_classes,
        added_specimens=added,
        material_changed=not same_material,
        coverage_before=baseline["coverage"],
        coverage_after=_r(assay.coverage),
        policy_changed=(b_pol.get("min_separation") != assay.policy.min_separation
                        or b_pol.get("max_false_alarm_rate")
                        != assay.policy.max_false_alarm_rate),
        relabeled_specimens=relabeled,
        removed_checkpoints=tuple(sorted(removed_cps)),
        untested_flips=tuple(sorted(flips)),
        class_drops=tuple(sorted(class_drops)),
    )


__all__ = ["RatchetReport", "SCHEMA", "capability", "compare", "load",
           "material_fingerprint", "save"]
