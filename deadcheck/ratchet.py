"""The ratchet: a rubric may not quietly lose the ability to catch something.

Snapshot a rubric's measured capability, commit the snapshot, and compare every
later edit against it. Losing a defect class turns the build red and names what
stopped being detected.

The hard part is not the diff. It is that the obvious ratchet is trivial to
satisfy dishonestly, in the ways this module refuses to be fooled by:

  1. DELETE, RELABEL OR REWRITE THE SPECIMEN THAT CATCHES YOU. Coverage rises,
     the residual shrinks, and the rubric got worse. The baseline therefore
     records every specimen's defect labels AND a sha256 of its transcript.
     A specimen that disappeared, changed label or changed text is a
     regression in its own right, named in the report.

  2. ADD A DEFECT CLASS. Coverage legitimately falls, because the material got
     harder. Scoring that as a regression teaches people to stop adding
     material, which is the exact opposite of what this is for. New specimens
     and new classes are surfaced and are NOT regressions.

  3. EDIT THE BASELINE. A baseline is checked before it is used: exact keys,
     exact types, a material fingerprint that follows from its own specimen
     map, a coverage that follows from its own class flags. A policy that
     differs from the current run's is a regression, not a warning, because
     covered flags recorded under one policy say nothing under another.

  4. NO BASELINE AT ALL. A ratchet with nothing to compare against must not
     report green. `load` raises, and `compare` needs what `load` returns.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path

from .assay import Assay
from .model import (AssayError, SpecimenSet, fingerprint_rows,
                    material_fingerprint, specimen_digest)

SCHEMA = 2
_KEYS = {"schema", "rubric_id", "specimen_set_id", "material", "specimens",
         "policy", "coverage", "classes", "checkpoints"}


def _r(x: float) -> float:
    """Round before storing. Float noise across runs is not a regression, and a
    ratchet that fires on it gets switched off within a week."""
    return round(x, 4)


def capability(assay: Assay, specimens: SpecimenSet) -> dict:
    """A serializable snapshot of what a rubric could measurably do."""
    return {
        "schema": SCHEMA,
        "rubric_id": assay.rubric_id,
        "specimen_set_id": assay.specimen_set_id,
        "material": material_fingerprint(specimens),
        "specimens": {s.id: {"defects": sorted(s.defects),
                             "sha256": specimen_digest(s)}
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


def save(cap: dict, path: str | Path) -> None:
    validate(cap, str(path))
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cap, indent=1, sort_keys=True) + "\n")


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def validate(cap, where: str = "baseline") -> dict:
    """Refuse a baseline that is not exactly what `capability` writes."""
    def bad(msg: str):
        raise AssayError(f"baseline {where}: {msg}. Regenerate it with "
                         "`deadcheck ratchet --write` and review the diff.")

    if not isinstance(cap, dict):
        bad(f"is a {type(cap).__name__}, not an object")
    if cap.get("schema") != SCHEMA:
        raise AssayError(
            f"baseline {where} is schema {cap.get('schema')!r}, this build "
            f"speaks {SCHEMA}. Regenerate it deliberately rather than letting "
            "a version skew read as a clean comparison.")
    if set(cap) != _KEYS:
        extra, missing = sorted(set(cap) - _KEYS), sorted(_KEYS - set(cap))
        bad(f"keys differ from a written baseline (unexpected {extra}, "
            f"missing {missing})")
    for k in ("rubric_id", "specimen_set_id", "material"):
        if not isinstance(cap[k], str) or not cap[k]:
            bad(f"{k} must be a non-empty string")
    specs = cap["specimens"]
    if not isinstance(specs, dict) or not specs:
        bad("specimens must be a non-empty object")
    rows = []
    for sid, v in specs.items():
        if (not isinstance(v, dict) or set(v) != {"defects", "sha256"}
                or not isinstance(v["defects"], list)
                or not all(isinstance(d, str) for d in v["defects"])
                or not isinstance(v["sha256"], str) or len(v["sha256"]) != 64):
            bad(f"specimen {sid!r} must be {{defects: [str], sha256: hex}}")
        rows.append((sid, tuple(sorted(v["defects"])), v["sha256"]))
    if fingerprint_rows(rows) != cap["material"]:
        bad("material fingerprint does not follow from its own specimen map")
    pol = cap["policy"]
    if (not isinstance(pol, dict)
            or set(pol) != {"min_separation", "max_false_alarm_rate"}
            or not all(_num(v) for v in pol.values())):
        bad("policy must be {min_separation, max_false_alarm_rate} numbers")
    classes = cap["classes"]
    if not isinstance(classes, dict) or not classes:
        bad("classes must be a non-empty object")
    for name, c in classes.items():
        if (not isinstance(c, dict) or set(c) != {"covered", "best_separation"}
                or not isinstance(c["covered"], bool)
                or not _num(c["best_separation"])):
            bad(f"class {name!r} must be {{covered: bool, best_separation: number}}")
    present = {d for v in specs.values() for d in v["defects"]}
    if set(classes) != present:
        bad("classes are not exactly the defect classes in its specimen map")
    cps = cap["checkpoints"]
    if not isinstance(cps, dict):
        bad("checkpoints must be an object")
    for cid, c in cps.items():
        if (not isinstance(c, dict) or set(c) != {"separation", "untested"}
                or not isinstance(c["untested"], bool) or not _num(c["separation"])):
            bad(f"checkpoint {cid!r} must be {{separation: number, untested: bool}}")
    if not _num(cap["coverage"]):
        bad("coverage must be a number")
    want = _r(sum(c["covered"] for c in classes.values()) / len(classes))
    if abs(want - cap["coverage"]) > 1e-9:
        bad(f"coverage {cap['coverage']} does not follow from its class flags ({want})")
    return cap


def load(path: str | Path) -> dict:
    p = Path(path)
    if not p.exists():
        raise AssayError(
            f"no baseline at {p}. A ratchet with nothing to compare against "
            "cannot pass; write one with `save(capability(...))` and commit it.")
    if not p.is_file():
        raise AssayError(f"baseline {p} is not a regular file")
    try:
        cap = json.loads(p.read_text())
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise AssayError(f"baseline {p} is not readable JSON: {exc}") from exc
    return validate(cap, str(p))


@dataclass(frozen=True)
class RatchetReport:
    rubric_id: str
    lost_classes: tuple[str, ...]          # covered before, not now: REGRESSION
    gained_classes: tuple[str, ...]
    new_decoration: tuple[str, ...]        # separated before, not now: REGRESSION
    separation_drops: tuple[tuple[str, float, float], ...]
    removed_specimens: tuple[str, ...]     # material deleted: REGRESSION
    new_classes: tuple[str, ...]           # material got harder: not a regression
    added_specimens: tuple[str, ...]
    material_changed: bool
    coverage_before: float
    coverage_after: float
    policy_changed: bool                   # REGRESSION
    relabelled_specimens: tuple[str, ...] = ()   # REGRESSION
    rewritten_specimens: tuple[str, ...] = ()    # REGRESSION
    set_id_changed: bool = False                 # REGRESSION
    vanished_checkpoints: tuple[str, ...] = ()   # REGRESSION unless retired
    retired: tuple[tuple[str, str], ...] = ()    # (checkpoint, reason), said aloud
    class_drops: tuple[tuple[str, float, float], ...] = ()   # REGRESSION

    @property
    def regressions(self) -> tuple[str, ...]:
        out = [f"lost detection of {c}" for c in self.lost_classes]
        out += [f"{c} became decoration" for c in self.new_decoration]
        out += [f"{c} separation {b:+.2f} -> {a:+.2f}"
                for c, b, a in self.separation_drops]
        out += [f"specimen {s} was removed from the material"
                for s in self.removed_specimens]
        out += [f"specimen {s} changed its defect labels"
                for s in self.relabelled_specimens]
        out += [f"specimen {s} changed its transcript text"
                for s in self.rewritten_specimens]
        if self.policy_changed:
            out.append("the coverage policy differs from the baseline's, so its "
                       "covered flags do not apply; regenerate it on purpose")
        if self.set_id_changed:
            out.append("the specimen set id differs from the baseline's")
        out += [f"checkpoint {c} disappeared (renamed or deleted); retire it "
                "on purpose with a reason if that was intended"
                for c in self.vanished_checkpoints]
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
        for c, why in self.retired:
            lines.append(f"  retired on purpose: {c} ({why})")
        if self.new_classes:
            lines.append("  material got harder, these classes are new and are "
                         "NOT regressions: " + ", ".join(self.new_classes))
        if self.added_specimens:
            lines.append(f"  added specimens: {', '.join(self.added_specimens)}")
        return "\n".join(lines)


def compare(baseline: dict, assay: Assay, specimens: SpecimenSet,
            separation_tolerance: float = 0.1,
            retired: dict[str, str] | None = None) -> RatchetReport:
    """Diff a current assay against a committed baseline.

    `separation_tolerance` is how far a checkpoint's separation may slip before
    it counts as a regression. It exists so that rewording a predicate does not
    fail the build over noise, and it is a named argument rather than a constant
    because loosening it is a decision someone should have to make on purpose.

    A baseline checkpoint that no longer exists is a regression: renaming a
    checkpoint is otherwise a way to drop it without the ratchet noticing.
    `retired` maps checkpoint ids that were removed ON PURPOSE to the reason,
    and the report prints both.
    """
    validate(baseline)
    if baseline["rubric_id"] != assay.rubric_id:
        raise AssayError(
            f"baseline is for rubric {baseline['rubric_id']!r}, this assay is "
            f"{assay.rubric_id!r}. Comparing them would answer a question "
            "nobody asked.")

    b_classes = baseline["classes"]
    b_specs = baseline["specimens"]
    now_specs = {s.id: s for s in specimens.specimens}
    now_classes = {c.defect_class: c for c in assay.classes}
    now_cps = {c.checkpoint_id: c for c in assay.checkpoints}

    lost = tuple(sorted(
        name for name, b in b_classes.items()
        if b["covered"] and name in now_classes and not now_classes[name].covered))
    gained = tuple(sorted(
        name for name, c in now_classes.items()
        if c.covered and not b_classes.get(name, {}).get("covered", False)))
    new_classes = tuple(sorted(set(now_classes) - set(b_classes)))

    retired = dict(retired or {})
    for cid, why in retired.items():
        if not isinstance(why, str) or not why.strip():
            raise AssayError(f"retiring {cid!r} needs a reason")
        if cid not in baseline["checkpoints"]:
            raise AssayError(f"cannot retire {cid!r}: the baseline has no such checkpoint")
        if cid in now_cps:
            raise AssayError(f"cannot retire {cid!r}: it is still in the rubric")
    vanished = tuple(sorted(cid for cid in baseline["checkpoints"]
                            if cid not in now_cps and cid not in retired))
    class_drops = tuple(sorted(
        (name, b["best_separation"], _r(now_classes[name].best_separation))
        for name, b in b_classes.items()
        if name in now_classes and
        _r(now_classes[name].best_separation) < b["best_separation"] - separation_tolerance))

    drops, decoration = [], []
    for cid, b in baseline["checkpoints"].items():
        cur = now_cps.get(cid)
        if cur is None or cur.untested or b.get("untested"):
            continue
        before, after = b["separation"], _r(cur.separation)
        if before > 0 and after <= 0:
            decoration.append(cid)
        elif after < before - separation_tolerance:
            drops.append((cid, before, after))

    removed = tuple(sorted(set(b_specs) - set(now_specs)))
    added = tuple(sorted(set(now_specs) - set(b_specs)))
    kept = sorted(set(b_specs) & set(now_specs))
    relabelled = tuple(s for s in kept
                       if sorted(now_specs[s].defects) != sorted(b_specs[s]["defects"]))
    rewritten = tuple(s for s in kept
                      if specimen_digest(now_specs[s]) != b_specs[s]["sha256"])
    b_pol = baseline["policy"]

    return RatchetReport(
        rubric_id=assay.rubric_id,
        lost_classes=lost,
        gained_classes=gained,
        new_decoration=tuple(sorted(decoration)),
        separation_drops=tuple(sorted(drops)),
        removed_specimens=removed,
        new_classes=new_classes,
        added_specimens=added,
        material_changed=material_fingerprint(specimens) != baseline["material"],
        coverage_before=baseline["coverage"],
        coverage_after=_r(assay.coverage),
        policy_changed=(b_pol["min_separation"] != assay.policy.min_separation
                        or b_pol["max_false_alarm_rate"]
                        != assay.policy.max_false_alarm_rate),
        relabelled_specimens=relabelled,
        rewritten_specimens=rewritten,
        set_id_changed=baseline["specimen_set_id"] != assay.specimen_set_id,
        vanished_checkpoints=vanished,
        retired=tuple(sorted(retired.items())),
        class_drops=class_drops,
    )


__all__ = ["RatchetReport", "SCHEMA", "capability", "compare", "load",
           "material_fingerprint", "save", "validate"]
