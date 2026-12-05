"""Layer 6: the public board.

A registry that lists whatever it is handed is a directory. A registry that can
REFUSE is a rating. So nothing is listed until it has been re-verified here,
from the bundle's own bytes:

  RECOMPUTE   every derived field in assay.json (coverage flags, covering
              checkpoints, floor, calibration label, power) is derived again
              from the raw counts and the recorded policy, and CERTIFICATE.md,
              the projections and vac.json are rebuilt and compared byte for
              byte (deadcheck.bundle). A headline that no longer follows from
              the evidence is rejected, not footnoted.
  RE-HASH     every file in `evidence` is hashed again. A bundle edited after
              issue fails, which is the only reason listing the hashes was
              worth doing.
  FLOOR       a row whose material a naive probe can already reach is marked
              UNCALIBRATED on the board, because a coverage number against it
              cannot be read and quietly listing it would launder that.

The rubric kind (subject or calibration fixture) and the issuer are the
issuer's statements; no count can prove them, and the certificate says so.

**The rejected rows are published with their reasons.** An acceptance rate is
meaningless without them, and a board that shows only what passed is making the
same omission its own tool exists to catch.

No wall clock anywhere, so rebuilding is byte-identical and a diff in the
published index means something actually changed.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass

from .certificate import _recomputed
from .model import AssayError

SCHEMA = 1   # the index.json layout; bundles themselves are certificate.SCHEMA


@dataclass(frozen=True)
class Row:
    rubric_id: str
    specimen_set_id: str
    material_sha: str
    classes: int
    covered: int
    residual: tuple[str, ...]
    floor: float
    difficulty: float
    earned: float | None          # None when the floor is 100%
    evasion_rate: float | None    # None when no attack was run
    decoration: int
    uncalibrated: bool
    underpowered: tuple[str, ...]   # classes whose verdict the sample cannot hold up
    kind: str                       # subject or calibration
    path: str

    @property
    def coverage(self) -> float:
        return self.covered / self.classes if self.classes else 0.0


@dataclass(frozen=True)
class Rejection:
    path: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Registry:
    rows: tuple[Row, ...]
    rejected: tuple[Rejection, ...]

    @property
    def subjects(self) -> tuple[Row, ...]:
        return tuple(r for r in self.rows if r.kind == "subject")

    @property
    def calibration(self) -> tuple[Row, ...]:
        return tuple(r for r in self.rows if r.kind == "calibration")

    @property
    def accepted(self) -> int:
        return len(self.rows)

    @property
    def acceptance_rate(self) -> float | None:
        total = len(self.rows) + len(self.rejected)
        return len(self.rows) / total if total else None


def verify(cert_dir: pathlib.Path) -> tuple[Row | None, tuple[str, ...]]:
    """Re-verify one certificate directory. Returns (row, reasons-it-failed).

    Every check lives in deadcheck.bundle, shared with `recompute`, so the
    board and the replay can never disagree about a bundle. The row is built
    only from values that verification re-derived."""
    from .bundle import check_bundle
    aj, _man, reasons = check_bundle(pathlib.Path(cert_dir))
    if reasons:
        return None, tuple(reasons)
    got = _recomputed(aj)
    cal = aj["calibration"]
    floor = cal["floor"]
    cov = got["covered"] / got["classes"]
    att = aj["attack"]
    return Row(
        rubric_id=aj["rubric_id"],
        specimen_set_id=aj["specimen_set_id"],
        material_sha=aj["material_sha"],
        classes=got["classes"], covered=got["covered"],
        residual=tuple(aj["residual"]),
        floor=floor, difficulty=cal["difficulty"],
        earned=None if floor >= 1 else max(0.0, (cov - floor) / (1 - floor)),
        # A rubric that caught nothing cannot be evaded, and printing its 0%
        # beside a real 0% ranks a blind rubric as unbreakable. None here
        # renders as "n/a", and the reason travels with it below.
        evasion_rate=(None if att is None or not att.get("n_caught")
                      else att["evasion_rate"]),
        decoration=got["decoration"],
        # Either signal marks the row: a nonzero floor, or any class a naive
        # probe reaches. Both were re-derived from the probe rows above.
        uncalibrated=floor > 0 or bool(cal["cheap_classes"]),
        underpowered=tuple(aj["power"]["underpowered"]),
        kind=aj["rubric_kind"],
        path=pathlib.Path(cert_dir).name,
    ), ()


def build(cert_dirs: list[pathlib.Path]) -> Registry:
    """Verify every directory, keep what survives, publish why the rest did not."""
    if not cert_dirs:
        raise AssayError(
            "an empty registry would publish a 100% acceptance rate over zero "
            "submissions. Pass certificate directories.")
    seen: dict[pathlib.Path, str] = {}
    for d in cert_dirs:
        key = d.resolve()
        if key in seen:
            raise AssayError(
                f"{d} was passed twice. A board listing one bundle as two rows "
                "double-counts it, and an acceptance rate over duplicates is "
                "not a rate.")
        seen[key] = d.name
    rows, rejected = [], []
    listed: dict[tuple[str, str], str] = {}
    for d in sorted(cert_dirs, key=lambda p: p.name):
        row, reasons = verify(d)
        if row is None:
            rejected.append(Rejection(d.name, reasons))
            continue
        key = (row.rubric_id, row.material_sha)
        if key in listed:
            rejected.append(Rejection(d.name, (
                f"duplicate of {listed[key]}: the same rubric on the same "
                "material is one row, not two",)))
            continue
        listed[key] = d.name
        rows.append(row)
    return Registry(tuple(rows), tuple(rejected))


def index_json(reg: Registry) -> dict:
    """The machine-readable board. Counts are recomputed on read, never stored
    as a number somebody has to trust."""
    return {
        "schema": SCHEMA,
        "rows": [
            {"rubric_id": r.rubric_id, "specimen_set_id": r.specimen_set_id,
             "material_sha": r.material_sha, "classes": r.classes,
             "covered": r.covered, "coverage": round(r.coverage, 4),
             "floor": round(r.floor, 4), "difficulty": round(r.difficulty, 4),
             "earned": None if r.earned is None else round(r.earned, 4),
             "evasion_rate": r.evasion_rate, "decoration": r.decoration,
             "residual": list(r.residual), "uncalibrated": r.uncalibrated,
             "underpowered": list(r.underpowered), "kind": r.kind, "path": r.path}
            for r in reg.rows],
        "rejected": [{"path": x.path, "reasons": list(x.reasons)}
                     for x in reg.rejected],
    }


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _table(rows) -> list[str]:
    out = ["| rubric | material | caught | floor | earned | evades | residual | "
           "supported |",
           "|---|---|--:|--:|--:|--:|---|---|"]
    for r in rows:
        ev = ("n/a, caught nothing" if r.evasion_rate is None and r.covered == 0
              else "n/a" if r.evasion_rate is None else _pct(r.evasion_rate))
        earned = "n/a" if r.earned is None else _pct(r.earned)
        resid = ", ".join(r.residual) if r.residual else "none on this material"
        mark = " ⚠ UNCALIBRATED" if r.uncalibrated else ""
        # A verdict the sample cannot hold up is printed AS SUCH. The number
        # stays, because it is what was measured; the column beside it says
        # whether the interval behind it clears the bar.
        supported = ("yes" if not r.underpowered else
                     "**no**: " + ", ".join(r.underpowered))
        out.append(f"| `{r.rubric_id}`{mark} | `{r.specimen_set_id}` "
                   f"({r.material_sha[:8]}) | {r.covered}/{r.classes} | "
                   f"{_pct(r.floor)} | {earned} | {ev} | {resid} | "
                   f"{supported} |")
    return out


def render_markdown(reg: Registry) -> str:
    subj, cal = reg.subjects, reg.calibration
    out = [
        "# Certified rubrics", "",
        f"**{len(subj)} subject rubric(s) listed, {len(cal)} calibration "
        f"fixture(s), {len(reg.rejected)} rejected.** Every row was re-verified "
        "from its own bundle: the headline recomputed from the evidence, every "
        "evidence file re-hashed, and the floor checked. Rejections are "
        "published with their reasons, because an acceptance rate without "
        "them is not a number.",
        "",
        "You do not have to trust this board. Each row links to a bundle any "
        "third party can verify offline.",
        "",
        "## Subjects", "",
        "These rows are findings. Each is a rubric someone else wrote, scored "
        "against material it was not written for.",
        "",
    ]
    out += _table(subj) if subj else ["_No subject rubrics yet. Everything "
                                      "below is calibration._"]
    out += ["", "## Calibration fixtures", "",
            "**These rows are not findings.** Each rubric was written against "
            "its material to prove the instrument can produce a given verdict: "
            "low coverage, perfect detection with zero coverage, evadable by "
            "paraphrase, conclusive. They look exactly as good or bad as they "
            "were built to, and they are never ranked against a subject. If "
            "the instrument could not tell them apart it would certify "
            "nothing.", ""]
    out += _table(cal) if cal else ["_No calibration fixtures in this build._"]

    out += ["", "## Rejected", ""]
    if reg.rejected:
        for x in reg.rejected:
            out.append(f"- **`{x.path}`**: " + "; ".join(x.reasons))
    else:
        out.append("Nothing was rejected in this build. With "
                   f"{reg.accepted} submission(s) that says little; the "
                   "reasons above are the ones a bundle can fail on.")

    out += ["", "## How a row is earned", "",
            "**Coverage** is measured against the defect classes present in "
            "the material, never against what a rubric claims to target. "
            "**Floor** is the best coverage a battery of naive probes reaches "
            "on the same material, including a deterministic coin flip; a "
            "class chance can cover tests nothing. **Earned** is coverage with "
            "the floor subtracted out. **Residual** is what the rubric misses, "
            "and it is a column rather than a footnote on purpose. "
            "**Supported** says whether each verdict's 95% interval clears "
            "the bar at this sample size; a row can read 100% and still be "
            "unsupported, and the board says so rather than hiding it."]
    return "\n".join(out) + "\n"


__all__ = ["Registry", "Rejection", "Row", "SCHEMA", "build", "index_json",
           "render_markdown", "verify"]
