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

SCHEMA = 2   # the index.json layout; bundles themselves are certificate.SCHEMA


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
    policy: tuple[float, float] = (0.5, 0.0)   # (min_separation, max_false_alarm_rate)
    # "replayed": raw counts re-earned by `deadcheck replay` from a checkout
    # at the stamped commit. "issuer-reported": arithmetic checked, counts not.
    basis: str = "issuer-reported"
    basis_note: str = ""

    @property
    def default_policy(self) -> bool:
        from .certificate import DEFAULT_POLICY
        return self.policy == (DEFAULT_POLICY["min_separation"],
                               DEFAULT_POLICY["max_false_alarm_rate"])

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
        path=pathlib.Path(cert_dir).resolve().name,
        policy=(aj["policy"]["min_separation"], aj["policy"]["max_false_alarm_rate"]),
    ), ()


def build(cert_dirs: list[pathlib.Path],
          replay_from: pathlib.Path | None = None) -> Registry:
    """Verify every directory, keep what survives, publish why the rest did not.

    With `replay_from` (your own checkout at the stamped commit), every row is
    also replayed: a match marks it "replayed", a mismatch rejects it, and a
    bundle that cannot be replayed stays "issuer-reported" with the reason."""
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
    for d in sorted(cert_dirs, key=lambda p: str(p)):
        row, reasons = verify(d)
        if row is None:
            rejected.append(Rejection(pathlib.Path(d).resolve().name, reasons))
            continue
        if replay_from is not None:
            from dataclasses import replace
            from .replay import CANNOT, REPLAYED, replay
            code, msg = replay(pathlib.Path(d), replay_from)
            if code == REPLAYED:
                row = replace(row, basis="replayed")
            elif code == CANNOT:
                row = replace(row, basis_note=msg.split(": ", 1)[-1])
            else:
                rejected.append(Rejection(row.path, (msg,)))
                continue
        rows.append(row)
    # The same rubric on the same material is one row. When two bundles claim
    # it, neither is listed: keeping whichever path sorts first would let a
    # forger displace a genuine bundle by choosing a name.
    groups: dict[tuple[str, str], list[Row]] = {}
    for r in rows:
        groups.setdefault((r.rubric_id, r.material_sha), []).append(r)
    kept = []
    for r in rows:
        g = groups[(r.rubric_id, r.material_sha)]
        if len(g) == 1:
            kept.append(r)
            continue
        others = sorted(x.path for x in g if x is not r)
        rejected.append(Rejection(r.path, (
            f"CONFLICT: {r.rubric_id} on material {r.material_sha} is also "
            f"claimed by {', '.join(others)}. Neither is listed until one is "
            "withdrawn",)))
    return Registry(tuple(kept), tuple(rejected))


def index_json(reg: Registry) -> dict:
    """The machine-readable board. Totals are recomputed on read, never
    stored. Raw counts are the issuer's unless a row's basis is "replayed"."""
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
             "underpowered": list(r.underpowered), "kind": r.kind, "path": r.path,
             "policy": {"min_separation": r.policy[0],
                        "max_false_alarm_rate": r.policy[1]},
             "default_policy": r.default_policy,
             "basis": r.basis, "basis_note": r.basis_note}
            for r in reg.rows],
        "rejected": [{"path": x.path, "reasons": list(x.reasons)}
                     for x in reg.rejected],
    }


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _policy(r) -> str:
    txt = f"sep >= {r.policy[0]:.2f}, FA <= {r.policy[1]:.0%}"
    return txt if r.default_policy else f"**NON-DEFAULT**: {txt}"


def _table(rows) -> list[str]:
    out = ["| rubric | material | caught | floor | earned | evades | residual | "
           "supported | policy | basis |",
           "|---|---|--:|--:|--:|--:|---|---|---|---|"]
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
        basis = "**replayed**" if r.basis == "replayed" else "issuer-reported"
        # ids are validated snake_case; anything else printed here is escaped
        out.append(f"| `{r.rubric_id}`{mark} | `{r.specimen_set_id}` "
                   f"({r.material_sha[:8]}) | {r.covered}/{r.classes} | "
                   f"{_pct(r.floor)} | {earned} | {ev} | {resid} | "
                   f"{supported} | {_policy(r)} | {basis} |")
    return out


def render_markdown(reg: Registry) -> str:
    from .textsafe import md
    subj, cal = reg.subjects, reg.calibration
    n_rep = sum(1 for r in reg.rows if r.basis == "replayed")
    out = [
        "# Certified rubrics", "",
        f"**{len(subj)} subject rubric(s) listed, {len(cal)} calibration "
        f"fixture(s), {len(reg.rejected)} rejected, {n_rep} of "
        f"{len(reg.rows)} listed row(s) replayed.** Every row passed the "
        "bundle checks: the evidence re-hashed, and every derived figure "
        "(coverage, floor, residual, power, evasion rate) recomputed from the "
        "bundle's raw counts and checked against its specimen list. "
        "Rejections are published with their reasons, because an acceptance "
        "rate without them is not a number.",
        "",
        "**What is the issuer's word.** The raw hit counts in a bundle are "
        "the issuer's measurement. Arithmetic over them can be checked "
        "offline, but invented counts that are consistent with each other "
        "cannot be told from measured ones that way. A row marked "
        "**replayed** had its rubric re-run on its pack from a checkout at "
        "the stamped commit, and every count matched. A row marked "
        "issuer-reported did not, and its figures are the issuer's word. The "
        "issuer name, the commit and the subject/fixture label are declared "
        "in every row. The **policy** column is the bar a class had to clear; "
        "a NON-DEFAULT policy is flagged because a looser bar reads like a "
        "better rubric.",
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

    notes = [r for r in reg.rows if r.basis_note]
    if notes:
        out += ["", "## Not replayed", ""]
        out += [f"- **{md(r.path)}**: {md(r.basis_note, 400)}" for r in notes]

    out += ["", "## Rejected", ""]
    if reg.rejected:
        for x in reg.rejected:
            # Paths and reasons quote attacker-chosen names: escaped, so they
            # can only ever be text inside this list item.
            out.append(f"- **{md(x.path)}**: " + "; ".join(md(r, 400) for r in x.reasons))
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
            "unsupported, and the board says so rather than hiding it. "
            "**Basis** says whether the raw counts were replayed or are the "
            "issuer's word."]
    return "\n".join(out) + "\n"


__all__ = ["Registry", "Rejection", "Row", "SCHEMA", "build", "index_json",
           "render_markdown", "verify"]
