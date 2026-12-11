"""Layer 6: the public board.

A registry that lists whatever it is handed is a directory. A registry that can
REFUSE is a rating. So nothing is listed until it has been re-verified here,
from the bundle's own bytes:

  RECOMPUTE   assay.json must pass the same internal consistency check
              `deadcheck recompute` runs, and the whole manifest is rebuilt
              from it and compared (the same function recompute uses, so the
              two gates agree). A headline that no longer follows from the
              evidence is rejected, not footnoted.
  RE-HASH     every file in `evidence` is hashed again. A bundle edited after
              issue WITHOUT updating vac.json fails. The hashes sit in the same
              bundle and are not signed, so they do not stop someone who edits
              a file and rewrites vac.json to match; nothing here authenticates
              who issued a bundle. What stops a forged DERIVED number is
              RECOMPUTE, because it has to be consistent with the raw counts.
              A forged raw count that stays internally consistent is outside
              what an unsigned bundle can prove, and so are the self-declared
              fields: rubric_id, rubric_kind, specimen_set_id, material_sha
              and policy are the issuer's word. The board prints the policy
              beside every row for that reason.
  FLOOR       derived from the probe outcomes the bundle records (each
              probe's covered_classes), never from a floor or coverage field.
              The probe outcomes themselves are the issuer's word: the probes
              ran over transcripts that are not in the bundle. So the board
              acts only on a nonzero floor, marking that row UNCALIBRATED, and
              never calls a row calibrated: a 0% floor means only that the
              issuer recorded no probe reaching a class.
  SUPPORTED   derived from the class counts, never read. A bundle without a
              power block is refused rather than listed as supported.

**The rejected rows are published with their reasons.** An acceptance rate is
meaningless without them, and a board that shows only what passed is making the
same omission its own tool exists to catch.

No wall clock anywhere, so rebuilding is byte-identical and a diff in the
published index means something actually changed.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
from dataclasses import dataclass, field, replace

from .certificate import (ARTIFACT, DEFAULT_POLICY, _recomputed, fmt_pct,
                          control_policy_v1_misleads,
                          policy_text, visible)
from .model import AssayError
# deadcheck.recompute is imported inside the functions that use it, never at
# module level: `python -m deadcheck.recompute` must run a module that is not
# already in sys.modules, or runpy warns (and `-W error` turns that into a
# failure before the module's own error handling runs).

SCHEMA = 1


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
    evasion_rate: float | None    # None when no attack was run or it caught nothing
    decoration: int
    uncalibrated: bool
    underpowered: tuple[str, ...]   # classes whose verdict the sample cannot hold up
    kind: str                       # subject or calibration
    path: str
    attack_run: bool = True         # False when the bundle carries no attack block
    policy: tuple[float, float] = (0.5, 0.0)   # (min_separation, max_false_alarm_rate), issuer's word
    assay_sha256: str = ""          # of the artifact bytes as written
    canonical_sha256: str = ""      # of the normalised artifact, ids included
    counts_sha256: str = ""         # of the counts, attack outcome included, without labels
    old_control_policy: bool = False  # vac.json V1 control_policy on a nonzero floor
    floor_exact: tuple[int, ...] = ()   # (classes the best probe covers, classes)
    duplicate_of: str = ""          # path of the earlier listed bundle this one copies
    same_counts_as: str = ""        # an earlier row with the same counts but another record
    pinned: bool = True             # False: issued by an installed release, not a checkout
    issuer_commit: str = ""         # the issuer's word: a commit, or a release tag when not pinned
    page: str = "current"           # "legacy" when CERTIFICATE.md is the older format
    page_missing: tuple[str, ...] = ()   # notices a legacy page omits that apply here
    evaded: int = 0                 # len(attack.evaded), from which evasion_rate is derived
    n_caught: int = 0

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

    Never raises: a malformed bundle is rejected with a reason, so one bad
    submission cannot take the board down. A skip or a refusal is always a
    Rejection, never a Row.
    """
    try:
        return _verify(cert_dir)
    except AssayError as exc:
        return None, (str(exc),)
    except Exception as exc:                              # noqa: BLE001
        return None, (f"bundle could not be read: {type(exc).__name__}: {exc}",)


def _verify(cert_dir: pathlib.Path) -> tuple[Row | None, tuple[str, ...]]:
    from . import recompute as _rc
    reasons: list[str] = []
    vac_path, art_path = cert_dir / "vac.json", cert_dir / ARTIFACT
    if not vac_path.exists():
        return None, ("no vac.json",)
    if not art_path.exists():
        return None, (f"no {ARTIFACT}",)

    # The same strict reader recompute uses: NaN, overflowing numbers and
    # duplicate keys are refused, not parsed last-copy-wins.
    try:
        man = _rc._read_json(vac_path)
        aj = _rc._read_json(art_path)
    except _rc.BundleShapeError as exc:
        return None, (f"unreadable json: {exc}",)
    if not isinstance(man, dict) or not isinstance(aj, dict):
        return None, ("vac.json or assay.json is not a JSON object",)

    # The manifest, the evidence hashes, the projections and CERTIFICATE.md:
    # exactly the check `deadcheck recompute` runs on a certificate, from the
    # same function, so the two gates agree by construction.
    try:
        reasons += _rc.manifest_discrepancies(aj, man, cert_dir)
    except _rc.BundleShapeError as exc:
        return None, (*reasons, str(exc))
    except (KeyError, TypeError, ValueError, AttributeError, IndexError,
            OverflowError) as exc:
        reasons.append(f"vac.json or {ARTIFACT} does not have the expected "
                       f"shape: {exc!r}")

    try:
        got = _recomputed(aj)
    except (KeyError, TypeError) as exc:
        return None, (*reasons, f"{ARTIFACT} does not have the expected shape: {exc!r}")
    if got["classes"] == 0:
        # 0/0 recomputes as consistent, every hash can match, and the row
        # would list with every column empty, which reads as a clean sheet.
        # Refuse here, but KEEP what the evidence pass already found: an
        # early return that drops collected reasons hid a path-escape behind
        # this message the first time it ran.
        return None, (*reasons, "bundle measured nothing: zero defect classes")

    # The same internal-consistency check `deadcheck recompute` runs.
    try:
        for b in _rc.recompute(aj):
            reasons.append(f"recompute: {b}")
    except _rc.BundleShapeError as exc:
        return None, (*reasons, f"{ARTIFACT}: {exc}")
    except (KeyError, TypeError, ValueError, AttributeError, IndexError,
            OverflowError) as exc:
        return None, (*reasons, f"{ARTIFACT} does not have the expected "
                      f"shape: {exc!r}")

    if reasons:
        return None, tuple(reasons)

    _kind, _pinned, _missing = _rc.page_info(aj, man, cert_dir)
    _pinned = True if _pinned is None else _pinned
    cal = aj["calibration"]
    # Derived from each probe's covered_classes, never from a coverage field
    # and never from the recorded floor. recompute has already required the
    # two to agree; the board uses the derived number either way.
    floor = _rc.derived_floor(aj)
    cov = got["covered"] / got["classes"]
    att = aj.get("attack")
    row = Row(
        rubric_id=aj["rubric_id"],
        specimen_set_id=aj["specimen_set_id"],
        material_sha=aj["material_sha"],
        classes=got["classes"], covered=got["covered"],
        residual=tuple(aj["residual"]),
        floor=floor, difficulty=1 - floor,
        earned=None if floor >= 1 else (cov - floor) / (1 - floor),
        # A rubric that caught nothing cannot be evaded, and printing its 0%
        # beside a real 0% ranks a blind rubric as unbreakable. None here
        # renders as "n/a", and the reason travels with it below.
        # len(evaded) / n_caught, not the stored 4 place copy: round(1/20001,
        # 4) is 0.0 and would print as 0% for a real evasion.
        evasion_rate=(None if att is None or not att.get("n_caught")
                      else len(att["evaded"]) / att["n_caught"]),
        decoration=got["decoration"],
        uncalibrated=floor > 0,
        # Recomputed from the class counts, never defaulted: a missing power
        # block once listed an underpowered bundle as supported.
        underpowered=tuple(_rc._want_underpowered(
            aj["classes"], aj["policy"]["min_separation"])),
        kind=aj.get("rubric_kind", "subject"),
        path=cert_dir.name,
        attack_run=att is not None,
        policy=(aj["policy"]["min_separation"], aj["policy"]["max_false_alarm_rate"]),
        assay_sha256=hashlib.sha256((cert_dir / ARTIFACT).read_bytes()).hexdigest(),
        # Reformatting (indent, key order, 0.5 vs 0.50) changes the bytes but
        # not the measurement, so duplicates are keyed on canonical JSON.
        canonical_sha256=_canonical_sha256(aj),
        counts_sha256=_sha(_counts_key(aj)),
        old_control_policy=control_policy_v1_misleads(aj, man),
        floor_exact=_floor_exact(aj, got["classes"], floor),
        pinned=_pinned, issuer_commit=man["protocol"]["issuer_commit"],
        page=_kind or "current", page_missing=tuple(_missing),
        evaded=0 if att is None else len(att["evaded"]),
        n_caught=0 if att is None else att["n_caught"],
    )
    # Render the row on its own before accepting it. Every field above comes
    # from a checked artifact, but if anything still cannot be printed it is
    # this bundle's rejection, never a crash that takes the board down.
    try:
        _table([row])
        index_json(Registry((row,), ()))
    except Exception as exc:                              # noqa: BLE001
        return None, (f"row cannot be rendered: {type(exc).__name__}: {exc}",)
    return row, ()


def build(cert_dirs: list[pathlib.Path]) -> Registry:
    """Verify every directory, keep what survives, publish why the rest did not."""
    if not cert_dirs:
        raise AssayError(
            "an empty registry would publish a 100% acceptance rate over zero "
            "submissions. Pass certificate directories.")
    seen: dict[str, pathlib.Path] = {}      # absolute path as given -> path
    for d in cert_dirs:
        key = os.path.abspath(d)
        if key in seen:
            # The same argument twice is a broken invocation, not a submission.
            raise AssayError(
                f"{d} was passed twice. A board listing one bundle as two rows "
                "double-counts it, and an acceptance rate over duplicates is "
                "not a rate.")
        seen[key] = d
        if not d.is_dir():
            # A typo is a broken invocation (exit 2), not a bundle that failed
            # verification (exit 1). recompute says the same for the same path.
            raise AssayError(f"{d} is not a certificate directory")
    # Two different paths that are one directory (a symlink alias) are a
    # submission, and a hostile one could otherwise stop the whole board from
    # building. Keep the real path (or, if all are links, the first given),
    # reject each alias by name with the reason, and carry on.
    by_real: dict[pathlib.Path, list[pathlib.Path]] = {}
    for d in cert_dirs:
        by_real.setdefault(d.resolve(), []).append(d)
    aliases: dict[pathlib.Path, pathlib.Path] = {}
    for real, group in by_real.items():
        if len(group) > 1:
            keep = next((g for g in group if pathlib.Path(os.path.abspath(g)) == real),
                        group[0])
            for g in group:
                if g is not keep:
                    aliases[g] = keep
    rows, rejected = [], []
    for d in sorted(cert_dirs, key=lambda p: p.name):
        if d in aliases:
            rejected.append(Rejection(d.name, (
                f"alias of {aliases[d].name}: the same directory as another "
                "submission (a symlink or a path that resolves to it), listed "
                "once under its real path",)))
            continue
        row, reasons = verify(d)
        if row is None:
            rejected.append(Rejection(d.name, reasons))
        else:
            # A copy of the same record (same canonical assay.json, ids,
            # material_sha and attack included) is one bundle listed twice:
            # listed, but marked DUPLICATE and never counted as independent.
            # Equal counts under another record are only noted: material_sha
            # identifies specimen ids and defects, not transcripts, so two
            # different measurements can share every count.
            first = next((x for x in rows
                          if x.canonical_sha256 == row.canonical_sha256), None)
            if first is not None:
                row = replace(row, duplicate_of=first.path)
            else:
                same = next((x for x in rows
                             if x.counts_sha256 == row.counts_sha256), None)
                if same is not None:
                    row = replace(row, same_counts_as=same.path)
            rows.append(row)
    return Registry(tuple(rows), tuple(rejected))


# recompute refuses keys outside this table, so on a verified bundle the
# whitelist drops nothing; it stays here so the duplicate key never depends on
# a key that is not part of the measurement.
def _keys() -> dict:
    # Imported on use: recompute is also run as `python -m deadcheck.recompute`
    # and must not be pulled in by importing the package.
    from .recompute import KNOWN_KEYS
    return KNOWN_KEYS


# Lists whose order carries no meaning: strings sorted, rows sorted by key.
_SORTED_STR = {"residual", "undeclared_classes", "unmeasured_targets",
               "calibration.cheap_classes", "power.underpowered",
               "checkpoints[].targets", "classes[].covering_checkpoints",
               "calibration.probes[].covered_classes",
               "attack.evaded[].evasion_ids"}
_ROW_KEY = {"classes": "defect_class", "checkpoints": "checkpoint_id",
            "power.classes": "defect_class", "calibration.probes": "probe_id",
            "attack.evaded": "specimen_id"}


def _norm(x, path: str = ""):
    """The measurement in one form: numbers as floats (1 and 1.0 and -0.0 are
    the same value), lists whose order means nothing sorted, keys deadcheck
    does not write dropped."""
    if isinstance(x, bool) or x is None or isinstance(x, str):
        return x
    if isinstance(x, (int, float)):
        try:
            return float(x) + 0.0
        except OverflowError:
            return x
    if isinstance(x, dict):
        keep = _keys().get(path)
        return {k: _norm(v, f"{path}.{k}" if path else k)
                for k, v in x.items() if keep is None or k in keep}
    if isinstance(x, list):
        sub = path + "[]"
        items = [_norm(v, sub) for v in x]
        if path in _SORTED_STR and all(isinstance(v, str) for v in items):
            return sorted(items)
        if path in _ROW_KEY or path == "agreement":
            return sorted(items, key=lambda v: json.dumps(v, sort_keys=True,
                                                          default=str))
        return items
    return x


def _with_defaults(aj: dict) -> dict:
    """The record with absent optional keys written in their default form:
    `schema` absent reads as 1 and `agreement` absent as [] (recompute reads
    them that way), so dropping either is not a different record
    ."""
    if not isinstance(aj, dict):
        return aj
    out = dict(aj)
    out.setdefault("schema", 1)
    out.setdefault("agreement", [])
    return out


def _canonical_sha256(aj: dict) -> str:
    """sha256 of the normalised record (defaults written out, numbers as
    floats, unordered lists sorted, unknown keys dropped)."""
    return _sha(_norm(_with_defaults(aj)))


def _sha(obj) -> str:
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _counts_key(aj: dict) -> dict:
    """What was measured, without labels: the policy; per class its name,
    size, best hits and verdict; per checkpoint its sorted targets and raw
    counts (a multiset); per probe the classes it covered (a multiset); the
    attack outcome. Left out: rubric, specimen set, checkpoint and probe ids,
    material_sha, rubric_kind and agreement rows. Equal keys on different
    records are noted as "same counts", never as a copy."""
    def num(v):
        return float(v) + 0.0          # 1, 1.0 and -0.0/0.0 are one number

    def pair(x):
        return [num(v) for v in x] if isinstance(x, list) else x
    pol = aj["policy"]
    return {
        "policy": [num(pol["min_separation"]), num(pol["max_false_alarm_rate"])],
        "checkpoints": sorted(
            ([sorted(cp.get("targets") or []), pair(cp.get("detection")),
              pair(cp.get("false_alarms")), pair(cp.get("off_target"))]
             for cp in aj["checkpoints"]),
            key=lambda v: json.dumps(v)),
        "classes": sorted([c["defect_class"], num(c["n_specimens"]),
                           num(c["best_hits"]), bool(c["covered"])]
                          for c in aj["classes"]),
        "probes": sorted((sorted(set(p["covered_classes"]))
                          for p in aj["calibration"]["probes"]),
                         key=lambda v: json.dumps(v)),
        "attack": _norm(aj.get("attack"), "attack"),
    }


def _floor_exact(aj: dict, classes: int, floor: float) -> tuple[int, ...]:
    """(k, classes) with k / classes == the derived floor, or () when the
    floor is not such a fraction (then only the float is carried)."""
    if not classes:
        return ()
    for k in range(classes + 1):
        if k / classes == floor:
            return (k, classes)
    return ()


def index_json(reg: Registry) -> dict:
    """The machine-readable board. Counts are recomputed on read, never stored
    as a number somebody has to trust."""
    return {
        "schema": SCHEMA,
        "rows": [
            {"rubric_id": r.rubric_id, "specimen_set_id": r.specimen_set_id,
             "material_sha": r.material_sha, "classes": r.classes,
             # Derived values at full float precision, never rounded: a
             # 4-place copy prints a real 1/20001 evasion (or a tiny floor)
             # as 0.0. The exact fractions travel beside them: covered /
             # classes, evaded / n_caught, floor_hits / classes.
             "covered": r.covered, "coverage": r.coverage,
             "floor": r.floor, "floor_exact": list(r.floor_exact) or None,
             "difficulty": r.difficulty,
             "earned": r.earned,
             "evasion_rate": r.evasion_rate,
             "decoration": r.decoration,
             "residual": list(r.residual), "uncalibrated": r.uncalibrated,
             "underpowered": list(r.underpowered), "kind": r.kind, "path": r.path,
             "attack_run": r.attack_run, "assay_sha256": r.assay_sha256,
             "assay_canonical_sha256": r.canonical_sha256,
             "assay_counts_sha256": r.counts_sha256,
             "control_policy_predates_allow_uncalibrated": r.old_control_policy,
             "pinned": r.pinned, "issuer_commit": r.issuer_commit,
             "legacy_page": r.page == "legacy",
             "legacy_page_missing_notices": list(r.page_missing),
             "evaded": r.evaded, "n_caught": r.n_caught,
             "duplicate_of": r.duplicate_of or None,
             "same_counts_as": r.same_counts_as or None,
             "policy": {"min_separation": r.policy[0] + 0.0,
                        "max_false_alarm_rate": r.policy[1] + 0.0},
             "non_default_policy": (r.policy[0], r.policy[1]) != DEFAULT_POLICY}
            for r in reg.rows],
        "rejected": [{"path": x.path, "reasons": list(x.reasons)}
                     for x in reg.rejected],
    }


def _cell(x) -> str:
    """Text from a bundle or a path, made safe for one Markdown table cell or
    list item: `|` is escaped and line breaks and control characters become
    spaces. recompute already refuses such ids; this covers directory names
    and reasons, which are not bundle data. Bidi and zero width characters are
    shown as a visible \\uXXXX escape rather than acted on by the reader."""
    return visible(x).replace("|", "\\|").replace("`", "'")


def _pct(x: float) -> str:
    # Never rounds a nonzero floor to "0%" or an under-100% figure to "100%".
    return fmt_pct(x)


def _table(rows) -> list[str]:
    out = ["| rubric | material | policy | caught | floor (issuer) | earned | evades | "
           "residual | supported |",
           "|---|---|---|--:|--:|--:|--:|---|---|"]
    for r in rows:
        ev = ("not run" if not r.attack_run
              else "n/a, caught nothing" if r.evasion_rate is None and r.covered == 0
              else "n/a" if r.evasion_rate is None else _pct(r.evasion_rate))
        earned = "n/a" if r.earned is None else _pct(r.earned)
        # Every class name is a code span, so no bundle string can open HTML
        # or Markdown on the board, and the literal for "nothing missed" can
        # never be spelled by a class (that one is plain text).
        resid = (", ".join(f"`{_cell(x)}`" for x in r.residual)
                 if r.residual else "none on this material")
        mark = " ⚠ UNCALIBRATED" if r.uncalibrated else ""
        caught = f"{r.covered}/{r.classes}"
        if not r.pinned:
            mark += f" ⚠ NOT PINNED (`{_cell(r.issuer_commit)}`)"
        if r.page == "legacy" and r.page_missing:
            mark += (" ⚠ LEGACY PAGE, no " + " or ".join(r.page_missing)
                     + " notice")
        if (r.policy[0], r.policy[1]) != DEFAULT_POLICY:
            mark += " ⚠ NON-DEFAULT POLICY"
        if r.old_control_policy:
            mark += (" ⚠ OLD CONTROL POLICY (vac.json says refused when the floor "
                     "is nonzero; issued with allow_uncalibrated)")
        if r.duplicate_of:
            mark += f" ⚠ DUPLICATE of `{_cell(r.duplicate_of)}`"
        elif r.same_counts_as:
            mark += (f" (same counts as `{_cell(r.same_counts_as)}`: another "
                     "record, so not marked as a copy)")
        # A verdict the sample cannot hold up is printed AS SUCH. The number
        # stays, because it is what was measured; the column beside it says
        # whether the interval behind it clears the bar.
        supported = ("yes" if not r.underpowered else
                     "**no**: " + ", ".join(f"`{_cell(x)}`" for x in r.underpowered))
        # repr, not :g. `:g` keeps 6 significant digits, so a policy of
        # 0.4999999 printed as 0.5. repr is the shortest exact float text.
        pol = (f"sep >= {policy_text(r.policy[0])}, "
               f"fa <= {policy_text(r.policy[1])}")
        out.append(f"| `{_cell(r.rubric_id)}`{mark} | `{_cell(r.specimen_set_id)}` "
                   f"(`{_cell(r.material_sha[:8])}`) | {pol} | {caught} | "
                   f"{_pct(r.floor)} | {earned} | {ev} | {resid} | "
                   f"{supported} |")
    return out


def render_markdown(reg: Registry) -> str:
    subj, cal = reg.subjects, reg.calibration
    out = [
        "# Certified rubrics", "",
        f"**{len(subj)} subject rubric(s) listed, {len(cal)} calibration "
        f"fixture(s), {len(reg.rejected)} rejected.** "
        + (f"{sum(1 for r in reg.rows if r.duplicate_of)} listed row(s) are "
           "copies of another listed bundle (the same measurement) and are marked "
           "DUPLICATE; they are one measurement, not several. "
           if any(r.duplicate_of for r in reg.rows) else "")
        + (f"{sum(1 for r in reg.rows if not r.pinned)} listed row(s) were issued "
           "by an installed release, not a git checkout, and are marked NOT "
           "PINNED: their issuer commit is a release name. "
           if any(not r.pinned for r in reg.rows) else "")
        + (f"{sum(1 for r in reg.rows if (r.policy[0], r.policy[1]) != DEFAULT_POLICY)} "
           "listed row(s) use a coverage policy other than the default "
           "(separation at least 0.5, false alarms at most 0.0) and are marked NON-DEFAULT POLICY: their "
           "caught counts are not comparable with other rows. "
           if any((r.policy[0], r.policy[1]) != DEFAULT_POLICY for r in reg.rows) else "")
        + (f"{sum(1 for r in reg.rows if r.page == 'legacy' and r.page_missing)} "
           "listed row(s) carry a legacy CERTIFICATE.md that predates the "
           "fixture, not-pinned, uncalibrated and policy notices; the mark "
           "names the ones that apply. "
           if any(r.page == "legacy" and r.page_missing for r in reg.rows) else "")
        + "Every row was re-verified "
        "from its own bundle: the headline recomputed from the evidence, every "
        "evidence file re-hashed, and the floor recomputed from the probe "
        "outcomes the bundle records. Rejections are "
        "published with their reasons, because an acceptance rate without "
        "them is not a number.",
        "",
        "A third party can re-run `deadcheck recompute` and `deadcheck registry` "
        "on each bundle offline. That checks internal consistency (derived "
        "numbers and the manifest follow from the recorded counts, hashes "
        "match the files in the same bundle). Bundles are not signed, so it "
        "is not a proof of who issued them or of counts the issuer wrote by "
        "hand. The rubric id, its kind (subject or calibration fixture), the "
        "material id and the coverage policy are the issuer's word; the "
        "policy is printed on every row so rows under different bars are "
        "not read as one ranking. \"not run\" under evades means the bundle "
        "carries no attack, so it makes no evasion claim. The floor column is "
        "the issuer's word as well: the probe outcomes it comes from cannot "
        "be re-run from a bundle, so a 0% floor is not proof the material is "
        "calibrated. Only a nonzero floor is acted on (marked UNCALIBRATED).",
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
            out.append(f"- **`{_cell(x.path)}`**: " + "; ".join(f"`{_cell(r)}`" for r in x.reasons))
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
