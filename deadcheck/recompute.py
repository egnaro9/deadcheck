"""The command every certificate's replay block names.

    python -m deadcheck.recompute <assay.json | certificate-dir>

**WHAT THIS PROVES, and the limit is the point.** It does NOT re-run the
rubric: predicates are code and are not in the bundle, so no bundle can be
replayed into a fresh score. What it does is check that the DERIVED numbers in
the bundle are consistent with the RAW COUNTS the bundle itself recorded, and
that the manifest follows from the artifact.

So a bundle that passes here is internally consistent, not independently
reproduced. The bundle is not signed, so this says nothing about who issued
it. Saying more than that would be the overclaim this package exists to
catch, and the certificate's `replay.expected` says the same thing.

Concretely, these are recomputed rather than read:

  separation      detection rate minus false-alarm rate, from the raw counts
  decoration      separation at or below zero
  untested        no specimen carried a declared target
  residual        exactly the classes whose `covered` is false
  claimed, undeclared_classes, unmeasured_targets
                  from the class list and the checkpoints' targets
  floor           the best coverage any probe reached, from the length of
                  each probe's covered_classes over the class list, not from
                  the probe's own coverage field; best_probe likewise
  difficulty      1 - that floor
  covered_n etc.  the 0/1 columns the manifest recipe sums must match the flags
  underpowered    the power block, recomputed from best_hits and n_specimens
  evasion_rate    len(evaded) / n_caught; evaded is required
  the manifest    vac.json is rebuilt from the artifact and compared field by
                  field (claim, scope, limitations, summary, recipes, checks,
                  subject, protocol hashes, replay); CERTIFICATE.md must match
                  a fresh render; the evidence hashes must match the files

These are tied to the checkpoint counts but cannot be pinned exactly:

  covered, covering_checkpoints, best_hits, best_separation
                  a checkpoint that targets one class present must have that
                  class's n_specimens as its detection denominator, and its
                  hits on the class are its detection count. A multi-target
                  checkpoint's hits on each class are bounded by its counts
                  and the class sizes, and the hits credited to it across its
                  classes cannot exceed what it detected. A checkpoint whose
                  counts guarantee coverage must be named as covering, and a
                  named one must be able to cover.
  attack          n_caught + n_uncaught is the number of defective specimens
                  every checkpoint ran over; n_caught is at least any one
                  checkpoint's detections and at most their sum.

These are the issuer's word, checked only for type, range and the ties above:
the raw detection, false-alarm and off-target counts, n_specimens, which
specimens evaded and how, the calibration probe outcomes (which classes each
probe reached: the floor is derived from them, but the probes ran over
transcripts that are not in the bundle), the agreement rows (the human
ratings are not in the bundle), and the self-declared fields rubric_id, rubric_kind,
specimen_set_id, material_sha, policy, issuer and issuer_commit. A forger who
writes a different but internally consistent set of raw counts is outside
what an unsigned bundle can prove. A bundle without an attack block makes no
evasion claim and the board says "not run".

Every recorded number must be finite (a NaN compares false against any
tolerance, so it would otherwise pass every check), every count must be an
integer (not a bool), and the calibration and power blocks must be present.
Duplicate JSON keys, NaN, Infinity and absurdly long numbers are refused when
the file is read. Duplicate class, checkpoint, probe, evaded or agreement ids
are a discrepancy. Rubric ids, specimen set ids, defect class names, checkpoint ids, probe ids
and evaded specimen ids must follow deadcheck's own lowercase snake_case rule (exit 2
otherwise): deadcheck only ever writes ids of that form, and the board prints
them. `|`, newlines and other control characters are refused in every string.
Anything that disagrees
is printed with both numbers. Exit 0 only when nothing does.
Exit 2 when the artifact cannot be read or does not have the expected shape
(missing required keys, wrong container types, unreadable JSON). A crash in
this module, including via `python -m deadcheck.recompute`, is also exit 2.
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import re
import sys
from . import exact as _exact

TOL = 1e-4   # the artifact rounds to 4 places; anything larger is a real gap
# Counts larger than this are not a real specimen pack; Wilson intervals and
# rates over 10**400 hang or go to zero by overflow, which would look like a
# pass.
MAX_COUNT = 1_000_000

REQUIRED_KEYS = (
    "classes", "checkpoints", "residual", "policy", "calibration", "power",
    "rubric_id", "rubric_kind", "specimen_set_id", "material_sha",
    "undeclared_classes", "unmeasured_targets",
)
# The longest integer literal accepted from JSON. Every honest count is at
# most MAX_COUNT; a 400 digit integer only exists to overflow float().
MAX_INT_DIGITS = 16
# agreement.AgreementResult.verdict can only be one of these.
AGREEMENT_VERDICTS = ("sound", "ambiguous", "misimplemented", "inconclusive")


class BundleShapeError(ValueError):
    """The artifact is the wrong shape. check() maps this to exit 2."""


def _rate(pair: list[int]) -> float:
    hit, n = pair
    return hit / n if n else 0.0


def _assay_sep(hits: int, n: int, fa_pair: list[int]) -> float:
    """Separation exactly as assay.py computes it: the same float expression
    on the same integer counts (rate = hits / n, minus fired / n_clean)."""
    rate = hits / n if n else 0.0
    return rate - _rate(fa_pair)


def _assay_covers(hits: int, n: int, fa_pair: list[int], pol: dict) -> bool:
    """assay.py's coverage rule, replayed on the integer counts with no
    tolerance: covered iff sep >= min_separation and the false-alarm rate is
    <= max_false_alarm_rate. Coverage is decided by counts, never by the
    4-place rounded fields, so nothing within 1e-4 of the policy slips in."""
    return (_assay_sep(hits, n, fa_pair) >= pol["min_separation"]
            and _rate(fa_pair) <= pol["max_false_alarm_rate"]
            and _exact.covers(hits, n, fa_pair[0], fa_pair[1],
                             pol["min_separation"], pol["max_false_alarm_rate"]))


def _off(a: float, b: float) -> bool:
    """True unless a and b agree within TOL. Written so a NaN on either side
    counts as a disagreement: `abs(x - nan) > TOL` is always False."""
    try:
        if not (math.isfinite(a) and math.isfinite(b)):
            return True
    except (OverflowError, TypeError):
        return True     # an int too large for a float agrees with nothing
    return not abs(a - b) <= TOL


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_bool(x) -> bool:
    return isinstance(x, bool)


def _finite_number(x) -> bool:
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    try:
        return math.isfinite(x)
    except OverflowError:   # an int too large for a float is not a number here
        return False


def _is_str(x) -> bool:
    return isinstance(x, str)


def _non_finite(node, path: str = "") -> list[str]:
    """Every NaN or infinity anywhere in the artifact, by path. json.loads
    accepts NaN and Infinity, and no honest bundle can contain either."""
    out: list[str] = []
    if isinstance(node, float) and not math.isfinite(node):
        out.append(path or "<root>")
    elif isinstance(node, dict):
        for k, v in node.items():
            out += _non_finite(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _non_finite(v, f"{path}[{i}]")
    return out


def _unique_pairs(pairs):
    """object_pairs_hook that refuses a repeated key. Python keeps the last
    copy, so a reviewer reading the file sees the first and the code obeys the
    second."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError(f"integer literal with {len(text)} digits is not a "
                         "count or a rate")
    return int(text)


def _finite_float(text: str) -> float:
    x = float(text)
    if not math.isfinite(x):
        raise ValueError(f"float literal {text[:20]}... is not finite")
    return x


def loads(text: str):
    """json.loads that refuses NaN, Infinity, floats that overflow to
    infinity, absurdly long integers and duplicate keys. NaN is a third line
    of defence beside _non_finite and _off, so it cannot sneak through if
    either of those is removed."""
    def reject(name: str):
        raise ValueError(f"non-finite JSON constant {name}")
    return json.loads(text, parse_constant=reject, parse_int=_bounded_int,
                      parse_float=_finite_float, object_pairs_hook=_unique_pairs)


def _read_json(path: pathlib.Path):
    try:
        text = path.read_text()
    except (UnicodeDecodeError, OSError, RecursionError) as exc:
        raise BundleShapeError(f"{path}: cannot read: {exc}") from exc
    try:
        return loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise BundleShapeError(f"{path}: unreadable json: {exc}") from exc


def _want_underpowered(classes: list[dict], threshold: float,
                       exact: bool = True) -> list[str]:
    """The power block's `underpowered`, recomputed from the class counts the
    same way power.power does it. With exact=False, the binary64 comparison
    alone, used only to name a refusal."""
    from .power import wilson
    out = []
    for c in classes:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        conclusive = lo >= threshold if c["covered"] else hi < threshold
        # and exactly against the stated bar, as power.py decides
        if exact:
            conclusive = conclusive and _exact.conclusive(
                c["best_hits"], c["n_specimens"], c["covered"], threshold)
        if not conclusive:
            out.append(c["defect_class"])
    return out


def _probe_coverage(probe: dict, n_classes: int) -> float:
    """Coverage a probe actually earned: unique covered_classes over the
    number of classes in the material, not the coverage field it wrote."""
    names = probe.get("covered_classes")
    if not isinstance(names, list) or not all(_is_str(x) for x in names):
        raise BundleShapeError("probe covered_classes is not a list of strings")
    return (len(set(names)) / n_classes) if n_classes else 0.0


def derived_floor(aj: dict) -> float:
    """Best probe coverage, derived from covered_classes and the class list."""
    n = len(aj["classes"])
    probes = aj["calibration"]["probes"]
    if not probes:
        raise BundleShapeError("calibration records no probes")
    return max(_probe_coverage(p, n) for p in probes)


def unsafe_text(node, path: str = "") -> list[str]:
    """Strings, values and keys, that contain a `|`, or a character of
    Unicode category Cc (control, which includes newline), Zl or Zp. Those can
    end a Markdown table cell or a line, so one in a rubric_id could start a
    fabricated board row.

    This is deliberately narrow. It does NOT cover HTML (`<!--`), Markdown
    (`**x**`), spaces, or format characters (category Cf: bidi overrides,
    zero width space). Those never break a table, so what keeps them out of
    class names, checkpoint ids, probe ids and evaded specimen ids is
    `id_violations`, which holds those fields (and rubric_id and
    specimen_set_id) to deadcheck's own snake_case rule and material_sha to
    lowercase hex. The one remaining free text, rubric_kind aside, is the
    issuer fields in vac.json, which `manifest_discrepancies` holds to
    owner/repo and commit rules."""
    import unicodedata
    out: list[str] = []
    def bad(x: str) -> bool:
        return any(ch == "|" or unicodedata.category(ch) in ("Cc", "Zl", "Zp")
                   for ch in x)
    if isinstance(node, str):
        if bad(node):
            out.append(path or "<root>")
    elif isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if isinstance(k, str) and bad(k):
                out.append(p + " (key)")
            out += unsafe_text(v, p)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += unsafe_text(v, f"{path}[{i}]")
    return out


# deadcheck's own id rule (model._ID), applied with fullmatch so a trailing
# newline cannot slip past a `$`.
_ID_RE = re.compile(r"[a-z0-9][a-z0-9_]*")
# A probe's id only ever appears inside the id of the rubric calibrate()
# builds from it ("probe_<id>"), so the rule it is held to is the rest of
# that rubric id's: lowercase letters, digits and underscores.
_PROBE_ID_RE = re.compile(r"[a-z0-9_]*")
# material_fingerprint() is 16 lowercase hex characters. 8 to 64 leaves room
# for a longer digest later and still admits nothing but hex digits.
_MATERIAL_SHA_RE = re.compile(r"[0-9a-f]{8,64}")


def id_violations(aj) -> list[str]:
    """Fields that hold a rubric id, specimen set id, defect class name,
    checkpoint id, probe id or evaded specimen id but do not follow deadcheck's own lowercase snake_case
    rule. deadcheck itself only ever writes ids of that form (model.Specimen,
    Checkpoint and Rubric refuse anything else), so an honest bundle never
    trips this; a bundle that does was edited or built by another tool.

    Tolerant of any shape: a wrong container is somebody else's finding."""
    out: list[str] = []

    def chk(path: str, v, rule=_ID_RE) -> None:
        # A non-string is a shape problem, reported by its own check.
        if isinstance(v, str) and not rule.fullmatch(v):
            out.append(f"{path} = {v!r}")

    def seq(path: str, v) -> None:
        if isinstance(v, list):
            for i, x in enumerate(v):
                chk(f"{path}[{i}]", x)

    def objs(v):
        return [(i, x) for i, x in enumerate(v) if isinstance(x, dict)] \
            if isinstance(v, list) else []

    if not isinstance(aj, dict):
        return out
    for k in ("rubric_id", "specimen_set_id"):
        if k in aj:
            chk(k, aj[k])
    if "material_sha" in aj:
        chk("material_sha", aj["material_sha"], _MATERIAL_SHA_RE)
    for i, c in objs(aj.get("classes")):
        if "defect_class" in c:
            chk(f"classes[{i}].defect_class", c["defect_class"])
        seq(f"classes[{i}].covering_checkpoints", c.get("covering_checkpoints"))
    for i, c in objs(aj.get("checkpoints")):
        if "checkpoint_id" in c:
            chk(f"checkpoints[{i}].checkpoint_id", c["checkpoint_id"])
        seq(f"checkpoints[{i}].targets", c.get("targets"))
    for k in ("residual", "undeclared_classes", "unmeasured_targets"):
        seq(k, aj.get(k))
    pw = aj.get("power")
    if isinstance(pw, dict):
        seq("power.underpowered", pw.get("underpowered"))
        for i, c in objs(pw.get("classes")):
            if "defect_class" in c:
                chk(f"power.classes[{i}].defect_class", c["defect_class"])
    cal = aj.get("calibration")
    if isinstance(cal, dict):
        seq("calibration.cheap_classes", cal.get("cheap_classes"))
        if cal.get("best_probe"):
            chk("calibration.best_probe", cal["best_probe"], _PROBE_ID_RE)
        for i, p in objs(cal.get("probes")):
            if "probe_id" in p:
                chk(f"calibration.probes[{i}].probe_id", p["probe_id"], _PROBE_ID_RE)
            seq(f"calibration.probes[{i}].covered_classes", p.get("covered_classes"))
    att = aj.get("attack")
    if isinstance(att, dict):
        for i, e in objs(att.get("evaded")):
            if "specimen_id" in e:
                chk(f"attack.evaded[{i}].specimen_id", e["specimen_id"])
    for i, a in objs(aj.get("agreement")):
        if "checkpoint_id" in a:
            chk(f"agreement[{i}].checkpoint_id", a["checkpoint_id"])
    return out


# Every key deadcheck writes, by level ("[]" is a list's rows). assay.json is
# a closed record: a key outside this table is a note, flag or claim nobody
# checks, and one hidden in a row would also make a copy of a measurement look
# like a different one, so it is refused. Honest bundles never carry one.
KNOWN_KEYS: dict[str, tuple[str, ...]] = {
    "": ("agreement", "attack", "calibration", "checkpoints", "classes",
         "material_sha", "policy", "power", "residual", "rubric_id",
         "rubric_kind", "schema", "specimen_set_id", "undeclared_classes",
         "unmeasured_targets"),
    "attack": ("evaded", "evasion_rate", "exhaustive", "n_caught", "n_uncaught",
               "searched_up_to"),
    "attack.evaded[]": ("evasion_ids", "specimen_id"),
    "agreement[]": ("checkpoint_id", "kappa_human", "n_specimens", "raters",
                    "verdict"),
    "calibration": ("best_probe", "cheap_classes", "difficulty", "floor", "probes"),
    "calibration.probes[]": ("coverage", "covered_classes", "probe_id"),
    "checkpoints[]": ("checkpoint_id", "decoration", "decoration_n", "detection",
                      "false_alarms", "off_target", "separation", "targets",
                      "untested"),
    "classes[]": ("best_hits", "best_separation", "claimed", "covered",
                  "covered_n", "covering_checkpoints", "defect_class",
                  "n_specimens", "uncovered_n"),
    "policy": ("max_false_alarm_rate", "min_separation"),
    "power": ("classes", "threshold", "underpowered"),
    "power.classes[]": ("conclusive", "defect_class", "hi", "hits", "lo", "n"),
}


def unknown_keys(aj: dict) -> list[str]:
    """Paths of keys outside KNOWN_KEYS, at every level. Never raises."""
    out: list[str] = []

    def walk(x, path: str) -> None:
        if isinstance(x, dict):
            known = KNOWN_KEYS.get(path)
            for k, v in x.items():
                if known is not None and k not in known:
                    out.append(f"{path + '.' if path else ''}{k}")
                    continue
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(x, list):
            for v in x:
                walk(v, path + "[]")

    walk(aj, "")
    return out


def _require_shape(aj: dict) -> None:
    if not isinstance(aj, dict):
        raise BundleShapeError("artifact is not a JSON object")
    unsafe = unsafe_text(aj)
    if unsafe:
        raise BundleShapeError(
            f"text fields contain '|', a newline or another control "
            f"character, which would break the board and CERTIFICATE.md: "
            f"{unsafe[:5]}")
    ids = id_violations(aj)
    if ids:
        raise BundleShapeError(
            "ids that are not lowercase snake_case, the rule deadcheck "
            "itself writes every class, checkpoint, probe and specimen id "
            f"by, so this bundle was not issued by deadcheck as it is: "
            f"{ids[:5]}")
    missing = [k for k in REQUIRED_KEYS if k not in aj]
    if missing:
        raise BundleShapeError(
            "missing required key"
            f"{'' if len(missing) == 1 else 's'} {missing}: re-certify this "
            "bundle with a current deadcheck")
    if not isinstance(aj["classes"], list):
        raise BundleShapeError("classes is not a list")
    if not isinstance(aj["checkpoints"], list):
        raise BundleShapeError("checkpoints is not a list")
    if not isinstance(aj["residual"], list) or not all(_is_str(x) for x in aj["residual"]):
        raise BundleShapeError("residual is not a list of strings")
    if not _is_str(aj["rubric_id"]):
        raise BundleShapeError(f"rubric_id is {type(aj['rubric_id']).__name__}, not a string")
    if aj["rubric_kind"] not in ("subject", "calibration"):
        raise BundleShapeError(
            f"rubric_kind {aj['rubric_kind']!r} is not 'subject' or 'calibration'")
    if "specimen_set_id" in aj and not _is_str(aj["specimen_set_id"]):
        raise BundleShapeError("specimen_set_id is not a string")
    if "material_sha" in aj and not _is_str(aj["material_sha"]):
        raise BundleShapeError("material_sha is not a string")
    for k in ("undeclared_classes", "unmeasured_targets"):
        if not isinstance(aj[k], list) or not all(_is_str(x) for x in aj[k]):
            raise BundleShapeError(f"{k} is not a list of strings")
    if "schema" in aj and (not _is_int(aj["schema"]) or aj["schema"] != 1):
        raise BundleShapeError(f"schema {aj['schema']!r} is not 1")


def _count_pair(pair, label: str, cid: str, bad: list[str]) -> bool:
    if (not isinstance(pair, list) or len(pair) != 2
            or not all(_is_int(x) for x in pair)):
        bad.append(f"checkpoint {cid}: {label} records {pair!r}, "
                   "which is not a pair of integer counts")
        return False
    if pair[0] < 0 or pair[1] < 0 or pair[0] > pair[1]:
        bad.append(f"checkpoint {cid}: {label} records {pair[0]} of "
                   f"{pair[1]}, which is not a count")
        return False
    if pair[1] > MAX_COUNT:
        bad.append(f"checkpoint {cid}: {label} denominator {pair[1]} exceeds "
                   f"MAX_COUNT {MAX_COUNT}")
        return False
    return True


def _sep_upper(cp: dict, n_specimens: int, name: str) -> float | None:
    """Upper bound on this checkpoint's separation on one class, from its
    recorded counts. None if the counts are not usable."""
    det, fa = cp.get("detection"), cp.get("false_alarms")
    if (not isinstance(det, list) or not isinstance(fa, list)
            or len(det) != 2 or len(fa) != 2
            or not all(_is_int(x) for x in det + fa) or n_specimens <= 0):
        return None
    fa_rate = _rate(fa)
    targets = cp.get("targets")
    if isinstance(targets, list) and targets == [name]:
        # Sole target: the detection pair is exactly this class, so the
        # bound is exact when the denominator matches n_specimens.
        max_hits = min(det[0], n_specimens)
        return _assay_sep(max_hits, n_specimens, fa)
    # Multi-target or unknown: hits on this class cannot exceed detection[0]
    # or n_specimens.
    max_hits = min(det[0], n_specimens)
    return max_hits / n_specimens - fa_rate


def _check_attack(att: dict, classes: list, counts_ok: bool, bad: list[str]) -> None:
    """The attack block's own consistency. Every key adversary.attack writes is
    required: without `evaded` the evasion rate is the issuer's word, and
    without n_caught a 100% evasion reads as n/a."""
    missing = [k for k in ("n_caught", "n_uncaught", "evasion_rate", "evaded",
                           "searched_up_to", "exhaustive") if k not in att]
    if missing:
        bad.append(f"attack block is missing {missing}: the evasion headline "
                   "cannot be recomputed without them")
    for k in ("n_caught", "n_uncaught"):
        if k in att and (not _is_int(att[k]) or att[k] < 0):
            bad.append(f"attack.{k} records {att[k]!r}, which is not a "
                       "count")
        elif k in att and att[k] > MAX_COUNT:
            bad.append(f"attack.{k} {att[k]} exceeds MAX_COUNT {MAX_COUNT}")
    if "searched_up_to" in att and (not _is_int(att["searched_up_to"])
                                    or not 1 <= att["searched_up_to"] <= MAX_COUNT):
        bad.append(f"attack.searched_up_to records {att['searched_up_to']!r}, "
                   "not a positive count")
    if "exhaustive" in att and not _is_bool(att["exhaustive"]):
        bad.append(f"attack.exhaustive records {att['exhaustive']!r}, not a bool")
    rec_e = att.get("evasion_rate")
    if "evasion_rate" in att and (not _finite_number(rec_e) or not 0.0 <= rec_e <= 1.0):
        bad.append(f"evasion_rate recorded {rec_e!r}, which is not a rate in [0, 1]")
    evaded = att.get("evaded")
    if "evaded" in att and not isinstance(evaded, list):
        # null included: adversary.attack always writes a list, and a null
        # used to skip every tie below, so the page fell back to the stored
        # evasion_rate.
        bad.append(f"attack.evaded records {type(evaded).__name__}, not a list: "
                   "the evasion rate cannot be recomputed")
        evaded = None
    if isinstance(evaded, list):
        ids = []
        for e in evaded:
            if (not isinstance(e, dict) or not _is_str(e.get("specimen_id"))
                    or not isinstance(e.get("evasion_ids"), list)
                    or not e["evasion_ids"]
                    or not all(_is_str(x) for x in e["evasion_ids"])):
                bad.append(f"attack.evaded entry {e!r} is not a specimen id "
                           "with the evasions that silenced it")
                continue
            ids.append(e["specimen_id"])
        dups = sorted({i for i in ids if ids.count(i) > 1})
        if dups:
            bad.append(f"attack.evaded names the same specimen more than once: {dups}")
    if (isinstance(evaded, list) and _is_int(att.get("n_caught"))
            and att["n_caught"] > 0):
        want = len(evaded) / att["n_caught"]
        # Exactly what adversary.attack writes: round(len(evaded)/n_caught, 4).
        # A tolerance here let a forger record 0.0 for 1 evasion in 11112
        # (honest: 0.0001) and have the page and board say 0%. Every
        # certificate on the box matches this rule exactly.
        if not _finite_number(rec_e) or rec_e != round(want, 4):
            bad.append(f"evasion_rate recorded {rec_e!r}, "
                       f"{len(evaded)}/{att['n_caught']} gives {round(want, 4)!r}")
    if (isinstance(evaded, list) and _is_int(att.get("n_caught"))
            and att["n_caught"] == 0 and (evaded or rec_e != 0.0)):
        bad.append(f"attack caught nothing, so nothing can evade: evaded has "
                   f"{len(evaded)} entries and evasion_rate is {rec_e!r}")
    if (isinstance(evaded, list) and _is_int(att.get("n_caught"))
            and len(evaded) > att["n_caught"]):
        bad.append(f"attack.evaded has {len(evaded)} entries, more than "
                   f"n_caught {att['n_caught']}")
    if counts_ok and _is_int(att.get("n_caught")) and _is_int(att.get("n_uncaught")):
        cap = sum(c["n_specimens"] for c in classes)
        if att["n_caught"] + att["n_uncaught"] > cap:
            bad.append(
                f"attack n_caught + n_uncaught = "
                f"{att['n_caught'] + att['n_uncaught']}, which exceeds "
                f"the sum of per-class specimen counts {cap}")


def _claimer_index(cps: list) -> dict[str, list]:
    """Each class name's claiming checkpoints, in record order, built once so
    per-class checks stay linear in the number of checkpoints."""
    index: dict[str, list] = {}
    for k in cps:
        for t in dict.fromkeys(k["targets"]):
            index.setdefault(t, []).append(k)
    return index


def _pinnable(cps: list, c: dict) -> bool:
    """The fields _sole_hits reads are well formed (recompute reports any
    that are not elsewhere)."""
    return (all(isinstance(k, dict) and isinstance(k.get("targets"), list) for k in cps)
            and _is_int(c.get("best_hits")) and _finite_number(c.get("best_separation"))
            and _is_str(c.get("defect_class")))


def _pinned_hits(cps: list, cp: dict, c: dict, claimers: list | None = None) -> int | None:
    """The hits `cp` fired on class `c`, when the record pins them: best_hits
    is the hits of the claimer that produced best_separation, so they are
    `cp`'s when it is the class's only claimer, or the only claimer whose
    counts allow best_hits at best_separation. A row of 0 hits at 0.0 is also
    what a negative best leaves, so it pins nothing. None otherwise."""
    name, n = c["defect_class"], c["n_specimens"]
    bh, bs = c["best_hits"], c["best_separation"]
    if bh == 0 and bs == 0.0:
        return None
    if claimers is None:
        claimers = [k for k in cps if name in k["targets"]]
    if claimers == [cp] or (len(claimers) == 1 and claimers[0] is cp):
        return bh
    if not _is_int(n) or n <= 0:
        return None
    cands = []
    for k in claimers:
        det, fa = k.get("detection"), k.get("false_alarms")
        if not (isinstance(det, list) and isinstance(fa, list) and len(det) == 2
                and len(fa) == 2 and all(_is_int(x) for x in det + fa)):
            return None
        if (max(0, det[0] - (det[1] - n)) <= bh <= min(det[0], n)
                and round(_assay_sep(bh, n, fa), 4) == bs):
            cands.append(k)
    return bh if len(cands) == 1 and cands[0] is cp else None


def _best_bound(cps: list, c: dict, claimers: list | None = None) -> float | None:
    """The largest binary64 separation the best claimer can have had on
    class `c`. assay.run keeps the claimer with the highest separation
    (starting from 0.0) and writes it as round(best, 4) with its hits as
    best_hits, so the true best is one of the claimers whose counts allow
    best_hits and whose separation there rounds to best_separation (or the
    starting 0.0 on a row of 0 hits at 0.0). No claimer's separation can
    exceed it. None when the record names no such claimer (reported
    elsewhere)."""
    name, n = c["defect_class"], c["n_specimens"]
    bh, bs = c["best_hits"], c["best_separation"]
    if not _is_int(n) or n <= 0:
        return None
    seps = [0.0] if bh == 0 and bs == 0.0 else []
    if claimers is None:
        claimers = [k for k in cps if name in k["targets"]]
    for k in claimers:
        det, fa = k.get("detection"), k.get("false_alarms")
        if not (isinstance(det, list) and isinstance(fa, list) and len(det) == 2
                and len(fa) == 2 and all(_is_int(x) for x in det + fa)):
            return None
        if (max(0, det[0] - (det[1] - n)) <= bh <= min(det[0], n)
                and round(_assay_sep(bh, n, fa), 4) == bs):
            seps.append(_assay_sep(bh, n, fa))
    return max(seps) if seps else None


def _hits_range(cps: list, cp: dict, c: dict, claimers: list | None = None,
                checked: bool = False) -> tuple[int, int] | None:
    """The hits `cp` can have fired on class `c`, from the record alone: its
    count bounds, pinned to best_hits when the record pins them, and capped
    above by the best claimer's separation (a claimer with more hits would
    have been the best, and on a tie in separation the one with more hits
    wins). None when the fields are not usable (reported elsewhere)."""
    if not (_pinnable([], c) if checked else _pinnable(cps, c)):
        return None
    if claimers is None:
        claimers = [k for k in cps if c["defect_class"] in k["targets"]]
    n = c["n_specimens"]
    det, fa = cp.get("detection"), cp.get("false_alarms")
    if (not _is_int(n) or n <= 0 or not isinstance(det, list)
            or not isinstance(fa, list) or len(det) != 2 or len(fa) != 2
            or not all(_is_int(x) for x in det + fa)):
        return None
    lo, hi = max(0, det[0] - (det[1] - n)), min(det[0], n)
    pinned = _pinned_hits(cps, cp, c, claimers)
    if pinned is not None:
        return pinned, pinned
    top, bh = _best_bound(cps, c, claimers), c["best_hits"]
    if top is not None and hi >= lo:
        h = min(hi, max(lo, math.floor((top + _rate(fa)) * n) + 2))
        while h >= lo and (_assay_sep(h, n, fa) > top
                           or (_assay_sep(h, n, fa) == top and h > bh)):
            h -= 1
        hi = h
    return lo, hi


def aj_class(aj: dict, name: str) -> dict:
    return next(c for c in aj["classes"] if c["defect_class"] == name)


NOT_ESTABLISHED = "verdict not established from the recorded counts under the stated policy"


def _covers(h: int, n: int, fa: list, pol: dict) -> bool:
    """The stated rule on h hits, in binary64 and in exact fractions."""
    return _assay_covers(h, n, fa, pol) and _exact.fa_ok(fa[0], fa[1], pol["max_false_alarm_rate"])


def verdicts_not_established(aj: dict) -> list[tuple[str, str]]:
    """Coverage verdicts the recorded counts do not establish, as (class,
    reason) pairs. A checkpoint with several targets records only its total
    hits, so its hits on one class are known only as a range (pinned to
    best_hits where the record pins them, and capped by best_separation).
    A stated verdict is accepted only if it holds on every hit count in
    that range: a checkpoint named as covering must meet the stated rule on
    the fewest hits the record allows it, and a claimer not named as
    covering must miss it on the most. The rule is monotone in hits, so
    checking the end of the range checks all of it. Call on an otherwise
    consistent bundle only."""
    pol, cps = aj["policy"], aj["checkpoints"]
    index = _claimer_index(cps)
    ms, mf = repr(float(pol["min_separation"]) + 0.0), repr(float(pol["max_false_alarm_rate"]) + 0.0)
    out = []
    for c in aj["classes"]:
        name, n = c["defect_class"], c["n_specimens"]
        claimers = index.get(name, [])
        named = set(c["covering_checkpoints"])
        for cp in claimers:
            cid, fa = cp["checkpoint_id"], cp["false_alarms"]
            r = _hits_range(cps, cp, c, claimers, checked=True)
            if r is None or r[0] > r[1]:
                continue
            lo, hi = r
            bound = (f"deadcheck's per-class bound gives it exactly {lo} of {n} hits"
                     if lo == hi else
                     f"deadcheck's per-class bound on its hits is {lo} to {hi} of {n}")
            if cid in named and not _covers(lo, n, fa, pol):
                end = ("the upper" if not _covers(hi, n, fa, pol) else "the lower") + \
                      " end of that bound"
                out.append((name, f"{name} is recorded as caught by {cid}: deadcheck "
                                  f"could not establish this verdict from per-class bounds "
                                  f"on the recorded counts (checkpoint {cid}, class {name}); "
                                  f"{bound}, and the stated rule (min_separation {ms}, "
                                  f"max_false_alarm_rate {mf}, in binary64 and exact "
                                  f"arithmetic) is not met at {end}. It is refused "
                                  "because it was not established"))
            elif cid not in named and _covers(hi, n, fa, pol):
                end = ("the lower" if _covers(lo, n, fa, pol) else "the upper") + \
                      " end of that bound"
                out.append((name, f"{name} is recorded as not covered by {cid}: deadcheck "
                                  f"could not establish this verdict from per-class bounds "
                                  f"on the recorded counts (checkpoint {cid}, class {name}); "
                                  f"{bound}, and the stated rule (min_separation {ms}, "
                                  f"max_false_alarm_rate {mf}) is met at {end}. It is "
                                  "refused because it was not established"))
    return out


def uncaught_under_stated_policy(aj: dict) -> list[str]:
    """The classes verdicts_not_established names, each once, in order."""
    return list(dict.fromkeys(name for name, _ in verdicts_not_established(aj)))


def _check_derived_lists(aj: dict, class_ids: list[str], bad: list[str]) -> None:
    """undeclared_classes and unmeasured_targets follow from the class list and
    the checkpoints' targets (assay.run computes them that way), and are
    rendered on CERTIFICATE.md and in the manifest's limitations."""
    declared = set()
    for cp in aj["checkpoints"]:
        t = cp.get("targets")
        if not isinstance(t, list) or not all(_is_str(x) for x in t):
            return      # already reported
        declared |= set(t)
    present = set(class_ids)
    want_und = sorted(present - declared)
    want_unm = sorted(declared - present)
    if aj["undeclared_classes"] != want_und:
        bad.append(f"undeclared_classes recorded {aj['undeclared_classes']}, "
                   f"class list and checkpoint targets give {want_und}")
    if aj["unmeasured_targets"] != want_unm:
        bad.append(f"unmeasured_targets recorded {aj['unmeasured_targets']}, "
                   f"checkpoint targets and class list give {want_unm}")
    for c in aj["classes"]:
        if _is_bool(c.get("claimed")) and c["claimed"] != (c["defect_class"] in declared):
            bad.append(f"class {c['defect_class']}: claimed recorded "
                       f"{c['claimed']}, checkpoint targets give "
                       f"{c['defect_class'] in declared}")


def _check_agreement(aj: dict, cp_ids: list[str], bad: list[str]) -> None:
    """Agreement rows cannot be recomputed (the human ratings are not in the
    bundle), so they are the issuer's word. What can be checked is that each
    row names a real checkpoint, a real verdict, and a kappa that is
    consistent with that verdict."""
    from .agreement import SUBSTANTIAL
    rows = aj.get("agreement", [])
    if not isinstance(rows, list):
        bad.append("agreement is not a list")
        return
    seen = []
    for row in rows:
        if not isinstance(row, dict):
            bad.append(f"agreement row {row!r} is not an object")
            continue
        cid = row.get("checkpoint_id")
        if cid not in cp_ids:
            bad.append(f"agreement row names checkpoint {cid!r}, which is not "
                       "in the checkpoints record")
        seen.append(cid)
        v, k = row.get("verdict"), row.get("kappa_human")
        if v not in AGREEMENT_VERDICTS:
            bad.append(f"agreement {cid}: verdict {v!r} is not one of "
                       f"{list(AGREEMENT_VERDICTS)}")
        if k is not None and (not _finite_number(k) or not -1.0 <= k <= 1.0):
            bad.append(f"agreement {cid}: kappa_human {k!r} is not a kappa")
        elif v in ("sound", "misimplemented") and (k is None or k < SUBSTANTIAL):
            bad.append(f"agreement {cid}: verdict {v} needs humans to agree, "
                       f"but kappa_human is {k!r}")
        elif v == "ambiguous" and k is not None and k >= SUBSTANTIAL:
            bad.append(f"agreement {cid}: verdict ambiguous, but kappa_human "
                       f"{k} is substantial agreement")
        raters = row.get("raters")
        if not isinstance(raters, list) or not all(_is_str(x) for x in raters):
            bad.append(f"agreement {cid}: raters is not a list of names")
        n = row.get("n_specimens")
        if not _is_int(n) or not 0 <= n <= MAX_COUNT:
            bad.append(f"agreement {cid}: n_specimens {n!r} is not a count")
    dups = sorted({str(x) for x in seen if seen.count(x) > 1})
    if dups:
        bad.append(f"agreement has more than one row for {dups}")


def _count_ties(aj: dict, pol: dict, bad: list[str]) -> None:
    """Tie every class row to the checkpoint counts it was computed from.

    assay.run computes a checkpoint's detection pair over every specimen that
    carries ANY of its targets, and a class's best_hits as one claiming
    checkpoint's hits on that class's carriers. So, from the recorded counts
    alone:

      * every checkpoint ran over the same material: the clean denominator is
        shared, and detection[1] + off_target[1] is the same number D of
        defective specimens for all of them (the attack's caught + uncaught
        is D too);
      * a checkpoint that targets exactly one class present has detection[1]
        equal to that class's n_specimens, and one that targets several has
        it between the largest and the sum of their n_specimens;
      * checkpoint c's hits on class X lie in
        [det0 - (detection[1] - n(X)), min(det0, n(X))], exact for a single
        target;
      * best_separation and best_hits must be produced by some claiming
        checkpoint inside those bounds, a checkpoint whose counts guarantee
        it covers X must be named as covering, and the hits credited to one
        checkpoint across its classes cannot exceed what it detected (plus
        the overlap between classes, zero when the classes are disjoint).

    A forger who keeps every one of these consistent has written a different
    but possible set of raw counts. That is outside what an unsigned bundle
    can prove, and the docs say so.
    """
    classes, cps = aj["classes"], aj["checkpoints"]
    for cp in cps:
        if not all(isinstance(cp.get(k), list) and len(cp[k]) == 2
                   and all(_is_int(x) for x in cp[k])
                   and 0 <= cp[k][0] <= cp[k][1]
                   for k in ("detection", "false_alarms", "off_target")):
            return      # already reported
        if not isinstance(cp.get("targets"), list) or not all(_is_str(x) for x in cp["targets"]):
            return
    for c in classes:
        if (not _is_bool(c.get("covered")) or not _is_bool(c.get("claimed"))
                or not _finite_number(c.get("best_separation"))
                or not isinstance(c.get("covering_checkpoints"), list)):
            return
    size: dict[str, int] = {}
    for c in classes:
        size.setdefault(c["defect_class"], c["n_specimens"])
    min_sep, max_fa = pol["min_separation"], pol["max_false_alarm_rate"]

    if cps:
        n_clean = sorted({cp["false_alarms"][1] for cp in cps})
        if len(n_clean) > 1:
            bad.append(f"checkpoints disagree on the number of clean specimens "
                       f"{n_clean}; every checkpoint runs over the same material")
        n_def = sorted({cp["detection"][1] + cp["off_target"][1] for cp in cps})
        if len(n_def) > 1:
            bad.append(f"checkpoints disagree on the number of defective "
                       f"specimens (detection[1] + off_target[1]) {n_def}")
            return
        D = n_def[0]
        if size and D < max(size.values()):
            bad.append(f"checkpoints ran over {D} defective specimens, fewer "
                       f"than the largest class ({max(size.values())})")
        if D > sum(size.values()):
            bad.append(f"checkpoints ran over {D} defective specimens, more "
                       f"than the class rows account for ({sum(size.values())})")
        att = aj.get("attack")
        if isinstance(att, dict) and _is_int(att.get("n_caught")) and _is_int(att.get("n_uncaught")):
            if att["n_caught"] + att["n_uncaught"] != D:
                bad.append(f"attack n_caught + n_uncaught = "
                           f"{att['n_caught'] + att['n_uncaught']}, but the "
                           f"checkpoints ran over {D} defective specimens")
            most = max(cp["detection"][0] for cp in cps)
            total = sum(cp["detection"][0] for cp in cps)
            if att["n_caught"] < most:
                bad.append(f"attack n_caught {att['n_caught']} is below the "
                           f"{most} target specimens one checkpoint fired on; "
                           "every one of those is caught")
            if att["n_caught"] > min(D, total):
                bad.append(f"attack n_caught {att['n_caught']} exceeds what the "
                           f"checkpoints detected ({total}) or the defective "
                           f"specimens ({D})")

    def bounds(cp, n):
        det0, nt = cp["detection"]
        return max(0, det0 - (nt - n)), min(det0, n)

    for cp in cps:
        cid = cp["checkpoint_id"]
        present = sorted({x for x in cp["targets"] if x in size})
        det0, nt = cp["detection"]
        if len(set(cp["targets"])) != len(cp["targets"]):
            bad.append(f"checkpoint {cid}: targets list a class more than once")
        if not present:
            if nt != 0:
                bad.append(f"checkpoint {cid}: none of its targets is in the "
                           f"class list, yet detection records {nt} target "
                           "specimens")
            continue
        lo_nt = max(size[x] for x in present)
        hi_nt = sum(size[x] for x in present)
        if len(present) == 1 and nt != size[present[0]]:
            bad.append(f"checkpoint {cid}: its only target present is "
                       f"{present[0]} with {size[present[0]]} specimens, but "
                       f"detection records {nt} target specimens")
        elif not lo_nt <= nt <= hi_nt:
            bad.append(f"checkpoint {cid}: detection records {nt} target "
                       f"specimens; its target classes allow {lo_nt} to {hi_nt}")

    index = _claimer_index(cps)
    shaped = all(_pinnable([], c) for c in classes)
    for c in classes:
        name, n = c["defect_class"], c["n_specimens"]
        claimers = index.get(name, [])
        covering = c["covering_checkpoints"]
        if covering != sorted(set(covering)):
            bad.append(f"class {name}: covering_checkpoints {covering} is not "
                       "a sorted list of distinct ids")
        if c["covered"] != bool(covering):
            bad.append(f"class {name}: covered recorded {c['covered']}, but "
                       f"covering_checkpoints is {covering}")
        if n <= 0:
            bad.append(f"class {name}: n_specimens {n}; a class present in the "
                       "material has at least one carrier")
            continue
        rng = []
        for cp in claimers:
            lo, hi = bounds(cp, n)
            if lo > hi:
                continue        # the denominator is already reported
            pinned = _pinned_hits(cps, cp, c, claimers)
            if pinned is not None:
                if not lo <= pinned <= hi:
                    bad.append(f"class {name}: best_hits {pinned} is the hits of "
                               f"{cp['checkpoint_id']}, whose counts allow {lo} to {hi}")
                lo = hi = pinned
            else:
                r = _hits_range(cps, cp, c, claimers, checked=True) if shaped else None
                if r is not None and r[1] < lo:
                    top = _best_bound(cps, c, claimers)
                    if _assay_sep(lo, n, cp["false_alarms"]) > top:
                        why = ("a separation above the highest one a claimer "
                               "producing the recorded best_separation "
                               f"{c['best_separation']:+.4f} at best_hits "
                               f"{c['best_hits']} can have")
                    else:
                        why = ("a separation equal to the highest one a claimer "
                               "producing the recorded best_separation "
                               f"{c['best_separation']:+.4f} can have, with more "
                               f"hits than best_hits {c['best_hits']}, and at equal "
                               "separation assay records the claimer with more hits")
                    bad.append(f"class {name}: checkpoint {cp['checkpoint_id']}'s "
                               f"counts give it at least {lo} hits, {why}")
            rng.append((cp, lo, hi, _rate(cp["false_alarms"])))
        for cp, lo, hi, fa in rng:
            if (_assay_covers(lo, n, cp["false_alarms"],
                              {"min_separation": min_sep,
                               "max_false_alarm_rate": max_fa})
                    and cp["checkpoint_id"] not in covering):
                bad.append(f"class {name}: checkpoint {cp['checkpoint_id']}'s "
                           f"own counts give at least separation "
                           f"{lo / n - fa:+.4f} within the false-alarm "
                           "policy, so it covers this class, but it is not "
                           "named as covering")
        bs, bh = c["best_separation"], c["best_hits"]
        # Whichever claimer produced best_separation fired on best_hits; when
        # every claimer that can have produced it covers at best_hits, the
        # producer covers, so the class is caught.
        pol_ = {"min_separation": min_sep, "max_false_alarm_rate": max_fa}
        cands = [cp for cp, lo, hi, _ in rng
                 if lo <= bh <= hi and round(_assay_sep(bh, n, cp["false_alarms"]), 4) == bs]
        if (not (bh == 0 and bs == 0.0) and cands and not c["covered"]
                and all(_assay_covers(bh, n, cp["false_alarms"], pol_) for cp in cands)):
            bad.append(f"class {name}: best_hits {bh} at best_separation {bs:+.4f} "
                       "covers this class on every claimer that can have "
                       "produced it, but the class is not recorded as caught")
        # best_separation is written as round(best, 4) and round() is
        # monotone, so every bound below compares against the rounded bound
        # exactly; no tolerance band a forger can sit inside.
        if bs < 0.0 or bs > 1.0:
            bad.append(f"class {name}: best_separation {bs} is outside [0, 1]")
        floor_lo = max([0.0] + [lo / n - fa for _, lo, _, fa in rng])
        ceil_hi = max([0.0] + [hi / n - fa for _, _, hi, fa in rng])
        if bs < round(floor_lo, 4):
            bad.append(f"class {name}: best_separation {bs:+.4f} is below the "
                       f"{floor_lo:+.4f} a claiming checkpoint's counts "
                       "guarantee")
        if bs > round(ceil_hi, 4):
            bad.append(f"class {name}: best_separation {bs:+.4f} is above the "
                       f"{ceil_hi:+.4f} any claiming checkpoint's counts allow")
        if not (bh == 0 and bs == 0.0):
            if not any(lo <= bh <= hi and round(bh / n - fa, 4) == bs
                       for _, lo, hi, fa in rng):
                bad.append(f"class {name}: best_hits {bh} with best_separation "
                           f"{bs:+.4f} is not what any claiming checkpoint's "
                           "recorded counts can produce")

    by_name = {}
    for c in classes:
        by_name.setdefault(c["defect_class"], c)
    for cp in cps:
        cid = cp["checkpoint_id"]
        present = sorted({x for x in cp["targets"] if x in size})
        if len(present) < 2:
            continue        # a single target is pinned exactly above
        det0, nt = cp["detection"]
        excess = sum(size[x] for x in present) - nt
        need, room = 0, 0
        for x in present:
            n = size[x]
            if n <= 0:
                break
            lo, hi = bounds(cp, n)
            row = by_name[x]
            pinned = _pinned_hits(cps, cp, row, index.get(x, []))
            if pinned is not None:
                # The only claimer: best_hits IS this checkpoint's hits on x
                # (checked against its counts above).
                lo = hi = pinned
            else:
                # Not pinned: no claimer can separate better than the best
                # one, so the checkpoint's hits on x are capped by the row's
                # best_separation and best_hits (a 0 hits at 0.0 row caps
                # them at 0, since any claimer with hits would have raised it).
                r = (_hits_range(cps, cp, row, index.get(x, []), checked=True)
                     if shaped else None)
                if r is not None and lo <= r[1] < hi:
                    hi = r[1]
            need += lo
            room += hi
        else:
            if need > det0 + excess:
                bad.append(f"checkpoint {cid}: fired on {det0} target "
                           f"specimens, but the classes credited to it need "
                           f"at least {need} hits"
                           + (" (its target classes are disjoint)" if excess == 0 else ""))
            if room < det0:
                bad.append(f"checkpoint {cid}: fired on {det0} target "
                           f"specimens, but its class rows account for at "
                           f"most {room}")


def recompute(aj: dict) -> list[str]:
    """Return every discrepancy between the bundle's derived and raw numbers.

    Raises BundleShapeError when the artifact is the wrong shape (exit 2).
    """
    _require_shape(aj)
    bad: list[str] = []

    for path in unknown_keys(aj):
        bad.append(f"{path} is a key deadcheck does not write; assay.json is "
                   "a closed record and an unchecked key is an unchecked claim")
    for path in _non_finite(aj):
        bad.append(f"{path} is not a finite number")
    if bad:
        # Every comparison below would be meaningless against a NaN, and
        # some (power) would raise. Report the non-finite fields and stop.
        return bad

    classes = aj["classes"]
    checkpoints = aj["checkpoints"]

    class_ids = []
    for i, c in enumerate(classes):
        if not isinstance(c, dict) or not _is_str(c.get("defect_class")):
            raise BundleShapeError(f"classes[{i}] has no string defect_class")
        class_ids.append(c["defect_class"])
    dups = sorted({n for n in class_ids if class_ids.count(n) > 1})
    if dups:
        bad.append(f"duplicate defect_class rows: {dups}")

    cp_ids = []
    for i, c in enumerate(checkpoints):
        if not isinstance(c, dict) or not _is_str(c.get("checkpoint_id")):
            raise BundleShapeError(f"checkpoints[{i}] has no string checkpoint_id")
        cp_ids.append(c["checkpoint_id"])
    dups = sorted({n for n in cp_ids if cp_ids.count(n) > 1})
    if dups:
        bad.append(f"duplicate checkpoint_id rows: {dups}")

    for c in checkpoints:
        cid = c["checkpoint_id"]
        for label in ("detection", "false_alarms", "off_target"):
            if label in c:
                _count_pair(c[label], label, cid, bad)
            else:
                bad.append(f"checkpoint {cid}: no {label} counts recorded")
        fa_rec = c.get("false_alarms")
        if (isinstance(fa_rec, list) and len(fa_rec) == 2
                and all(_is_int(x) for x in fa_rec) and fa_rec[1] == 0):
            # model.SpecimenSet refuses a set with no clean specimens, so an
            # honest bundle never records this. With no clean specimens a
            # checkpoint that fires on everything has a false-alarm rate of
            # 0/0 read as 0.0 and passes every policy.
            bad.append(f"checkpoint {cid}: false_alarms {fa_rec[0]}/0 means no "
                       "clean specimens were run; deadcheck refuses such a "
                       "specimen set, so no honest bundle records it")
        if not _is_bool(c.get("decoration")):
            bad.append(f"checkpoint {cid}: decoration recorded {c.get('decoration')!r}, "
                       "not a bool")
        if not _is_bool(c.get("untested")):
            bad.append(f"checkpoint {cid}: untested recorded {c.get('untested')!r}, "
                       "not a bool")
        if not _finite_number(c.get("separation")):
            bad.append(f"checkpoint {cid}: separation recorded {c.get('separation')!r}, "
                       "not a finite number")
        targets = c.get("targets")
        if not isinstance(targets, list) or not all(_is_str(x) for x in targets):
            bad.append(f"checkpoint {cid}: targets recorded {targets!r}, "
                       "not a list of class names")
        if not all(isinstance(c.get(k), list) and len(c[k]) == 2
                   and all(_is_int(x) for x in c[k])
                   for k in ("detection", "false_alarms")):
            continue   # already reported; a rate over non-counts means nothing
        want = _rate(c["detection"]) - _rate(c["false_alarms"])
        if (not _finite_number(c.get("separation")) or _off(want, c["separation"])
                or c["separation"] != round(want, 4)):
            bad.append(f"checkpoint {cid}: separation recorded "
                       f"{c.get('separation')!r}, counts give {want:+.4f}")
        if _is_bool(c.get("decoration")) and c["decoration"] != (want <= 0):
            bad.append(f"checkpoint {cid}: decoration recorded "
                       f"{c['decoration']}, separation {want:+.4f} implies "
                       f"{want <= 0}")
        if _is_bool(c.get("untested")) and c["untested"] != (c["detection"][1] == 0):
            bad.append(f"checkpoint {cid}: untested recorded {c['untested']}, "
                       f"but it has {c['detection'][1]} target specimen(s)")
        if _is_bool(c.get("decoration")) and (
                not _is_int(c.get("decoration_n"))
                or c["decoration_n"] != int(c["decoration"])):
            bad.append(f"checkpoint {cid}: decoration_n recorded "
                       f"{c.get('decoration_n')!r}, decoration flag gives "
                       f"{int(c['decoration'])}")

    # Residual is compared against real bools only; a non-bool covered flag is
    # reported on its own line rather than silently treated as true.
    want_residual = sorted(c["defect_class"] for c in classes
                           if _is_bool(c.get("covered")) and not c["covered"])
    if sorted(aj["residual"]) != want_residual and all(
            _is_bool(c.get("covered")) for c in classes):
        bad.append(f"residual recorded {sorted(aj['residual'])}, "
                   f"covered flags give {want_residual}")

    for c in classes:
        name = c["defect_class"]
        if not _is_bool(c.get("covered")):
            bad.append(f"class {name}: covered recorded {c.get('covered')!r}, "
                       "not a bool")
        if not _is_bool(c.get("claimed")):
            bad.append(f"class {name}: claimed recorded {c.get('claimed')!r}, "
                       "not a bool")
        if c.get("covered") is True and not c.get("covering_checkpoints"):
            bad.append(f"class {name}: covered with no covering "
                       "checkpoint named")
        if c.get("covered") is True and c.get("claimed") is False:
            bad.append(f"class {name}: covered but claimed by no "
                       "checkpoint")
        if c.get("covered") is True and c.get("best_hits", 1) == 0:
            bad.append(f"class {name}: covered with zero "
                       "detections, which no policy can produce")
        if "best_hits" in c and _is_int(c.get("best_hits")) and _is_int(c.get("n_specimens")) and c["best_hits"] > c["n_specimens"]:
            bad.append(f"class {name}: best_hits {c['best_hits']} "
                       f"exceeds n_specimens {c['n_specimens']}")

    counts_ok = True
    for c in classes:
        name = c["defect_class"]
        for k in ("n_specimens", "best_hits"):
            if not _is_int(c.get(k)) or c[k] < 0:
                bad.append(f"class {name}: {k} records {c.get(k)!r}, which is "
                           "not a count")
                counts_ok = False
            elif c[k] > MAX_COUNT:
                bad.append(f"class {name}: {k} {c[k]} exceeds MAX_COUNT "
                           f"{MAX_COUNT}")
                counts_ok = False
        if _is_bool(c.get("covered")):
            for k, want_n in (("covered_n", int(c["covered"])),
                              ("uncovered_n", int(not c["covered"]))):
                if not _is_int(c.get(k)) or c[k] != want_n:
                    bad.append(f"class {name}: {k} recorded {c.get(k)!r}, covered flag "
                               f"{c['covered']} gives {want_n}")
        if not _finite_number(c.get("best_separation")):
            bad.append(f"class {name}: best_separation recorded "
                       f"{c.get('best_separation')!r}, not a finite number")
        cov = c.get("covering_checkpoints")
        if not isinstance(cov, list) or not all(_is_str(x) for x in cov):
            bad.append(f"class {name}: covering_checkpoints recorded {cov!r}, "
                       "not a list of checkpoint ids")

    pol = aj["policy"]
    if not isinstance(pol, dict) or not all(
            _finite_number(pol.get(k))
            for k in ("min_separation", "max_false_alarm_rate")):
        bad.append("policy block missing or incomplete: covered flags cannot "
                   "be checked against it")
        pol = None
    elif not (0.0 < pol["min_separation"] <= 1.0
              and 0.0 <= pol["max_false_alarm_rate"] < 1.0):
        bad.append(f"policy values are out of range: min_separation "
                   f"{pol['min_separation']!r}, max_false_alarm_rate "
                   f"{pol['max_false_alarm_rate']!r}")
        pol = None

    # Last copy wins in a dict, so on a duplicate id we still check every
    # covering name against at least one matching row by scanning the list.
    cps_by_id: dict[str, list] = {}
    for c in checkpoints:
        cps_by_id.setdefault(c["checkpoint_id"], []).append(c)

    cps_shaped = all(isinstance(k, dict) and isinstance(k.get("targets"), list)
                     for k in checkpoints)
    index = _claimer_index(checkpoints) if cps_shaped else {}
    for c in classes:
        if c.get("covered") is not True or pol is None:
            continue
        name = c["defect_class"]
        n_spec = c.get("n_specimens")
        pin_ok = cps_shaped and _pinnable([], c)
        if _finite_number(c.get("best_separation")) and c["best_separation"] < round(pol["min_separation"], 4):
            bad.append(f"class {name}: covered, but best_separation "
                       f"{c['best_separation']:+.4f} is below policy "
                       f"min_separation {pol['min_separation']:+.4f}")
        covering = c.get("covering_checkpoints") or []
        if not isinstance(covering, list):
            continue
        for cid in covering:
            rows = cps_by_id.get(cid) or []
            if not rows:
                bad.append(f"class {name}: covering checkpoint {cid} is not in "
                           "the checkpoints record")
                continue
            # Any copy of a duplicated id must be able to cover; if one cannot,
            # the covering flag does not follow from the record.
            for cp in rows:
                targets = cp.get("targets")
                if isinstance(targets, list) and name not in targets:
                    bad.append(f"class {name}: covering checkpoint {cid} does not "
                               "claim it")
                fa = cp.get("false_alarms")
                if (isinstance(fa, list) and len(fa) == 2
                        and all(_is_int(x) for x in fa)
                        and _rate(fa) > pol["max_false_alarm_rate"]):
                    bad.append(f"class {name}: covering checkpoint {cid} "
                               f"false-alarms {fa[0]}/{fa[1]}, above policy "
                               f"max_false_alarm_rate "
                               f"{pol['max_false_alarm_rate']!r}")
                pinned = (_pinned_hits(checkpoints, cp, c, index.get(name, []))
                          if pin_ok else None)
                if (pinned is not None and _is_int(n_spec) and n_spec > 0
                        and isinstance(fa, list) and len(fa) == 2
                        and all(_is_int(x) for x in fa)
                        and not pinned / n_spec - _rate(fa) >= pol["min_separation"]):
                    bad.append(
                        f"class {name}: best_hits belongs to covering checkpoint "
                        f"{cid} (its only claimer, or the only one whose counts "
                        f"can produce best_separation), so it fired on exactly {pinned} of "
                        f"{n_spec}, which gives separation "
                        f"{pinned / n_spec - _rate(fa)!r}, below policy "
                        f"min_separation {pol['min_separation']!r}")
                if _is_int(n_spec):
                    upper = _sep_upper(cp, n_spec, name)
                    if upper is not None and not upper >= pol["min_separation"]:
                        bad.append(
                            f"class {name}: covering checkpoint {cid}'s own "
                            f"counts give at most separation {upper!r}, "
                            f"below policy min_separation "
                            f"{pol['min_separation']!r} (compared exactly, as "
                            "assay.py does)")

    cal = aj["calibration"]
    if not isinstance(cal, dict):
        raise BundleShapeError(
            "calibration block is not an object: re-certify this bundle "
            "with a current deadcheck")
    probes = cal.get("probes")
    if not isinstance(probes, list) or not probes:
        bad.append("calibration records no probes: the floor cannot be "
                   "recomputed. Re-certify this bundle with a current "
                   "deadcheck if the block was dropped from an older bundle.")
    else:
        try:
            want_floor = derived_floor(aj)
        except BundleShapeError as exc:
            bad.append(str(exc))
            want_floor = None
        else:
            # Defence in depth: disagree if the recorded floor is non-finite
            # OR if it disagrees, so a NaN still fails if _non_finite is gone
            # and _off is reverted to `abs(a-b) > TOL`.
            rec = cal.get("floor")
            # Exact against the 4 place rounding the issuer writes: inside a
            # tolerance, a recorded 0.0001 on a 0 floor would flip the board's
            # UNCALIBRATED mark.
            if not _finite_number(rec) or _off(want_floor, rec) or rec != round(want_floor, 4):
                bad.append(f"floor recorded {rec!r}, best probe "
                           f"covered_classes give {want_floor:.4f}")
            for p in probes:
                if not isinstance(p, dict):
                    bad.append(f"probe {p!r} is not an object")
                    continue
                want_p = _probe_coverage(p, len(classes))
                rec_p = p.get("coverage")
                if not _finite_number(rec_p) or _off(want_p, rec_p) or rec_p != round(want_p, 4):
                    bad.append(f"probe {p.get('probe_id', '?')}: coverage "
                               f"recorded {rec_p!r}, covered_classes give "
                               f"{want_p:.4f}")
                names = p.get("covered_classes") or []
                unknown = sorted({n for n in names if n not in class_ids})
                if unknown:
                    bad.append(f"probe {p.get('probe_id', '?')}: covered_classes "
                               f"{unknown} are not in the class list")
                if len(set(names)) != len(names):
                    bad.append(f"probe {p.get('probe_id', '?')}: covered_classes "
                               f"lists a class more than once: {names}")
            probe_ids = [p.get("probe_id") for p in probes if isinstance(p, dict)]
            if not all(_is_str(x) for x in probe_ids) or len(set(probe_ids)) != len(probe_ids):
                bad.append(f"probe ids are not unique strings: {probe_ids!r}")
            elif len(probe_ids) == len(probes):
                # calibration.Calibration.best_probe: the first probe with the
                # highest coverage. Rendered on CERTIFICATE.md, so derived here.
                want_best = max(probes, key=lambda p: _probe_coverage(p, len(classes)))["probe_id"]
                if cal.get("best_probe") != want_best:
                    bad.append(f"best_probe recorded {cal.get('best_probe')!r}, "
                               f"probe coverage gives {want_best!r}")
        rec_d = cal.get("difficulty")
        rec_f = cal.get("floor")
        if want_floor is not None:
            if not _finite_number(rec_d) or _off(1 - want_floor, rec_d) or rec_d != round(1 - want_floor, 4):
                bad.append(f"difficulty recorded {rec_d!r}, "
                           f"1 - floor gives {1 - want_floor:.4f}")
        elif _finite_number(rec_f) and (not _finite_number(rec_d) or _off(1 - rec_f, rec_d)):
            bad.append(f"difficulty recorded {rec_d!r}, "
                       f"1 - floor gives {1 - rec_f:.4f}")
        want_cheap = sorted({c for p in probes if isinstance(p, dict)
                             for c in (p.get("covered_classes") or [])
                             if _is_str(c)})
        rec_cheap = cal.get("cheap_classes")
        if not isinstance(rec_cheap, list) or rec_cheap != want_cheap:
            bad.append(f"cheap_classes recorded "
                       f"{rec_cheap!r}, probes give "
                       f"{want_cheap}")

    att = aj.get("attack")
    if att is not None:
        if not isinstance(att, dict):
            raise BundleShapeError("attack block is not an object")
        _check_attack(att, classes, counts_ok, bad)

    pw = aj["power"]
    if not isinstance(pw, dict) or not isinstance(pw.get("underpowered"), list):
        bad.append("power block missing or incomplete: which verdicts the "
                   "sample can hold up cannot be verified. Re-certify this "
                   "bundle with a current deadcheck if the block was dropped "
                   "from an older bundle.")
    elif pol is not None and counts_ok:
        rec_t = pw.get("threshold")
        if not _finite_number(rec_t) or rec_t != pol["min_separation"]:
            bad.append(f"power threshold recorded {rec_t!r}, "
                       f"policy min_separation is {pol['min_separation']}")
        try:
            want_up = _want_underpowered(classes, pol["min_separation"])
        except Exception as exc:   # noqa: BLE001  (wilson refuses n == 0)
            bad.append(f"power cannot be recomputed from the class counts: {exc}")
        else:
            # Support is decided against the stated bar in exact arithmetic
            # as well as in binary64. A record that claims support binary64
            # alone grants is refused by name: the page lists it as supported.
            want_up_f = _want_underpowered(classes, pol["min_separation"], exact=False)
            rec_up = (sorted(map(str, pw["underpowered"]))
                      if isinstance(pw["underpowered"], list) else None)
            if rec_up != sorted(want_up):
                if rec_up == sorted(want_up_f):
                    extra = sorted(set(want_up) - set(want_up_f))
                    bad.append(f"{NOT_ESTABLISHED}: "
                               f"{', '.join(extra)} recorded as supported, but the "
                               f"95% Wilson bound does not clear the stated bar "
                               f"{repr(float(pol['min_separation']) + 0.0)} in exact "
                               "arithmetic")
                else:
                    bad.append(f"power.underpowered recorded "
                               f"{sorted(pw['underpowered'])}, class counts give "
                               f"{sorted(want_up)}")
            # The per-class rows must be there, one per class, and match.
            if not isinstance(pw.get("classes"), list):
                bad.append("power.classes is missing: the per-class intervals "
                           "cannot be verified")
            else:
                row_ids = [row.get("defect_class") if isinstance(row, dict) else None
                           for row in pw["classes"]]
                if sorted(map(str, row_ids)) != sorted(class_ids) or len(set(row_ids)) != len(row_ids):
                    bad.append(f"power.classes rows {row_ids!r} are not one row "
                               f"per class {sorted(class_ids)}")
                from .power import wilson
                by = {row.get("defect_class"): row for row in pw["classes"]
                      if isinstance(row, dict)}
                for c in classes:
                    row = by.get(c["defect_class"])
                    if not row:
                        continue
                    lo, hi = wilson(c["best_hits"], c["n_specimens"])
                    conclusive_f = (lo >= pol["min_separation"] if c["covered"]
                                    else hi < pol["min_separation"])
                    conclusive = conclusive_f and _exact.conclusive(
                        c["best_hits"], c["n_specimens"], c["covered"],
                        pol["min_separation"])
                    if (not _finite_number(row.get("lo")) or row["lo"] != round(lo, 4)
                            or not _finite_number(row.get("hi")) or row["hi"] != round(hi, 4)):
                        bad.append(f"power.classes {c['defect_class']}: lo/hi "
                                   f"recorded {row.get('lo')!r}/{row.get('hi')!r}, "
                                   f"wilson gives {lo:.4f}/{hi:.4f}")
                    if row.get("n") != c["n_specimens"] or row.get("hits") != c["best_hits"] \
                            or not _is_int(row.get("n")) or not _is_int(row.get("hits")):
                        bad.append(f"power.classes {c['defect_class']}: n/hits "
                                   f"recorded {row.get('n')!r}/{row.get('hits')!r}, "
                                   f"class row gives {c['n_specimens']}/{c['best_hits']}")
                    if not _is_bool(row.get("conclusive")) or row["conclusive"] != conclusive:
                        bad.append(f"power.classes {c['defect_class']}: "
                                   f"conclusive recorded {row.get('conclusive')!r}, "
                                   f"interval gives {conclusive}"
                                   + (" (binary64 alone gives True; the stated bar "
                                      "is not met in exact arithmetic)"
                                      if row.get("conclusive") is True and conclusive_f
                                      else ""))

    _check_derived_lists(aj, class_ids, bad)
    _check_agreement(aj, cp_ids, bad)
    if pol is not None and counts_ok:
        _count_ties(aj, pol, bad)
    if not bad:
        # Only on an otherwise consistent record: a caught verdict the stated
        # policy does not establish in exact arithmetic. The bundle's own page
        # and headline state that verdict, so it is refused, not labelled.
        for _, why in verdicts_not_established(aj):
            bad.append(f"{NOT_ESTABLISHED}: {why}")
    return bad


def _first_diff(got, want, path: str):
    """The first path at which two JSON values differ, with both values."""
    if isinstance(got, dict) and isinstance(want, dict):
        for k in sorted(set(got) | set(want), key=str):
            if got.get(k, _MISSING) != want.get(k, _MISSING):
                return _first_diff(got.get(k, _MISSING), want.get(k, _MISSING), f"{path}.{k}")
    if isinstance(got, list) and isinstance(want, list):
        for i, (a, b) in enumerate(zip(got, want)):
            if a != b:
                return _first_diff(a, b, f"{path}[{i}]")
        i = min(len(got), len(want))
        return _first_diff(got[i] if i < len(got) else _MISSING,
                           want[i] if i < len(want) else _MISSING, f"{path}[{i}]")
    def show(x):
        r = "absent" if x is _MISSING else repr(x)
        return r if len(r) <= 120 else r[:117] + "..."
    return path, show(got), show(want)


_MISSING = object()


def page_info(aj: dict, man, base: pathlib.Path) -> tuple[str | None, bool | None, list[str]]:
    """(kind, pinned, missing) for the CERTIFICATE.md beside a bundle: kind is
    "current", "legacy" or None, pinned is read from the manifest (None for a
    bare artifact), and missing lists the notices today's page would carry that
    a legacy page does not. Never raises."""
    from .certificate import legacy_missing, manifest_pinned, page_kind
    try:
        pinned = (manifest_pinned(man["claim"].get("limitations"))
                  if isinstance(man, dict) and isinstance(man.get("claim"), dict)
                  else None)
        text = (base / "CERTIFICATE.md").read_text()
        kind = page_kind(text, aj, pinned)
        return kind, pinned, (legacy_missing(text, aj, pinned) if kind == "legacy" else [])
    except Exception:                                    # noqa: BLE001
        return None, None, []


def legacy_note(missing: list[str]) -> str:
    """One line for a verdict or a board mark when the old page matched."""
    names = {"fixture": "fixture", "not-pinned": "not-pinned",
             "uncalibrated": "uncalibrated", "policy": "non-default-policy"}
    if missing:
        where = {
            "fixture": "fixture: a vac.json limitation, and the board",
            "not-pinned": "not-pinned: a vac.json limitation, and the board",
            "uncalibrated": ("uncalibrated: the board and index.json; vac.json "
                             "shows only the floor in its headline"),
            "policy": ("non-default-policy: the board, index.json and "
                       "assay.json; vac.json does not state it"),
        }
        return ("legacy page, no " + " or ".join(names[m] for m in missing)
                + " notice: CERTIFICATE.md was written by an older release and "
                "does not say so. Where it is carried instead: "
                + "; ".join(where[m] for m in missing))
    return ("legacy page: CERTIFICATE.md was written by an older release. No "
            "fixture, not-pinned or uncalibrated notice applies to this bundle")


def manifest_discrepancies(aj: dict, man, base: pathlib.Path) -> list[str]:
    """Every way vac.json and the files beside it disagree with the artifact.

    One function, used by both `deadcheck recompute` and the registry, so the
    two gates cannot drift apart. It re-hashes the evidence (closed: every
    file listed, nothing extra), checks the projections and CERTIFICATE.md,
    and then rebuilds the whole manifest deadcheck would emit for this
    artifact and compares it field by field: claim (capability, scope,
    limitations), subject, protocol (including the assay hash), results
    (summary, checks and recipes) and replay. Only the issuer name, the
    issuer commit and whether that commit was pinned are taken from the
    manifest; they are the issuer's word.

    Raises BundleShapeError when a file cannot be read (exit 2).
    """
    import hashlib
    from .certificate import (ARTIFACT, PROJECTIONS, SCOPES, VAC_VERSION,
                              _project, _recomputed, canonical_manifest,
                              capability_claim, certificate_texts, manifest_for,
                              legacy_capability_ok, manifest_pinned)
    from .model import AssayError

    if not isinstance(man, dict):
        raise BundleShapeError("vac.json is not a JSON object")
    unsafe = unsafe_text(man)
    if unsafe:
        raise BundleShapeError(
            "vac.json strings contain '|', a newline or another control "
            f"character: {unsafe[:5]}")
    bad: list[str] = []
    if man.get("vac_version") != VAC_VERSION:
        bad.append(f"vac_version {man.get('vac_version')!r}, expected {VAC_VERSION!r}")

    # RE-HASH, closed evidence.
    root = base.resolve()
    evidence = man.get("evidence", [])
    if not isinstance(evidence, list):
        bad.append("vac.json evidence is not a list")
        evidence = []
    listed: set[str] = set()
    for e in evidence:
        if not isinstance(e, dict) or not _is_str(e.get("path")) or not _is_str(e.get("sha256")):
            bad.append(f"evidence entry {e!r} is not a path with a sha256")
            continue
        listed.add(e["path"])
        p = base / e["path"]
        try:
            inside = p.resolve().is_relative_to(root)
        except (OSError, RuntimeError, ValueError):
            bad.append(f"evidence path cannot be resolved (symlink loop?): {e['path']}")
            continue
        if not inside:
            bad.append(f"evidence path escapes the bundle: {e['path']}")
            continue
        if not p.is_file():
            bad.append(f"evidence missing: {e['path']}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != e["sha256"]:
            bad.append(f"evidence changed since issue: {e['path']}")
    # Everything that is not a directory counts, and symlinks are never
    # followed: a symlinked directory, a dangling link and a link loop are not
    # regular files, but each is something in the bundle nobody hashed.
    # (os.walk with followlinks=False lists a symlinked directory in dirnames
    # but never descends into it.)
    present: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for n in dirnames:
            full = pathlib.Path(dirpath) / n
            if full.is_symlink():
                present[full.relative_to(base).as_posix()] = "symlink"
        for n in filenames:
            full = pathlib.Path(dirpath) / n
            present[full.relative_to(base).as_posix()] = (
                "symlink" if full.is_symlink() else "file")
    present.pop("vac.json", None)
    for extra in sorted(set(present) - listed):
        bad.append(f"{present[extra]} present but not in evidence: {extra}")

    for fname, path in PROJECTIONS.items():
        pp = base / fname
        if not pp.exists():
            bad.append(f"projection missing: {fname}")
            continue
        try:
            same = _read_json(pp) == _project(aj, path)
        except (KeyError, TypeError) as exc:
            bad.append(f"{fname} unreadable or {ARTIFACT} lacks {'.'.join(path)}: {exc!r}")
            continue
        if not same:
            bad.append(f"{fname} is not {'.'.join(path)} of {ARTIFACT}: the "
                       "headline could disagree with the record")

    results = man.get("results", {})
    if not isinstance(results, dict):
        bad.append("vac.json results is not an object")
        results = {}
    checks = results.get("checks", [])
    if not isinstance(checks, list) or not checks:
        bad.append("vac.json has no results.checks: nothing in this bundle is "
                   "verifiable")
        checks = []
    got = _recomputed(aj)
    seen_scopes: set[str] = set()
    for chk in checks:
        if not isinstance(chk, dict):
            bad.append(f"vac.json check is {type(chk).__name__}, not an object")
            continue
        art = chk.get("artifact", "")
        scope = art.split(".")[0] if _is_str(art) else ""
        if scope not in SCOPES:
            bad.append(f"check.artifact {art!r} is not a projection this "
                       "registry recomputes; the headline would bind to "
                       "evidence nobody checked")
        if scope in seen_scopes:
            bad.append(f"scope {scope!r} claimed by more than one check")
        seen_scopes.add(scope)
        expect = chk.get("expect", {})
        if not isinstance(expect, dict):
            bad.append(f"check {art!r}: expect is not an object")
            continue
        for k, v in expect.items():
            if k == "floor":
                want_f = round(derived_floor(aj), 4)
                if want_f != v:
                    bad.append(f"vac.json expect.floor={v}, artifact derives {want_f}")
            elif k not in got:
                bad.append(f"expect.{k} is not a recomputable field")
            elif got[k] != v:
                bad.append(f"expect.{k}={v} but assay.json recomputes {got[k]}")
    summary = results.get("summary", {})
    if not isinstance(summary, dict) or set(summary) != set(SCOPES):
        bad.append(f"summary scopes {sorted(summary) if isinstance(summary, dict) else summary!r}, "
                   f"expected {sorted(SCOPES)}")

    claim = man.get("claim", {})
    if not isinstance(claim, dict):
        bad.append("vac.json claim is not an object")
        claim = {}
    try:
        want_cap = capability_claim(aj)
    except (BundleShapeError, KeyError, TypeError, ValueError,
            ZeroDivisionError) as exc:
        want_cap = None
        bad.append(f"vac.json claim.capability cannot be derived from the "
                   f"artifact: {exc}")
    legacy_cap = (want_cap is not None and claim.get("capability") != want_cap
                  and legacy_capability_ok(aj, claim.get("capability")))
    if want_cap is not None and claim.get("capability") != want_cap and not legacy_cap:
        bad.append("vac.json claim.capability does not match the headline "
                   "derived from the artifact")

    # Whether the issuer was pinned is read from the manifest's own
    # limitations (the issuer's word, and the manifest rebuild below compares
    # that limitation against the one deadcheck would write).
    pinned = manifest_pinned(claim.get("limitations"))

    cert_path = base / "CERTIFICATE.md"
    if not cert_path.is_file():
        bad.append("CERTIFICATE.md missing: the manifest's first check renders it")
    else:
        try:
            if cert_path.read_text() not in certificate_texts(aj, pinned):
                bad.append("CERTIFICATE.md does not match a fresh render of "
                           "the artifact")
        except UnicodeDecodeError as exc:
            raise BundleShapeError(f"CERTIFICATE.md: cannot read: {exc}") from exc
        except (KeyError, TypeError, ValueError, ZeroDivisionError) as exc:
            # e.g. attack.evaded null: the page cannot be rendered, so it
            # cannot match. An explicit refusal, never a crash handler.
            bad.append(f"CERTIFICATE.md cannot be rendered from the artifact: {exc}")

    # The whole manifest, rebuilt. Catches what the targeted checks above do
    # not name: summary values, recipe ops, limitations, scope, subject,
    # protocol hashes, replay.
    proto = man.get("protocol")
    if (not isinstance(proto, dict) or not _is_str(proto.get("issuer"))
            or not _is_str(proto.get("issuer_commit"))):
        bad.append("vac.json protocol does not name an issuer and an issuer "
                   "commit")
        return bad
    from .certificate import issuer_violations
    bad_issuer = issuer_violations(proto["issuer"], proto["issuer_commit"], pinned)
    if bad_issuer:
        raise BundleShapeError(
            "vac.json " + "; ".join(bad_issuer) + ". Both are copied into the "
            "replay commands, so deadcheck only accepts the forms it writes.")
    art_path = base / ARTIFACT
    try:
        want = manifest_for(
            aj, commit=proto["issuer_commit"], pinned=pinned,
            issuer=proto["issuer"],
            assay_sha256=hashlib.sha256(art_path.read_bytes()).hexdigest(),
            evidence=man.get("evidence"))
    except (AssayError, BundleShapeError, KeyError, TypeError, ValueError,
            ZeroDivisionError) as exc:
        bad.append(f"vac.json cannot be rebuilt from the artifact: {exc}")
        return bad
    # Data is compared exactly; deadcheck's own prose is compared against
    # every wording a release has emitted (certificate.RELEASED_WORDING), so
    # an honest bundle from an older release keeps verifying after a reword
    # and forged prose still does not.
    cman, cwant = canonical_manifest(man), canonical_manifest(want)
    if legacy_cap and isinstance(cman.get("claim"), dict) and isinstance(cwant.get("claim"), dict):
        # The 4054b7e "earned -0%" headline, accepted above: compare the rest.
        cman["claim"]["capability"] = cwant["claim"].get("capability")
    pairs = []
    for key in sorted(set(cwant) | set(cman)):
        g, w = cman.get(key, _MISSING), cwant.get(key, _MISSING)
        if isinstance(g, dict) and isinstance(w, dict):
            # One line per second-level field, so a widened scope is not
            # hidden behind a stripped limitation in the same block.
            pairs += [(g.get(k, _MISSING), w.get(k, _MISSING), f"{key}.{k}")
                      for k in sorted(set(g) | set(w), key=str)]
        else:
            pairs.append((g, w, key))
    for g, w, key in pairs:
        if g != w:
            path, gs, ws = _first_diff(g, w, key)
            bad.append(f"vac.json {path} recorded {gs}, but deadcheck emits {ws} "
                       "for this artifact")
    return bad


def _check_body(target: pathlib.Path) -> tuple[int, str]:
    """Recompute one artifact or certificate directory. Returns (exit, report)."""
    from .certificate import ARTIFACT, PROJECTIONS, _project, certificate_texts

    art = target / ARTIFACT if target.is_dir() else target
    if art.exists() and art.is_dir():
        return 2, f"{art} is a directory, not an artifact"
    if not art.exists():
        return 2, f"no {art}"
    if target.is_dir() and not (target / "vac.json").exists():
        # A directory is a certificate, and a certificate without its
        # manifest has nothing hashed or closed: files beside the artifact
        # (a BADGE.md saying "VERIFIED") would ride along and the registry
        # rejects the same folder. Checking only the artifact is still
        # possible, and says so: pass the path to assay.json.
        return 2, (f"{target}: no vac.json, so this is not a certificate "
                   "directory and nothing in it is hashed. To check the "
                   f"artifact alone, pass the path to its {ARTIFACT}.")
    try:
        aj = _read_json(art)
    except BundleShapeError as exc:
        return 2, str(exc)
    if not isinstance(aj, dict):
        return 2, f"{art}: not a JSON object"

    try:
        bad = recompute(aj)
    except BundleShapeError as exc:
        return 2, f"{art}: {exc}"
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        # A malformed artifact is a refusal (exit 2), never a traceback that
        # shares exit 1 with "inconsistent".
        return 2, f"{art}: does not have the expected shape: {exc!r}"

    base = target if target.is_dir() else target.parent
    man_path = base / "vac.json"
    if man_path.exists():
        # A certificate: the same manifest check the registry runs.
        man = _read_json(man_path)
        try:
            bad += manifest_discrepancies(aj, man, base)
        except BundleShapeError as exc:
            return 2, f"vac.json or a file beside it is unreadable: {exc}"
        except (KeyError, TypeError, AttributeError, ValueError,
                IndexError) as exc:
            bad.append(f"vac.json or {ARTIFACT} does not have the expected "
                       f"shape: {exc!r}")
    else:
        # A bare artifact: check whatever derived files sit beside it.
        for fname, path in PROJECTIONS.items():
            pp = base / fname
            if pp.exists():
                try:
                    if _read_json(pp) != _project(aj, path):
                        bad.append(f"{fname} differs from {ARTIFACT}'s {'.'.join(path)}")
                except BundleShapeError as exc:
                    return 2, f"{fname} unreadable: {exc}"
                except (KeyError, TypeError) as exc:
                    bad.append(f"{fname} unreadable or path missing: {exc}")
        cert_path = base / "CERTIFICATE.md"
        if cert_path.exists():
            try:
                if cert_path.read_text() not in certificate_texts(aj, None):
                    bad.append("CERTIFICATE.md does not match a fresh render of "
                               "the artifact")
            except UnicodeDecodeError as exc:
                return 2, f"CERTIFICATE.md: cannot read: {exc}"
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                bad.append(f"CERTIFICATE.md cannot be read: {exc!r}")

    n = len(aj.get("classes", [])) if isinstance(aj.get("classes"), list) else 0
    if n == 0:
        # "consistent -- 0/0" is vacuously true and reads as a pass. A bundle
        # with no classes measured nothing, and the exit code has to say so.
        # Say EMPTY first, and keep any other discrepancy found on the way.
        # The em dash in EMPTY is the existing wording, kept so the shipped
        # test still matches.
        return 1, "\n".join(
            [f"EMPTY — {art.name} records zero defect classes. Nothing "
             "was measured, so nothing can be consistent."]
            + [f"  {b}" for b in bad])
    if bad:
        lines = [f"INCONSISTENT — {len(bad)} discrepanc"
                 f"{'y' if len(bad) == 1 else 'ies'} in {art.name}"]
        if all(b.startswith(NOT_ESTABLISHED) for b in bad):
            lines = [f"NOT ESTABLISHED: {len(bad)} recorded verdict"
                     f"{'' if len(bad) == 1 else 's'} in {art.name}"]
        lines += [f"  {b}" for b in bad]
        if all(b.startswith(NOT_ESTABLISHED) for b in bad):
            lines.append("  the counts are consistent, but they do not establish the "
                         "verdicts named above under the policy the bundle states")
        else:
            lines.append("  this bundle's derived numbers do not follow from its "
                         "own recorded counts")
        return 1, "\n".join(lines)
    note = ("" if man_path.exists() else
            "\n  bare artifact: no vac.json beside it, so no manifest, hashes "
            "or closed file list were checked.")
    kind, _pin, missing = page_info(aj, man if man_path.exists() else None, base)
    if kind == "legacy":
        note += "\n  " + legacy_note(missing)
    from .certificate import CONTROL_POLICY_V1_NOTE, control_policy_v1_misleads
    if man_path.exists() and control_policy_v1_misleads(aj, man):
        note += "\n  " + CONTROL_POLICY_V1_NOTE
    return 0, (f"consistent — {n}/{n} classes recomputed identical\n"
               "  the derived values this command re-checks follow from the "
               "recorded counts. This is\n  internal consistency, not an "
               "independent re-run: predicates are not in the bundle." + note)


def check(target: pathlib.Path) -> tuple[int, str]:
    """Recompute one artifact or certificate directory. Returns (exit, report).

    Never raises: a crash is reported as exit 2 so this entry point and
    `python -m deadcheck.recompute` agree with `deadcheck recompute`.
    """
    try:
        return _check_body(target)
    except BundleShapeError as exc:
        return 2, str(exc)
    except (OSError, UnicodeDecodeError, RecursionError, ValueError,
            TypeError, KeyError, AttributeError, IndexError,
            OverflowError) as exc:
        return 2, f"{target}: {type(exc).__name__}: {exc}"
    except Exception as exc:                              # noqa: BLE001
        # The library contract is "never raises". Anything else is still a
        # crash, and a crash is exit 2, never a pass.
        return 2, f"{target}: internal error: {type(exc).__name__}: {exc}"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    worst = 0
    for a in args:
        try:
            code, report = check(pathlib.Path(a))
        except Exception as exc:                          # noqa: BLE001
            print(f"deadcheck recompute: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            code, report = 2, f"{a}: internal error ({type(exc).__name__})"
        print(report)
        worst = max(worst, code)
    return worst


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:                              # noqa: BLE001
        print(f"deadcheck recompute: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        raise SystemExit(2)
