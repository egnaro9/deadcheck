"""Verify a certificate bundle from its own bytes, trusting nothing derived.

Used by both `deadcheck recompute` and `deadcheck registry`, so the two can
never disagree about a bundle. A bundle passes only when:

  CLOSED      the directory holds exactly the bundle files, each a regular
              file (no symlinks, FIFOs, devices or subdirectories), each under
              a size cap, each canonical JSON (or the rendered page);
  SHAPED      assay.json has exactly the keys and types `certify` writes;
  RE-DERIVED  every derived field is recomputed from the raw counts and the
              recorded policy: separation, decoration, untested, each class's
              covering checkpoints, covered flag, best separation and best
              hits, the residual, undeclared and unmeasured classes, every
              probe's coverage, the floor, difficulty, cheap classes and best
              probe, the evasion rate and the power block;
  BOUNDED     every count is bounded by the recorded specimen list: per
              checkpoint denominators, class sizes, caught plus uncaught equal
              to the defective count, caught within what the checkpoints
              detected, evaded ids that are defective specimens, evasion ids
              from the declared battery, agreement rows typed and in range;
  RE-HASHED   every evidence hash matches the bytes on disk;
  REBUILT     CERTIFICATE.md, both projections and the whole of vac.json are
              regenerated from assay.json and must be equal byte for byte.

WHAT THIS CANNOT DO. Every check above is arithmetic over numbers the issuer
recorded. A forger who invents raw hit counts and re-derives everything from
them produces a bundle that passes here. So the raw counts, the issuer name,
the commit and the rubric kind are the issuer's word, and the board, the page
and the recompute output say so. Only `deadcheck replay` (deadcheck.replay),
which re-runs the rubric on the public pack from the verifier's own checkout at
the stamped commit, turns a row from issuer-reported into replayed.

Nothing here imports or runs anything found in a bundle.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import re
import stat

from .assay import class_verdict
from .model import RUBRIC_KINDS, AssayError, CoveragePolicy

MAX_BYTES = 16 * 1024 * 1024
ISSUER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}|v\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.]+)?")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX16 = re.compile(r"[0-9a-f]{16}")
_ID = re.compile(r"[a-z0-9][a-z0-9_]*")
TOL = 1e-4


class BundleError(Exception):
    """One reason a bundle is rejected."""


# ---------------------------------------------------------------- reading

def _read_regular(d: pathlib.Path, name: str) -> bytes:
    p = d / name
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        raise BundleError(f"missing: {name}") from None
    if stat.S_ISLNK(st.st_mode):
        raise BundleError(f"{name} is a symlink; a bundle holds its own bytes")
    if not stat.S_ISREG(st.st_mode):
        raise BundleError(f"{name} is not a regular file")
    if st.st_size > MAX_BYTES:
        raise BundleError(f"{name} is {st.st_size} bytes, over the {MAX_BYTES} cap")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(p, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BundleError(f"{name} changed type while being read")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > MAX_BYTES:
                raise BundleError(f"{name} grew past the {MAX_BYTES} cap")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise BundleError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _bad_constant(name):
    raise BundleError(f"non-finite number {name} in JSON")


def strict_json(name: str, raw: bytes):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleError(f"{name} is not UTF-8: {exc}") from None
    try:
        return json.loads(text, object_pairs_hook=_no_dupes,
                          parse_constant=_bad_constant)
    except BundleError:
        raise
    except RecursionError:
        raise BundleError(f"{name} nests too deeply to be a bundle file") from None
    except ValueError as exc:
        raise BundleError(f"{name} is not valid JSON: {exc}") from None


# ---------------------------------------------------------------- shapes

def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_num(x) -> bool:
    return (isinstance(x, (int, float)) and not isinstance(x, bool)
            and math.isfinite(x))


def _is_id(x) -> bool:
    return isinstance(x, str) and bool(_ID.fullmatch(x))


def _obj(x, keys: set[str], where: str) -> dict:
    if not isinstance(x, dict):
        raise BundleError(f"{where} must be an object, not {type(x).__name__}")
    if set(x) != keys:
        raise BundleError(f"{where} keys differ from what certify writes: "
                          f"unexpected {sorted(set(x) - keys)}, missing "
                          f"{sorted(keys - set(x))}")
    return x


def _list(x, where: str) -> list:
    if not isinstance(x, list):
        raise BundleError(f"{where} must be a list, not {type(x).__name__}")
    return x


def _ids(x, where: str) -> list[str]:
    _list(x, where)
    if not all(_is_id(v) for v in x):
        raise BundleError(f"{where} must hold lowercase snake_case ids")
    return x


def _pair(x, where: str) -> tuple[int, int]:
    if (not isinstance(x, list) or len(x) != 2 or not all(_is_int(v) for v in x)
            or x[0] < 0 or x[1] < 0 or x[0] > x[1]):
        raise BundleError(f"{where} must be [hits, n] with 0 <= hits <= n, got {x!r}")
    return x[0], x[1]


_TOP = {"schema", "rubric_id", "rubric_kind", "specimen_set_id", "material_sha",
        "specimens", "provenance", "policy", "classes", "checkpoints", "residual", "undeclared_classes",
        "unmeasured_targets", "calibration", "attack", "power", "agreement"}
_CLASS = {"defect_class", "n_specimens", "covered", "covered_n", "uncovered_n",
          "claimed", "best_separation", "best_hits", "covering_checkpoints",
          "claimers"}
_CP = {"checkpoint_id", "targets", "detection", "false_alarms", "off_target",
       "separation", "decoration", "decoration_n", "untested"}
_CAL = {"floor", "difficulty", "best_probe", "cheap_classes", "probes"}
_ATT = {"n_caught", "n_uncaught", "evasion_rate", "searched_up_to",
        "exhaustive", "evaded", "battery", "max_combined"}
_AGREE = {"checkpoint_id", "verdict", "raters", "n_specimens", "kappa_human"}
_AGREE_VERDICTS = ("sound", "ambiguous", "misimplemented", "inconclusive")


def recompute(aj) -> list[str]:
    """Every reason assay.json's derived fields do not follow from its raw
    counts. Shape errors stop the walk (later checks would read garbage);
    arithmetic disagreements are all collected."""
    from .calibration import NAIVE_PROBES
    from .certificate import SCHEMA, power_block

    bad: list[str] = []
    try:
        _obj(aj, _TOP, "assay.json")
        if aj["schema"] != SCHEMA:
            raise BundleError(f"assay.json schema {aj['schema']!r}; this verifier "
                              f"reads schema {SCHEMA}. Reissue the bundle.")
        for k in ("rubric_id", "specimen_set_id"):
            if not _is_id(aj[k]):
                raise BundleError(f"{k} must be a snake_case id")
        if aj["rubric_kind"] not in RUBRIC_KINDS:
            raise BundleError(f"rubric_kind must be one of {RUBRIC_KINDS}")
        if not isinstance(aj["material_sha"], str) or not HEX16.fullmatch(aj["material_sha"]):
            raise BundleError("material_sha must be 16 lowercase hex digits")
        pol = _obj(aj["policy"], {"min_separation", "max_false_alarm_rate"}, "policy")
        if not all(_is_num(v) for v in pol.values()):
            raise BundleError("policy values must be numbers")
        try:
            policy = CoveragePolicy(pol["min_separation"], pol["max_false_alarm_rate"])
        except AssayError as exc:
            raise BundleError(f"policy out of range: {exc}") from None

        # ---- provenance: declared specs, shape only (replay acts on them)
        from .certificate import SPEC_RE
        prov = _obj(aj["provenance"], {"rubric", "pack", "evasions"}, "provenance")
        for k, v in prov.items():
            if v is not None and not (isinstance(v, str) and SPEC_RE.fullmatch(v)):
                raise BundleError(f"provenance.{k} must be null or a module:attribute spec")

        # ---- the specimen list: every denominator is checked against it
        from .model import fingerprint_rows
        rows = _list(aj["specimens"], "specimens")
        if not rows:
            raise BundleError("specimens: empty list")
        spec_defects: dict[str, frozenset[str]] = {}
        order = []
        for i, r in enumerate(rows):
            _obj(r, {"specimen_id", "defects", "sha256"}, f"specimens[{i}]")
            sid = r["specimen_id"]
            if not _is_id(sid) or sid in spec_defects:
                raise BundleError(f"specimens[{i}] id malformed or duplicated")
            dd = _ids(r["defects"], f"specimen {sid} defects")
            if dd != sorted(set(dd)):
                raise BundleError(f"specimen {sid}: defects must be sorted and unique")
            if not isinstance(r["sha256"], str) or not HEX64.fullmatch(r["sha256"]):
                raise BundleError(f"specimen {sid}: sha256 must be 64 lowercase hex")
            spec_defects[sid] = frozenset(dd)
            order.append(sid)
        if order != sorted(order):
            raise BundleError("specimens are not in sorted order")
        want_sha = fingerprint_rows((r["specimen_id"], tuple(r["defects"]), r["sha256"])
                                    for r in rows)
        if aj["material_sha"] != want_sha:
            bad.append(f"material_sha {aj['material_sha']} is not the fingerprint "
                       f"of the specimen list ({want_sha})")
        clean_ids = [k for k, v in spec_defects.items() if not v]
        defective_ids = [k for k, v in spec_defects.items() if v]
        class_sizes: dict[str, int] = {}
        for v in spec_defects.values():
            for c in v:
                class_sizes[c] = class_sizes.get(c, 0) + 1

        # ---- checkpoints
        cps = _list(aj["checkpoints"], "checkpoints")
        if not cps:
            raise BundleError("no checkpoints")
        by_id: dict[str, dict] = {}
        n_clean = None
        for i, c in enumerate(cps):
            _obj(c, _CP, f"checkpoints[{i}]")
            cid = c["checkpoint_id"]
            if not _is_id(cid) or cid in by_id:
                raise BundleError(f"checkpoints[{i}] id {cid!r} missing, malformed or duplicated")
            by_id[cid] = c
            tg = _ids(c["targets"], f"checkpoint {cid} targets")
            if not tg or tg != sorted(set(tg)):
                raise BundleError(f"checkpoint {cid}: targets must be non-empty, sorted, unique")
            det = _pair(c["detection"], f"checkpoint {cid} detection")
            fa = _pair(c["false_alarms"], f"checkpoint {cid} false_alarms")
            off = _pair(c["off_target"], f"checkpoint {cid} off_target")
            n_tgt = sum(1 for v in spec_defects.values() if v & set(tg))
            n_off = sum(1 for v in spec_defects.values() if v and not v & set(tg))
            if (det[1], fa[1], off[1]) != (n_tgt, len(clean_ids), n_off):
                bad.append(f"checkpoint {cid}: denominators target/clean/off-target "
                           f"{det[1]}/{fa[1]}/{off[1]}, the specimen list gives "
                           f"{n_tgt}/{len(clean_ids)}/{n_off}")
            if not _is_num(c["separation"]) or not isinstance(c["decoration"], bool) \
                    or not isinstance(c["untested"], bool) or not _is_int(c["decoration_n"]):
                raise BundleError(f"checkpoint {cid}: wrong field types")
            if n_clean is None:
                n_clean = fa[1]
            elif fa[1] != n_clean:
                bad.append(f"checkpoint {cid}: {fa[1]} clean specimens, others "
                           f"record {n_clean}; one material has one clean count")
            want = (det[0] / det[1] if det[1] else 0.0) - (fa[0] / fa[1] if fa[1] else 0.0)
            if abs(want - c["separation"]) > TOL:
                bad.append(f"checkpoint {cid}: separation recorded "
                           f"{c['separation']:+.4f}, counts give {want:+.4f}")
            if c["decoration"] != (want <= 0):
                bad.append(f"checkpoint {cid}: decoration recorded "
                           f"{c['decoration']}, separation {want:+.4f} implies "
                           f"{want <= 0}")
            if c["decoration_n"] != int(c["decoration"]):
                bad.append(f"checkpoint {cid}: decoration_n disagrees with decoration")
            if c["untested"] != (det[1] == 0):
                bad.append(f"checkpoint {cid}: untested recorded {c['untested']}, "
                           f"but it has {det[1]} target specimen(s)")
        if not n_clean:
            bad.append("zero clean specimens: no false-alarm rate is measurable")

        # ---- classes, re-derived from counts plus policy
        classes = _list(aj["classes"], "classes")
        if not classes:
            raise BundleError("bundle measured nothing: zero defect classes")
        names: list[str] = []
        per_class: dict[str, tuple[int, dict[str, int]]] = {}
        for i, c in enumerate(classes):
            _obj(c, _CLASS, f"classes[{i}]")
            name = c["defect_class"]
            if not _is_id(name) or name in names:
                raise BundleError(f"classes[{i}] name {name!r} malformed or duplicated")
            names.append(name)
            n = c["n_specimens"]
            if not _is_int(n) or n < 1:
                raise BundleError(f"class {name}: n_specimens must be a positive int")
            for k in ("covered", "claimed"):
                if not isinstance(c[k], bool):
                    raise BundleError(f"class {name}: {k} must be a bool")
            for k in ("covered_n", "uncovered_n", "best_hits"):
                if not _is_int(c[k]):
                    raise BundleError(f"class {name}: {k} must be an int")
            if not _is_num(c["best_separation"]):
                raise BundleError(f"class {name}: best_separation must be a number")
            _ids(c["covering_checkpoints"], f"class {name} covering_checkpoints")
            hits: dict[str, int] = {}
            for j, cl in enumerate(_list(c["claimers"], f"class {name} claimers")):
                _obj(cl, {"checkpoint_id", "hits"}, f"class {name} claimers[{j}]")
                cid = cl["checkpoint_id"]
                if cid not in by_id or cid in hits:
                    raise BundleError(f"class {name}: claimer {cid!r} unknown or repeated")
                if not _is_int(cl["hits"]) or not 0 <= cl["hits"] <= n:
                    raise BundleError(f"class {name}: claimer {cid} hits must be 0..{n}")
                hits[cid] = cl["hits"]
            per_class[name] = (n, hits)
        if names != sorted(names):
            bad.append("classes are not in sorted order")
        if {k: per_class[k][0] for k in names} != class_sizes:
            bad.append(f"class sizes {{{', '.join(f'{k}: {per_class[k][0]}' for k in names)}}} "
                       "do not match the specimen list's labels")

        for c in classes:
            name = c["defect_class"]
            n, hits = per_class[name]
            want_claimers = sorted(cid for cid, cp in by_id.items() if name in cp["targets"])
            if sorted(hits) != want_claimers:
                bad.append(f"class {name}: claimers {sorted(hits)} are not the "
                           f"checkpoints that target it {want_claimers}")
                continue
            fas = {cid: tuple(by_id[cid]["false_alarms"]) for cid in hits}
            covering, best, best_hits = class_verdict(
                sorted(hits.items()), n, fas, policy)
            if list(covering) != c["covering_checkpoints"]:
                bad.append(f"class {name}: covering_checkpoints recorded "
                           f"{c['covering_checkpoints']}, counts and policy give "
                           f"{list(covering)}")
            if c["covered"] != bool(covering):
                bad.append(f"class {name}: covered recorded {c['covered']}, counts "
                           f"and policy give {bool(covering)}")
            if (c["covered_n"], c["uncovered_n"]) != (int(c["covered"]), int(not c["covered"])):
                bad.append(f"class {name}: covered_n/uncovered_n disagree with covered")
            if c["claimed"] != bool(hits):
                bad.append(f"class {name}: claimed recorded {c['claimed']}, "
                           f"{len(hits)} claimer(s)")
            if c["best_hits"] != best_hits or abs(c["best_separation"] - best) > TOL:
                bad.append(f"class {name}: best recorded {c['best_hits']} hits at "
                           f"{c['best_separation']:+.4f}, counts give {best_hits} "
                           f"at {best:+.4f}")
            for cid, h in hits.items():
                cp = by_id[cid]
                if cp["targets"] == [name] and list(cp["detection"]) != [h, n]:
                    bad.append(f"checkpoint {cid}: detection {cp['detection']} "
                               f"disagrees with its only class {name} ({h} of {n})")

        for cid, cp in by_id.items():
            mine = [per_class[t] for t in cp["targets"] if t in per_class]
            if len(mine) != len(cp["targets"]) or len(mine) < 2:
                continue
            det_h, det_n = cp["detection"]
            ns = [n for n, _ in mine]
            hs = [hm.get(cid, 0) for _, hm in mine]
            if not (max(ns) <= det_n <= sum(ns) and max(hs) <= det_h <= sum(hs)):
                bad.append(f"checkpoint {cid}: detection {cp['detection']} cannot "
                           f"follow from its classes' counts")

        residual = _ids(aj["residual"], "residual")
        want = [c["defect_class"] for c in classes if not c["covered"]]
        if residual != want:
            bad.append(f"residual recorded {residual}, covered flags give {want}")
        und = _ids(aj["undeclared_classes"], "undeclared_classes")
        want = sorted(n for n in names if not per_class[n][1])
        if und != want:
            bad.append(f"undeclared_classes recorded {und}, claimers give {want}")
        unm = _ids(aj["unmeasured_targets"], "unmeasured_targets")
        want = sorted({t for cp in by_id.values() for t in cp["targets"]} - set(names))
        if unm != want:
            bad.append(f"unmeasured_targets recorded {unm}, targets give {want}")

        # ---- calibration
        cal = _obj(aj["calibration"], _CAL, "calibration")
        probes = _list(cal["probes"], "calibration.probes")
        want_ids = [p.id for p in NAIVE_PROBES]
        got_ids = []
        for i, p in enumerate(probes):
            _obj(p, {"probe_id", "coverage", "covered_classes"}, f"probes[{i}]")
            got_ids.append(p["probe_id"])
        if got_ids != want_ids:
            raise BundleError(f"probe battery recorded {got_ids}; this verifier's "
                              f"battery is {want_ids}. A floor from a partial "
                              "battery is not a floor")
        cheap: set[str] = set()
        best_cov, best_probe = None, ""
        for p in probes:
            cc = _ids(p["covered_classes"], f"probe {p['probe_id']} covered_classes")
            if cc != sorted(set(cc)) or not set(cc) <= set(names):
                bad.append(f"probe {p['probe_id']}: covered_classes {cc} must be "
                           "sorted, unique and present in the material")
            if not _is_num(p["coverage"]):
                raise BundleError(f"probe {p['probe_id']}: coverage must be a number")
            want_cov = round(len(set(cc) & set(names)) / len(names), 4)
            if abs(want_cov - p["coverage"]) > TOL:
                bad.append(f"probe {p['probe_id']}: coverage recorded "
                           f"{p['coverage']}, its covered classes give {want_cov}")
            cheap.update(cc)
            if best_cov is None or want_cov > best_cov:
                best_cov, best_probe = want_cov, p["probe_id"]
        for k in ("floor", "difficulty"):
            if not _is_num(cal[k]):
                raise BundleError(f"calibration.{k} must be a number")
        if abs(best_cov - cal["floor"]) > TOL:
            bad.append(f"floor recorded {cal['floor']:.4f}, best probe gives {best_cov:.4f}")
        if abs(round(1 - best_cov, 4) - cal["difficulty"]) > TOL:
            bad.append(f"difficulty recorded {cal['difficulty']:.4f}, 1 - floor "
                       f"gives {1 - best_cov:.4f}")
        if cal["best_probe"] != best_probe:
            bad.append(f"best_probe recorded {cal['best_probe']!r}, coverage gives {best_probe!r}")
        if _ids(cal["cheap_classes"], "cheap_classes") != sorted(cheap):
            bad.append(f"cheap_classes recorded {cal['cheap_classes']}, probes "
                       f"give {sorted(cheap)}")

        # ---- attack, bounded by the specimen list and the declared battery
        att = aj["attack"]
        if att is not None:
            _obj(att, _ATT, "attack")
            for k in ("n_caught", "n_uncaught", "searched_up_to", "max_combined"):
                if not _is_int(att[k]) or att[k] < 0:
                    raise BundleError(f"attack.{k} must be a non-negative int")
            if not isinstance(att["exhaustive"], bool) or not _is_num(att["evasion_rate"]):
                raise BundleError("attack: wrong field types")
            battery = _list(att["battery"], "attack.battery")
            if not battery or not all(isinstance(b, str) and b and b.isprintable()
                                      and len(b) <= 100 for b in battery) \
                    or len(set(battery)) != len(battery):
                raise BundleError("attack.battery must be a non-empty list of unique "
                                  "printable evasion ids")
            if att["max_combined"] < 1:
                raise BundleError("attack.max_combined must be at least 1")
            want_up = min(att["max_combined"], len(battery))
            if att["searched_up_to"] != want_up or att["exhaustive"] != (want_up >= len(battery)):
                bad.append(f"attack: searched_up_to {att['searched_up_to']} / exhaustive "
                           f"{att['exhaustive']} do not follow from a battery of "
                           f"{len(battery)} capped at {att['max_combined']}")
            n_def = len(defective_ids)
            if att["n_caught"] + att["n_uncaught"] != n_def:
                bad.append(f"attack: {att['n_caught']} caught + {att['n_uncaught']} "
                           f"uncaught, but the specimen list has {n_def} defective")
            # each checkpoint's detections are caught specimens, so the caught
            # count is at least the largest of them and at most what any
            # checkpoint could reach. Inside those bounds the exact figure is
            # the issuer's word; only `deadcheck replay` re-earns it.
            floor_caught = max((by_id[c]["detection"][0] for c in by_id), default=0)
            reachable = sum(1 for v in spec_defects.values()
                            if v and any(v & set(cp["targets"]) for cp in by_id.values()))
            # caught is the union of the checkpoints' detected sets, so it is
            # also at most their sum
            reachable = min(reachable, sum(by_id[c]["detection"][0] for c in by_id))
            if not floor_caught <= att["n_caught"] <= reachable:
                bad.append(f"attack: {att['n_caught']} caught, but the counts give "
                           f"between {floor_caught} and {reachable}")
            ev = _list(att["evaded"], "attack.evaded")
            seen = set()
            for i, e in enumerate(ev):
                _obj(e, {"specimen_id", "evasion_ids"}, f"attack.evaded[{i}]")
                sid = e["specimen_id"]
                if not _is_id(sid) or sid in seen:
                    raise BundleError("attack.evaded specimen ids must be unique ids")
                if not spec_defects.get(sid):
                    bad.append(f"attack.evaded names {sid!r}, which is not a "
                               "defective specimen in the list")
                seen.add(sid)
                eids = _list(e["evasion_ids"], f"attack.evaded[{i}].evasion_ids")
                if (not eids or len(eids) > att["searched_up_to"]
                        or len(set(eids)) != len(eids)
                        or not all(isinstance(x, str) and x in battery for x in eids)):
                    bad.append(f"attack.evaded[{i}]: evasion ids must be 1 to "
                               f"{att['searched_up_to']} distinct ids from the battery")
            if len(ev) > att["n_caught"]:
                bad.append(f"attack: {len(ev)} evaded of {att['n_caught']} caught")
            want = round(len(ev) / att["n_caught"], 4) if att["n_caught"] else 0.0
            if abs(want - att["evasion_rate"]) > TOL:
                bad.append(f"evasion_rate recorded {att['evasion_rate']:.4f}, "
                           f"{len(ev)}/{att['n_caught']} gives {want:.4f}")

        # ---- power, recomputed with Wilson from the re-derived best hits
        try:
            want_power = power_block(classes, policy.min_separation)
        except AssayError as exc:
            raise BundleError(f"power: {exc}") from None
        if aj["power"] != want_power:
            bad.append("power block does not follow from the class counts "
                       f"(recomputed underpowered: {want_power['underpowered']})")

        from .agreement import SUBSTANTIAL
        for i, a in enumerate(_list(aj["agreement"], "agreement")):
            _obj(a, _AGREE, f"agreement[{i}]")
            raters = a["raters"]
            if (a["verdict"] not in _AGREE_VERDICTS or a["checkpoint_id"] not in by_id
                    or not isinstance(raters, list) or len(raters) < 2
                    or len(set(map(str, raters))) != len(raters)
                    or not all(isinstance(r, str) and r and r.isprintable() for r in raters)
                    or not _is_int(a["n_specimens"])
                    or not 2 <= a["n_specimens"] <= len(spec_defects)
                    or not (a["kappa_human"] is None
                            or (_is_num(a["kappa_human"]) and -1 <= a["kappa_human"] <= 1))):
                raise BundleError(f"agreement[{i}]: malformed row")
            k = a["kappa_human"]
            agree_h = k is not None and k >= SUBSTANTIAL
            if a["verdict"] in ("sound", "misimplemented") and not agree_h:
                bad.append(f"agreement[{i}]: verdict {a['verdict']} needs human kappa "
                           f">= {SUBSTANTIAL}, recorded {k}")
            if a["verdict"] == "ambiguous" and agree_h:
                bad.append(f"agreement[{i}]: verdict ambiguous with human kappa {k}")
    except BundleError as exc:
        bad.append(str(exc))
    return bad


# ---------------------------------------------------------------- the bundle

def check_bundle(d: pathlib.Path) -> tuple[dict | None, dict | None, list[str]]:
    """(assay, manifest, reasons). Empty reasons means the bundle verifies."""
    try:
        return _check_bundle(d)
    except BundleError as exc:
        return None, None, [str(exc)]
    except Exception as exc:                          # noqa: BLE001
        # A verifier bug on hostile input must still reject, never accept
        # and never abort the board.
        return None, None, [f"verifier could not read this bundle: "
                            f"{type(exc).__name__}: {exc}"]


def _check_bundle(d: pathlib.Path):
    from .certificate import (ARTIFACT, BUNDLE_FILES, EVIDENCE_FILES, PROJECTIONS,
                              _project, build_manifest, canonical_json, render)
    reasons: list[str] = []
    if not d.is_dir():
        raise BundleError(f"{d} is not a directory")

    # CLOSED: exactly the bundle files, all regular.
    entries = {}
    with os.scandir(d) as it:
        for e in it:
            entries[e.name] = e
    for name in sorted(set(entries) - BUNDLE_FILES):
        e = entries[name]
        kind = ("directory" if e.is_dir(follow_symlinks=False) else
                "symlink" if e.is_symlink() else
                "file" if e.is_file(follow_symlinks=False) else "special file")
        reasons.append(f"unexpected {kind} in bundle: {name}")
    raw: dict[str, bytes] = {}
    for name in sorted(BUNDLE_FILES):
        try:
            raw[name] = _read_regular(d, name)
        except BundleError as exc:
            reasons.append(str(exc))
    if "vac.json" not in raw or ARTIFACT not in raw:
        return None, None, reasons

    try:
        man = strict_json("vac.json", raw["vac.json"])
        aj = strict_json(ARTIFACT, raw[ARTIFACT])
    except BundleError as exc:
        return None, None, [*reasons, str(exc)]
    if not isinstance(man, dict):
        return None, None, [*reasons, "vac.json must be an object"]

    # RE-HASHED: compare the manifest's evidence list with the bytes on disk.
    ev = man.get("evidence")
    if not isinstance(ev, list):
        reasons.append("vac.json evidence must be a list")
        ev = []
    listed = []
    for i, e in enumerate(ev):
        if not isinstance(e, dict) or set(e) != {"path", "sha256"} \
                or not isinstance(e["path"], str) or not isinstance(e["sha256"], str):
            reasons.append(f"evidence[{i}] must be {{path, sha256}} strings")
            continue
        path, sha = e["path"], e["sha256"]
        listed.append(path)
        if path not in EVIDENCE_FILES:
            reasons.append(f"evidence path is not a bundle file: {path!r}"
                           + (" (escapes the bundle)" if (".." in path or path.startswith("/")) else ""))
            continue
        if not HEX64.fullmatch(sha):
            reasons.append(f"evidence sha256 for {path} is not 64 lowercase hex digits")
            continue
        if path in raw and hashlib.sha256(raw[path]).hexdigest() != sha:
            reasons.append(f"evidence changed since issue: {path}")
    for name in EVIDENCE_FILES:
        if name not in listed and name in raw:
            reasons.append(f"file present but not in evidence: {name}")
    if len(listed) != len(set(listed)):
        reasons.append("evidence lists a file more than once")

    # RE-DERIVED
    bad = recompute(aj)
    if bad:
        return None, None, [*reasons, *bad]

    # REBUILT: canonical bytes for every derived file and the manifest.
    if raw[ARTIFACT].decode() != canonical_json(aj):
        reasons.append(f"{ARTIFACT} is not in the canonical form certify writes")
    for fname, path in PROJECTIONS.items():
        if fname in raw and raw[fname].decode("utf-8", "replace") != canonical_json(_project(aj, path)):
            reasons.append(f"{fname} is not {'.'.join(path)} of {ARTIFACT}: the "
                           "headline could disagree with the record")
    if "CERTIFICATE.md" in raw and raw["CERTIFICATE.md"].decode("utf-8", "replace") != render(aj):
        reasons.append("CERTIFICATE.md does not match the page assay.json renders "
                       "to: the human-readable face disagrees with the record")

    proto = man.get("protocol") if isinstance(man.get("protocol"), dict) else {}
    issuer, commit = proto.get("issuer"), proto.get("issuer_commit")
    if not isinstance(issuer, str) or not ISSUER_RE.fullmatch(issuer):
        reasons.append(f"protocol.issuer {issuer!r} is not an owner/repo name")
        issuer = issuer if isinstance(issuer, str) else ""
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        reasons.append(f"protocol.issuer_commit {commit!r} is neither a full "
                       "40-hex commit nor a vX.Y.Z release")
        commit = commit if isinstance(commit, str) else ""
    pinned = bool(re.fullmatch(r"[0-9a-f]{40}", commit))
    good_ev = [{"path": n, "sha256": hashlib.sha256(raw[n]).hexdigest()}
               for n in EVIDENCE_FILES if n in raw]
    want = build_manifest(aj, good_ev, issuer, commit, pinned)
    for k in sorted(set(want) | set(man)):
        if k == "evidence":
            continue
        if man.get(k) != want.get(k):
            if k == "claim":
                reasons.append("vac.json claim (headline or limitations) does not "
                               "follow from assay.json")
            elif k == "results":
                reasons.append("vac.json results (summary or expect) do not "
                               "follow from assay.json")
            else:
                reasons.append(f"vac.json {k!r} differs from what this bundle's "
                               "assay.json produces")
    if raw["vac.json"].decode("utf-8", "replace") != canonical_json(man, sort_keys=False):
        reasons.append("vac.json is not in the canonical form certify writes")
    return aj, man, reasons
