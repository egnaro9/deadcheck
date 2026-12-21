"""Layer 5: a certificate whose numbers anyone can re-check offline.

What the re-check proves is internal consistency: every derived number, the
headline and the whole manifest follow from the raw counts in assay.json. The
bundle is not signed, so it does not prove who issued it, and the raw counts
and the self-declared fields (rubric_id, rubric_kind, specimen_set_id,
material_sha, policy, issuer, issuer_commit) are the issuer's word.

Emits a Capability Evidence Bundle in the vac-protocol v0.2 shape, so the
existing offline verifier reads it. deadcheck still has no dependencies: this
writes the format, it does not import the protocol.

Three properties are inherited from that format deliberately.

  NO WALL CLOCK. Every field derives from the inputs or from git, so
  re-emission is byte-identical and a diff means something changed.

  CLOSED EVIDENCE. Every sibling of vac.json is listed and hashed, so a file
  added after issue breaks verification instead of riding along unnoticed.

  THE SUMMARY IS RECOMPUTABLE. `expect` and `summary` hold only numbers a
  verifier can derive from assay.json itself, and deadcheck's own verifiers
  rebuild the whole manifest from the artifact and compare it. The headline
  is derived; the raw counts it is derived from are what the issuer recorded.

And one guard this layer adds, which is the reason the certificate means
anything: **it refuses to issue against uncalibrated material.** A coverage
number from a specimen set a naive probe can already reach is not interpretable,
so rating it would be publishing a figure nobody can read. The floor travels in
the claim either way.
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import subprocess
from dataclasses import dataclass

from .adversary import AttackReport
from .agreement import AgreementResult
from .assay import Assay
from .calibration import Calibration, earned
from .power import power as _power
from .model import AssayError, Rubric, SpecimenSet

VAC_VERSION = "0.2"
# SPEC.md 3.7: "the profile an issuer can use without being us". The issuer
# supplies rows and a recipe from a closed op set, and the verifier recomputes
# every declared number. The first draft invented a profile name and the real
# verifier rejected it; the claim that it "reads" these bundles had never been
# run.
PROFILE = "rows-aggregate-v1"
ARTIFACT = "assay.json"          # the full record; every projection derives from it
# VAC binds ONE scope per artifact, and the real verifier refused two checks
# sharing 'assay'. So the two row sets are emitted as projections of the full
# record, each the artifact of its own check with its own scope. My verifiers
# confirm each projection is byte-derivable from assay.json, so the split
# cannot be used to make the headline disagree with the record.
# filename -> path into assay.json. The full record is itself a check's
# artifact (rows_key "classes"), so it is READ, not merely listed: the real
# verifier refused a bundle whose evidence included a file no check read.
PROJECTIONS = {"checkpoints.json": ("checkpoints",),
               "probes.json": ("calibration", "probes")}
SCOPES = ("assay",) + tuple(f.split(".")[0] for f in PROJECTIONS)
SCOPE = SCOPES[0]


def _project(aj: dict, path: tuple[str, ...]):
    node = aj
    for k in path:
        node = node[k]
    return node

# The wording v0.1.0 wrote. It says a nonzero floor is
# always refused, which is false for a bundle issued with allow_uncalibrated.
_CONTROL_POLICY_V1 = (
    "the specimen set is calibrated before any rubric is scored against it: a "
    "battery of deliberately naive probes, including a DETERMINISTIC COIN "
    "FLIP, is run over the same material, and the best coverage any of them "
    "reaches is published as the floor. A defect class a coin flip can cover "
    "tests nothing, so this certificate is refused when the floor is nonzero. "
    "Every score below is reported with the floor beside it and with the "
    "earned figure, which is coverage with the floor subtracted out")

_CONTROL_POLICY = (
    "the specimen set is calibrated before any rubric is scored against it: a "
    "battery of deliberately naive probes, including a DETERMINISTIC COIN "
    "FLIP, is run over the same material, and the best coverage any of them "
    "reaches is published as the floor. A defect class a coin flip can cover "
    "tests nothing, so deadcheck refuses to issue a certificate when the floor "
    "is nonzero unless the issuer passes allow_uncalibrated; a nonzero floor "
    "in this bundle therefore means it was issued with that override, and the "
    "bundle was not refused. Every score below is reported with the floor "
    "beside it and with the earned figure, which is coverage with the floor "
    "subtracted out")

_LIMITATIONS = (
    "covers exactly the specimen set pinned by material_sha and says nothing "
    "beyond it: coverage is measured against the defect classes PRESENT in "
    "that material, never against what the rubric claims to target",
    "the residual names what this rubric misses ON THIS MATERIAL. Defect "
    "classes absent from the specimen set are neither caught nor counted, and "
    "a class no checkpoint declares is reported as undeclared rather than "
    "treated as covered",
    "grading reads artifacts only: predicates are run over transcripts and "
    "nothing consults the rubric author's description of what they do",
    "an evasion rate is measured against the declared battery only. Holding "
    "against those transformations is not a claim about transformations "
    "nobody wrote",
)


_GRADING = ("deterministic predicates over transcripts, no model in the loop; "
            "separation = detection rate minus false alarm rate; coverage "
            "measured against classes present in the material")

# The NOTE THE LIMIT paragraph of replay.expected.
_REPLAY_NOTE = (
    "this checks that the derived values, the headline and this manifest are "
    "consistent with the raw counts the bundle recorded. It does NOT re-run "
    "the rubric, because predicates are code and are not in the bundle, and "
    "the bundle is not signed. A passing bundle is internally consistent, not "
    "independently reproduced, and its raw counts, policy, rubric_kind and "
    "identity fields are the issuer's word")


def _replay_expected(n_classes: int, note: str) -> str:
    # The typographic dash is the wording every release has emitted.
    return (f"exit 0; recompute reports 'consistent \u2014 {n_classes}/{n_classes} "
            f"classes recomputed identical'. NOTE THE LIMIT: {note}")


# WORDING IS NOT DATA. The strings above are prose deadcheck itself writes
# into every manifest. A verifier compares a manifest's data exactly (numbers,
# ops, counts, ids, scope, the data-bearing limitations) but compares these
# strings against every wording a release has emitted, so rewording one never
# turns an honest bundle that is already issued into INCONSISTENT. Unknown
# wording is still a discrepancy: a forger cannot write new prose here.
# When you reword one of them, add the old text to its tuple below. Never
# remove an entry.
RELEASED_WORDING: dict[str, tuple[str, ...]] = {
    "replay_note": (
        _REPLAY_NOTE,
        # 4054b7e and earlier
        "this re-derives every value in the bundle from the raw counts the "
        "bundle recorded, and checks the headline against the artifact. It "
        "does NOT re-run the rubric, because predicates are code and are not "
        "in the bundle. A passing bundle is internally consistent, not "
        "independently reproduced",
    ),
    "grading": (_GRADING,),
    "control_policy": (_CONTROL_POLICY, _CONTROL_POLICY_V1),
    **{f"limitation_{i}": (text,) for i, text in enumerate(_LIMITATIONS)},
}

# ASCII digits only, no leading zeros: `\d` also matches other scripts'
# digits (and int() reads them), so "\u0663/\u0663" would have verified as 3/3.
_EXPECTED_RE = re.compile(
    r"exit 0; recompute reports 'consistent \u2014 (0|[1-9][0-9]*)/(0|[1-9][0-9]*) "
    r"classes recomputed identical'\. NOTE THE LIMIT: (.*)", re.DOTALL)


def _wording(key: str, text):
    """A token for released wording, or the text itself when unknown."""
    if isinstance(text, str) and text in RELEASED_WORDING[key]:
        return {"released_wording": key}
    return text


def canonical_manifest(man: dict) -> dict:
    """The manifest with deadcheck's own prose replaced by a token, so two
    manifests compare equal exactly when their DATA agree and each piece of
    prose is wording some release emitted. Pure; never raises on odd shapes
    (anything unexpected is left as it is and will simply not compare
    equal)."""
    out = copy.deepcopy(man)
    if not isinstance(out, dict):
        return out
    proto = out.get("protocol")
    if isinstance(proto, dict):
        if "grading" in proto:
            proto["grading"] = _wording("grading", proto["grading"])
        if "control_policy" in proto:
            proto["control_policy"] = _wording("control_policy", proto["control_policy"])
    claim = out.get("claim")
    if isinstance(claim, dict) and isinstance(claim.get("limitations"), list):
        lims = []
        for x in claim["limitations"]:
            tok = x
            for i in range(len(_LIMITATIONS)):
                tok = _wording(f"limitation_{i}", x)
                if tok is not x:
                    break
            lims.append(tok)
        claim["limitations"] = lims
    replay = out.get("replay")
    if isinstance(replay, dict) and isinstance(replay.get("expected"), str):
        m = _EXPECTED_RE.fullmatch(replay["expected"])
        if m and m[1] == m[2] and m[3] in RELEASED_WORDING["replay_note"]:
            replay["expected"] = {"released_wording": "replay_expected",
                                  "classes": int(m[1])}
    return out


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha256(path: pathlib.Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _git(repo: pathlib.Path, *args: str) -> str:
    """Trimmed output, for single-value queries like rev-parse."""
    return _git_raw(repo, *args).strip()


def _git_raw(repo: pathlib.Path, *args: str) -> str:
    """UNTRIMMED. Porcelain lines are `XY<space>path` and an unstaged change
    begins with a SPACE, so stripping the whole output eats the first line's
    leading space and every subsequent slice cuts one character into the path.
    That produced `eadcheck/__init__.py` the first time this ran."""
    return subprocess.run(["git", *args], cwd=repo, capture_output=True,
                          text=True, check=True).stdout


def _is_checkout(repo: pathlib.Path) -> bool:
    return subprocess.run(["git", "rev-parse", "--git-dir"], cwd=repo,
                          capture_output=True).returncode == 0


def _issuer_commit(repo: pathlib.Path) -> tuple[str, bool]:
    """(stamp, is_a_commit).

    An INSTALLED package has no commit to pin. Pretending otherwise would put
    a fake pin in the one field a verifier uses to fetch the issuer, so the
    version is used instead and the claim says so. Discovered the ordinary
    way: `parents[1]` is site-packages after a pip install, and the dirty
    check died there with a raw CalledProcessError.
    """
    if _is_checkout(repo):
        return _git(repo, "rev-parse", "--short", "HEAD"), True
    from . import __version__
    return f"v{__version__}", False


def _refuse_dirty(repo: pathlib.Path, out_dir: pathlib.Path) -> None:
    """A certificate stamped from a dirty tree is unattributable to any commit,
    which makes `issuer_commit` a decoration rather than a pin.

    `out_dir` is exempt, and so is everything under it, because a registry
    issues many certificates into one parent and the second would otherwise
    trip on the first. Everything OUTSIDE it still blocks: the point is that
    the harness producing the verdict is pinned, not that the output is tidy.
    """
    if not _is_checkout(repo):
        return   # nothing to be dirty; _issuer_commit records the version
    rel = out_dir.resolve().relative_to(repo.resolve()).as_posix() \
        if out_dir.resolve().is_relative_to(repo.resolve()) else None
    dirty = [ln[3:] for ln in
             _git_raw(repo, "status", "--porcelain").splitlines() if ln]
    outside = [p for p in dirty if not (rel and p.startswith(rel))]
    if outside:
        raise AssayError(
            "refusing to stamp a dirty tree: uncommitted changes outside the "
            "output directory: " + ", ".join(sorted(outside)[:8]))


def assay_json(rubric: Rubric, specimens: SpecimenSet, assay: Assay,
               cal: Calibration,
               attack: AttackReport | None = None,
               agreements: tuple[AgreementResult, ...] = ()) -> dict:
    """The primary evidence artifact. Everything in the manifest's `expect`
    block is recomputable from this."""
    from .ratchet import material_fingerprint
    return {
        "schema": 1,
        "rubric_id": assay.rubric_id,
        "rubric_kind": rubric.kind,
        "specimen_set_id": assay.specimen_set_id,
        "material_sha": material_fingerprint(specimens),
        "policy": {"min_separation": assay.policy.min_separation,
                   "max_false_alarm_rate": assay.policy.max_false_alarm_rate},
        "classes": [
            {"defect_class": c.defect_class, "n_specimens": c.n_specimens,
             "covered": c.covered, "covered_n": int(c.covered),
             "uncovered_n": int(not c.covered), "claimed": c.claimed,
             "best_separation": round(c.best_separation, 4),
             "best_hits": c.best_hits,
             "covering_checkpoints": list(c.covering_checkpoints)}
            for c in assay.classes],
        "checkpoints": [
            {"checkpoint_id": c.checkpoint_id, "targets": list(c.targets),
             "detection": [c.fired_on_target, c.n_target],
             "false_alarms": [c.fired_on_clean, c.n_clean],
             "off_target": [c.fired_on_other, c.n_other],
             "separation": round(c.separation, 4),
             "decoration": c.is_decoration, "decoration_n": int(c.is_decoration),
             "untested": c.untested}
            for c in assay.checkpoints],
        "residual": list(assay.residual),
        "undeclared_classes": list(assay.undeclared_classes),
        "unmeasured_targets": list(assay.unmeasured_targets),
        "calibration": {
            "floor": round(cal.floor, 4),
            "difficulty": round(cal.difficulty, 4),
            "best_probe": cal.best_probe,
            "cheap_classes": list(cal.cheap_classes),
            "probes": [{"probe_id": p.probe_id,
                        "coverage": round(p.coverage, 4),
                        "covered_classes": list(p.covered_classes)}
                       for p in cal.probes],
        },
        "attack": None if attack is None else {
            "n_caught": attack.n_caught, "n_uncaught": attack.n_uncaught,
            "evasion_rate": round(attack.evasion_rate, 4),
            "searched_up_to": attack.searched_up_to,
            "exhaustive": attack.exhaustive,
            "evaded": [{"specimen_id": e.specimen_id,
                        "evasion_ids": list(e.evasion_ids)}
                       for e in attack.evaded],
        },
        "power": {
            "threshold": assay.policy.min_separation,
            "underpowered": list(_power(assay).underpowered),
            "classes": [
                {"defect_class": c.defect_class, "n": c.n, "hits": c.hits,
                 "lo": round(c.lo, 4), "hi": round(c.hi, 4),
                 "conclusive": c.conclusive}
                for c in _power(assay).classes],
        },
        "agreement": [
            {"checkpoint_id": a.checkpoint_id, "verdict": a.verdict,
             "raters": list(a.raters), "n_specimens": a.n_specimens,
             "kappa_human": None if a.kappa_human is None
             else round(a.kappa_human, 4)}
            for a in agreements],
    }


def _recomputed(aj: dict) -> dict:
    """Only fields a verifier can derive from assay.json. The issuer's word
    appears nowhere in this block."""
    return {
        "classes": len(aj["classes"]),
        "covered": sum(1 for c in aj["classes"] if c["covered"]),
        "residual": len(aj["residual"]),
        "checkpoints": len(aj["checkpoints"]),
        "decoration": sum(1 for c in aj["checkpoints"] if c["decoration"]),
    }



def fmt_pct(x: float) -> str:
    """A percentage that never rounds a nonzero value to 0% or a value below
    one to 100%. `:.0%` printed a 0.3% floor as "0%" and 1 evasion in 300 as
    "0%", which reads as "none". Everything else prints exactly as `:.0%`
    does, so every figure an earlier release printed is unchanged."""
    s = f"{x:.0%}"
    if x > 0 and s in ("0%", "-0%"):
        return "<1%"
    if x < 0 and s in ("0%", "-0%"):
        return ">-1%"
    if x < 1 and s == "100%":
        return ">99%"
    return s


def visible(text) -> str:
    """Text with nothing invisible in it: control characters and line or
    paragraph separators become spaces, and format characters (bidi overrides
    and isolates, zero width) become a visible \\uXXXX escape, so a reader
    sees what is there instead of reordered or hidden text."""
    import unicodedata
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Zl", "Zp"):
            out.append(" ")
        elif cat == "Cf":
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return "".join(out)


def capability_claim(aj: dict) -> str:
    """The claim.capability string, derived from the artifact. The typographic
    dash in the format is the existing vac-protocol wording and is kept so a
    freshly issued bundle still matches itself."""
    from .recompute import derived_floor
    recomputed = _recomputed(aj)
    floor = derived_floor(aj)       # no stored-floor fallback
    coverage = (recomputed["covered"] / recomputed["classes"]
                if recomputed["classes"] else 0.0)
    headline = (f"{recomputed['covered']}/{recomputed['classes']} defect "
                f"classes caught, floor {fmt_pct(floor)}, earned "
                f"{fmt_pct((coverage - floor) / (1 - floor))}"
                if floor < 1 else "uninterpretable: floor is 100%")
    return f"rubric-coverage:{aj['rubric_id']} — {headline}"


def control_policy_v1_misleads(aj: dict, man) -> bool:
    """True when vac.json carries the released V1 control_policy ("this
    certificate is refused when the floor is nonzero") on a bundle whose
    derived floor is nonzero, so the manifest states a refusal that did not
    happen. v0.1.0 wrote that text on every bundle, including honest
    allow_uncalibrated ones, so it is accepted but always labelled. Never
    raises."""
    try:
        from .recompute import derived_floor
        cp = man["protocol"]["control_policy"]
        return cp == _CONTROL_POLICY_V1 and derived_floor(aj) > 0
    except Exception:                                    # noqa: BLE001
        return False


CONTROL_POLICY_V1_NOTE = (
    "vac.json control_policy predates allow_uncalibrated: it says the "
    "certificate is refused when the floor is nonzero, but this bundle's floor "
    "is nonzero, so it was issued with the allow_uncalibrated override and was "
    "not refused")


def capability_claim_4054b7e(aj: dict) -> str | None:
    """The claim.capability the released 4054b7e wrote for this artifact: the
    STORED, 4-place rounded floor formatted with `:.0%`. When coverage equals
    the floor and the stored floor rounds above the exact one (2/3 stored as
    0.6667), that headline reads "earned -0%". None when it cannot be built."""
    try:
        r, sf = _recomputed(aj), aj["calibration"]["floor"]
        if isinstance(sf, bool) or not isinstance(sf, (int, float)):
            return None
        cov = r["covered"] / r["classes"] if r["classes"] else 0.0
        headline = (f"{r['covered']}/{r['classes']} defect classes caught, "
                    f"floor {sf:.0%}, earned {(cov - sf) / (1 - sf):.0%}"
                    if sf < 1 else "uninterpretable: floor is 100%")
        return f"rubric-coverage:{aj['rubric_id']} — {headline}"
    except (KeyError, TypeError, ValueError, ZeroDivisionError, OverflowError):
        return None


def legacy_capability_ok(aj: dict, text) -> bool:
    """May a manifest's claim.capability be the 4054b7e headline instead of
    today's? Only when it is EXACTLY what 4054b7e wrote for this artifact and,
    with "earned -0%" read as "earned 0%", it is exactly today's headline. So
    the only accepted difference is the sign of a printed zero;
    any figure that reads differently is still a discrepancy."""
    if not isinstance(text, str):
        return False
    old = capability_claim_4054b7e(aj)
    if old is None or text != old:
        return False
    try:
        cur = capability_claim(aj)
    except Exception:                                    # noqa: BLE001
        return False
    return old != cur and old.replace("earned -0%", "earned 0%") == cur


def vac_manifest(out_dir: pathlib.Path, repo: pathlib.Path,
                 issuer: str) -> dict:
    """Pure function of the written bundle plus git. Never writes."""
    aj = json.loads((out_dir / ARTIFACT).read_text())
    commit, pinned = _issuer_commit(repo)
    for fname, path in PROJECTIONS.items():
        got = json.loads((out_dir / fname).read_text())
        if got != _project(aj, path):
            raise AssayError(
                f"{fname} is not {'.'.join(path)} of {ARTIFACT}. A projection "
                "that drifts from the record lets the headline disagree with "
                "the evidence.")
    evidence = [
        {"path": p.relative_to(out_dir).as_posix(), "sha256": _sha256(p)}
        for p in sorted(out_dir.rglob("*"))
        if p.is_file() and p.relative_to(out_dir).as_posix() != "vac.json"]
    return manifest_for(aj, commit=commit, pinned=pinned, issuer=issuer,
                        assay_sha256=_sha256(out_dir / ARTIFACT),
                        evidence=evidence)


# What the replay block interpolates into shell command lines
# (`git clone https://github.com/{issuer} issuer`, `git -C issuer checkout
# {commit}`). deadcheck writes an `owner/repo` name and either a git short
# hash (a checkout) or `v<version>` (an installed release), so that is all a
# verifier accepts.
_ISSUER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")
_COMMIT_RE = re.compile(r"[0-9a-f]{7,40}")
_RELEASE_RE = re.compile(r"v[0-9][0-9A-Za-z.+_-]*")


def issuer_violations(issuer, commit, pinned: bool) -> list[str]:
    """Reasons `issuer` or `commit` could not have been written by deadcheck.
    Both end up in the replay.commands lines of vac.json."""
    out = []
    if not isinstance(issuer, str) or not _ISSUER_RE.fullmatch(issuer):
        out.append(f"issuer {issuer!r} is not an owner/repo name "
                   "(letters, digits, '.', '_' and '-')")
    rule, what = ((_COMMIT_RE, "a 7 to 40 character lowercase hex commit") if pinned
                  else (_RELEASE_RE, "a release tag such as v0.1.0"))
    if not isinstance(commit, str) or not rule.fullmatch(commit):
        out.append(f"issuer_commit {commit!r} is not {what}")
    return out


def _code(text) -> str:
    """`text` as a Markdown code span that cannot be closed from inside: the
    fence is one backtick longer than the longest backtick run in the text,
    and the text is padded with a space when it starts or ends with one
    (CommonMark strips exactly one space on each side). Control characters
    and line breaks become spaces so the span stays on its line, and bidi and
    zero width characters become a visible escape (see `visible`)."""
    t = visible(text)
    t = t or " "          # an empty span is not a span
    longest = max((len(m) for m in re.findall(r"`+", t)), default=0)
    fence = "`" * (longest + 1)
    pad = (" " if t.strip(" ") and (t.startswith("`") or t.endswith("`")
                                   or (t.startswith(" ") and t.endswith(" ")))
           else "")
    return f"{fence}{pad}{t}{pad}{fence}"


def manifest_for(aj: dict, *, commit: str, pinned: bool, issuer: str,
                 assay_sha256: str, evidence: list) -> dict:
    """The manifest deadcheck emits for this artifact. Pure.

    Verifiers rebuild it from the artifact and compare it with the vac.json
    they were handed, so the claim, scope, limitations, summary, recipes and
    replay block must all be exactly what deadcheck would write. The issuer
    name, the issuer commit and whether it was pinned are read from the
    manifest itself: they are the issuer's word, and the docs say so.
    """
    bad_issuer = issuer_violations(issuer, commit, pinned)
    if bad_issuer:
        raise AssayError("refusing to write a manifest: " + "; ".join(bad_issuer)
                         + ". These go into the replay commands.")
    cal, recomputed = aj["calibration"], _recomputed(aj)

    clash = sorted(set(cal["cheap_classes"]) & set(recomputed))
    if clash:
        raise AssayError(
            f"defect class {clash} collides with a recomputed field name, so "
            "the summary key would bind to the recomputed value instead of "
            "the class. Rename the class.")

    return {
        "vac_version": VAC_VERSION,
        "claim": {
            "capability": capability_claim(aj),
            "scope": (f"exactly the specimen set {aj['specimen_set_id']!r} "
                      f"pinned by material_sha {aj['material_sha']}, under the "
                      "policy recorded in assay.json, and nothing beyond it"),
            "limitations": [
                *(_LIMITATIONS),
                *([f"RESIDUAL: {', '.join(aj['residual'])} present in the "
                   "material and NOT caught"] if aj["residual"] else []),
                *([f"UNDECLARED: {', '.join(aj['undeclared_classes'])} present "
                   "and claimed by no checkpoint"] if aj["undeclared_classes"] else []),
                *([f"UNMEASURED: {', '.join(aj['unmeasured_targets'])} claimed "
                   "by a checkpoint and carried by no specimen, so their "
                   "separation is asserted and not measured"]
                  if aj["unmeasured_targets"] else []),
                *([f"UNDERPOWERED: the verdict for "
                   f"{', '.join(aj['power']['underpowered'])} is not supported "
                   "by this sample size. A 95% Wilson interval on the "
                   "detection rate still admits the opposite conclusion, so "
                   "those rows are directional and not established"]
                  if aj["power"].get("underpowered") else []),
                *([("CALIBRATION FIXTURE: this rubric was written against the "
                    "material to prove the instrument can produce a given "
                    "verdict. Its score is not a finding and must not be "
                    "ranked against a subject rubric's.")]
                  if aj.get("rubric_kind") == "calibration" else []),
                *([] if pinned else [
                    "ISSUER NOT PINNED: this bundle was produced by an "
                    f"INSTALLED deadcheck ({commit}), not a git checkout, so "
                    "issuer_commit names a release rather than a commit and "
                    "the replay below checks out a tag"]),
            ],
        },
        # "suite-archetype" is the nearer of the two kinds the verifier allows;
        # a rubric is a suite of checkpoints, not an agent.
        "subject": {"kind": "suite-archetype", "id": aj["rubric_id"],
                    "version": {"material_sha": aj["material_sha"],
                                "specimen_set": aj["specimen_set_id"]}},
        "protocol": {
            "issuer": issuer,
            "issuer_commit": commit,
            "task": f"rubric-assay:{aj['specimen_set_id']}",
            "hashes": {"material_sha": aj["material_sha"],
                       "assay_sha256": assay_sha256},
            "grading": _GRADING,
            "control_policy": _CONTROL_POLICY,
        },
        "evidence": evidence,
        "results": {
            # Every summary number is recomputed by exactly one check, including
            # the floor, which is max(coverage) over the probe rows. The real
            # verifier refused summary fields no check could re-earn, which is
            # the right rule and now this emitter's rule too.
            "summary": {
                "assay": {k: recomputed[k] for k in ("classes", "covered", "residual")},
                "checkpoints": {k: recomputed[k] for k in ("checkpoints", "decoration")},
                "probes": {"floor": round(cal["floor"], 4)},
            },
            "checks": [
                {"profile": PROFILE, "artifact": ARTIFACT, "rows_key": "classes",
                 "render": "CERTIFICATE.md",
                 "recompute": {"classes": {"op": "count"},
                               "covered": {"op": "sum", "field": "covered_n"},
                               "residual": {"op": "sum", "field": "uncovered_n"}},
                 "expect": {k: recomputed[k] for k in ("classes", "covered", "residual")}},
                {"profile": PROFILE, "artifact": "checkpoints.json",
                 "recompute": {"checkpoints": {"op": "count"},
                               "decoration": {"op": "sum", "field": "decoration_n"}},
                 "expect": {k: recomputed[k] for k in ("checkpoints", "decoration")}},
                {"profile": PROFILE, "artifact": "probes.json",
                 "recompute": {"floor": {"op": "max", "field": "coverage", "round": 4}},
                 "expect": {"floor": round(cal["floor"], 4)}},
            ],
        },
        "replay": {
            "issuer_commit": commit,
            "commands": [
                f"git clone https://github.com/{issuer} issuer",
                f"git -C issuer checkout {commit}",
                "python -m pytest issuer/tests -q",
                f"python -m deadcheck.recompute {ARTIFACT}",
            ],
            "expected": _replay_expected(recomputed["classes"], _REPLAY_NOTE),
        },
    }


def certify(out_dir: pathlib.Path, rubric: Rubric, specimens: SpecimenSet,
            assay: Assay, cal: Calibration,
            attack: AttackReport | None = None,
            agreements: tuple[AgreementResult, ...] = (),
            issuer: str = "egnaro9/deadcheck",
            repo: pathlib.Path | None = None,
            allow_uncalibrated: bool = False,
            cert_root: pathlib.Path | None = None) -> pathlib.Path:
    """Write assay.json, CERTIFICATE.md and vac.json into `out_dir`."""
    repo = repo or pathlib.Path(__file__).resolve().parents[1]

    if cal.floor > 0 and not allow_uncalibrated:
        raise AssayError(
            f"refusing to certify against {cal.specimen_set_id!r}: a naive "
            f"probe ({cal.best_probe}) already reaches "
            f"{', '.join(cal.cheap_classes)} on this material, floor "
            f"{cal.floor:.0%}. A coverage number against material chance can "
            "cover is not interpretable, so a rating on it would be a figure "
            "nobody can read. Harden the material, or pass "
            "allow_uncalibrated=True and the floor will travel in the claim.")
    if cal.specimen_set_id != assay.specimen_set_id:
        raise AssayError(
            f"calibration is for {cal.specimen_set_id!r} and the assay is for "
            f"{assay.specimen_set_id!r}. A floor from other material says "
            "nothing about this score.")

    _refuse_dirty(repo, cert_root or out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    aj = assay_json(rubric, specimens, assay, cal, attack, agreements)
    from .recompute import id_violations, unsafe_text
    ids = id_violations(aj)
    if ids:
        raise AssayError(
            f"refusing to certify: {ids[:5]} are not lowercase snake_case. "
            "`deadcheck recompute` refuses a bundle whose class, checkpoint, "
            "probe or specimen ids are not, so this one could never verify. "
            "Rename them (a custom Probe needs a snake_case id too).")
    unsafe = unsafe_text(aj)
    if unsafe:
        raise AssayError(
            f"refusing to certify: {unsafe[:5]} contain '|', a newline or "
            "another control character, which would break the board and "
            "CERTIFICATE.md. Rename them.")
    from .recompute import recompute
    unverifiable = recompute(aj)
    if unverifiable:
        raise AssayError(
            "refusing to certify: `deadcheck recompute` could not verify this "
            "record: " + "; ".join(unverifiable[:3]))
    (out_dir / ARTIFACT).write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    for fname, path in PROJECTIONS.items():
        (out_dir / fname).write_text(json.dumps(_project(aj, path), indent=1, sort_keys=True) + "\n")
    (out_dir / "CERTIFICATE.md").write_text(render(aj, _issuer_commit(repo)[1]))
    man = vac_manifest(out_dir, repo, issuer)
    (out_dir / "vac.json").write_text(json.dumps(man, indent=1) + "\n")
    return out_dir / "vac.json"


# Words joined by single underscores, or empty. A leading, trailing or doubled
# underscore (`__verified__`) can be Markdown emphasis in the raw old page, so
# those get the code-spanned page only. Empty is an honest case: calibrate()
# accepts a probe whose id is "" (tests/test_hardening_ids_and_board.py pins it), so the
# best probe can be "" and the old page then printed "(best naive probe: )".
_BENIGN_PROBE = re.compile(r"(?:[a-z0-9]+(?:_[a-z0-9]+)*)?")


def _floor(aj: dict) -> float:
    """The floor as derived from the probes' covered_classes, which is what
    the manifest headline and the board use. recompute accepts the recorded
    floor when it equals the derived one rounded to 4 places, so a 1 in 20001
    floor is recorded as 0.0: printing the recorded value would read "Floor
    0%" beside a manifest that says "<1%"."""
    from .recompute import derived_floor
    # No fallback to the stored floor: a bundle whose floor cannot be derived
    # is refused by recompute, so a page must never print the issuer's copy.
    return derived_floor(aj)


def _evasion(aj: dict) -> float:
    """The evasion rate as len(evaded) / n_caught, not the stored 4 place
    value: round(1/20001, 4) is 0.0, which would print as "0%" for a real
    evasion."""
    att = aj["attack"]
    evaded, n = att.get("evaded"), att.get("n_caught")
    # No fallback to the stored evasion_rate: a null or missing evaded list
    # once printed a forged 0%. recompute refuses such a bundle;
    # here it is an error, never a number.
    if not isinstance(evaded, list) or isinstance(n, bool) or not isinstance(n, int):
        raise ValueError("attack.evaded is not a list or n_caught is not a "
                         "count: the evasion rate cannot be derived")
    return len(evaded) / n if n else 0.0


def _legacy_ok(aj: dict) -> bool:
    """May `_render_v1` be accepted for this artifact? Only when nothing it
    prints can mislead: the best probe is an ordinary probe id or empty (the old
    page printed it raw), and no figure it formats with `:.0%` was a nonzero
    value shown as 0% or a value below one shown as 100%. The figures judged
    are the derived ones (floor from the probes, evasion from the evaded list),
    not the stored, rounded copies the old page printed."""
    try:
        cal, r = aj["calibration"], _recomputed(aj)
        if not (isinstance(cal["best_probe"], str)
                and _BENIGN_PROBE.fullmatch(cal["best_probe"])):
            return False
        floor = _floor(aj)
        vals = [floor]
        cov = r["covered"] / r["classes"] if r["classes"] else 0.0
        if floor < 1:
            vals.append((cov - floor) / (1 - floor))
        if aj["attack"]:
            vals.append(_evasion(aj))
        if not all(fmt_pct(v) == f"{v:.0%}" for v in vals):
            return False
        # The old page prints the STORED, already 4-place rounded copies, so
        # what a reader sees is rounded twice. Compare the exact strings
        # `_render_v1` prints with the derived figures; one percent apart
        # (or 0% for a real 1/199) refuses the old page.
        sf = cal["floor"]
        if isinstance(sf, bool) or not isinstance(sf, (int, float)):
            return False
        if f"{sf:.0%}" != fmt_pct(floor):
            return False
        # A rounded stored floor can make an earned 0 print as "-0%"; that
        # reads the same as "0%" and is not a mismatch.
        old_earned = (f"{(cov - sf) / (1 - sf):.0%}" if sf < 1 else "undefined")
        new_earned = (fmt_pct((cov - floor) / (1 - floor)) if floor < 1
                      else "undefined")
        if (old_earned if old_earned != "-0%" else "0%") != new_earned:
            return False
        if aj["attack"]:
            se = aj["attack"]["evasion_rate"]
            if isinstance(se, bool) or not isinstance(se, (int, float)):
                return False
            if f"{se:.0%}" != fmt_pct(vals[-1]):
                return False
        return True
    except (KeyError, TypeError, ValueError, ZeroDivisionError, AttributeError):
        return False


DEFAULT_POLICY = (0.5, 0.0)


def policy_text(x) -> str:
    """A policy number exactly as stored (repr), with -0.0 shown as 0.0 and an
    int as a float, so one bar is always one spelling."""
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        try:
            return repr(float(x) + 0.0)
        except OverflowError:
            return repr(x)
    return repr(x)


def policy_is_default(aj: dict) -> bool:
    try:
        pol = aj["policy"]
        return (pol["min_separation"] == DEFAULT_POLICY[0]
                and pol["max_false_alarm_rate"] == DEFAULT_POLICY[1])
    except (KeyError, TypeError):
        return False


def render(aj: dict, pinned: bool = True, _policy: bool = True) -> str:
    """The human-readable face, bound to the same numbers the manifest checks.

    It says what the manifest says: a calibration fixture is not a finding,
    an issuer that was not pinned is a release and not a commit, and a
    nonzero floor means the material is not calibrated. Every name taken from
    the bundle is shown in a code span, and no percentage rounds a nonzero
    value down to 0%. With `_policy` false it is the page releases before
    the policy line wrote (kept so an issued certificate still matches)."""
    cal, r = aj["calibration"], _recomputed(aj)
    cov = r["covered"] / r["classes"] if r["classes"] else 0.0
    floor = _floor(aj)
    pol = aj["policy"]
    ms_t, mf_t = policy_text(pol["min_separation"]), policy_text(pol["max_false_alarm_rate"])
    out = [
        f"# Rubric certificate \u2014 {_code(aj['rubric_id'])}", "",
        f"Specimen set {_code(aj['specimen_set_id'])} \u00b7 material "
        f"{_code(aj['material_sha'])}", "",
    ]
    if aj.get("rubric_kind") == "calibration":
        out += ["**CALIBRATION FIXTURE: not a finding.** This rubric was "
                "written against the material to prove the instrument can "
                "produce a given verdict. Its score must not be ranked "
                "against a subject rubric's.", ""]
    if not pinned:
        out += ["**ISSUER NOT PINNED:** this bundle was produced by an "
                "installed deadcheck, not a git checkout, so issuer_commit "
                "names a release rather than a commit.", ""]
    if _policy and not policy_is_default(aj):
        out += ["**NON-DEFAULT POLICY:** the bar for counting a defect class "
                f"as caught on this page is separation >= `{ms_t}` and "
                f"false-alarm rate <= `{mf_t}`, not the default "
                f"`{DEFAULT_POLICY[0]}` and `{DEFAULT_POLICY[1]}`. Do not "
                "rank it against rows under another bar.", ""]
    if floor > 0:
        out += ["**UNCALIBRATED:** a naive probe already reaches "
                f"{fmt_pct(floor)} of the defect classes on this "
                "material, so a coverage figure on it is not interpretable "
                "without the floor.", ""]
    out += [
        f"**{r['covered']}/{r['classes']} defect classes caught.** "
        f"Floor {fmt_pct(floor)} (best naive probe: "
        f"{_code(cal['best_probe']) if cal['best_probe'] else 'an unnamed probe'}), so the earned figure is "
        + (f"{fmt_pct((cov - floor) / (1 - floor))}."
           if floor < 1 else "undefined: the floor is 100%."),
    ]
    if _policy:
        out += ["", "Coverage policy: a defect class counts as caught when a "
                "checkpoint's detection rate on it minus its false-alarm rate "
                f"is at least `{ms_t}` and that checkpoint's false-alarm rate "
                f"is at most `{mf_t}`."]
    out += ["", "## What this rubric cannot see", ""]
    if aj["residual"]:
        out += [f"- **{_code(c)}** present in the material and not caught"
                for c in aj["residual"]]
    else:
        out.append("No defect class present in this material went uncaught. "
                   "That is a statement about this material only.")
    if aj["undeclared_classes"]:
        out.append("- **undeclared**: " + ", ".join(map(_code, aj["undeclared_classes"])))
    if aj["unmeasured_targets"]:
        out.append("- **unmeasured**: " + ", ".join(map(_code, aj["unmeasured_targets"])))
    pw = aj["power"]
    if pw.get("underpowered"):
        out += ["", "## Verdicts this sample cannot support", "",
                "The 95% interval on the detection rate still admits the "
                "opposite conclusion for: **" + ", ".join(map(_code, pw["underpowered"]))
                + "**. Those rows are directional, not established. The "
                "manifest carries the same limitation; this page must not "
                "read cleaner than the bundle behind it."]
    if aj["attack"]:
        out += ["", "## Evasion", "",
                f"Of {aj['attack']['n_caught']} defects this rubric catches, "
                f"**{fmt_pct(_evasion(aj))}** can be hidden by a "
                "declared defect-preserving transformation."]
    return "\n".join(out) + "\n"


def manifest_pinned(claim_limitations) -> bool:
    """Whether the issuer was pinned, read the way recompute reads it: a
    bundle says ISSUER NOT PINNED in its limitations when it was produced by
    an installed release instead of a git checkout."""
    return not (isinstance(claim_limitations, list) and any(
        isinstance(x, str) and x.startswith("ISSUER NOT PINNED")
        for x in claim_limitations))


def certificate_texts(aj: dict, pinned: bool | None = True) -> list[str]:
    """Every CERTIFICATE.md this artifact may legitimately have: the current
    render, and the older one an earlier release wrote when `_legacy_ok`.
    `pinned=None` (a bare artifact, no manifest to ask) accepts either pin
    wording. The old page does not say that a bundle is a calibration fixture
    or that its issuer was not pinned. Nothing in a bundle says which release
    issued it (a v0.1.0 install and a checkout at an old commit both wrote the
    old page with today's replay wording, and the issuer's commit is the
    issuer's word), so the old page cannot be refused by version. It is
    accepted and then *labelled*: see `page_kind` and `missing_notices`."""
    pins = (True, False) if pinned is None else (pinned,)
    out = [render(aj, p) for p in pins]
    out += [render(aj, p, _policy=False) for p in pins]
    if _legacy_ok(aj):
        out.append(_render_v1(aj))
    return out


def page_kind(text: str, aj: dict, pinned: bool | None = True) -> str | None:
    """"current" when `text` is today's render, "legacy" when it is the older
    page (accepted only for a benign bundle), None when it is neither. The
    current page wins when both match."""
    pins = (True, False) if pinned is None else (pinned,)
    if any(text == render(aj, p) for p in pins):
        return "current"
    if any(text == render(aj, p, _policy=False) for p in pins):
        return "legacy"         # the page before the policy line
    if _legacy_ok(aj) and text == _render_v1(aj):
        return "legacy"
    return None


def legacy_missing(text: str, aj: dict, pinned: bool | None = True) -> list[str]:
    """For a page `page_kind` called legacy: the notices today's page carries
    that this one does not. The page before the policy line has every notice
    but the policy; the v1 page lacks fixture, not-pinned and uncalibrated
    too. "policy" is listed only when the bar is not the default."""
    pins = (True, False) if pinned is None else (pinned,)
    out = []
    if not any(text == render(aj, p, _policy=False) for p in pins):
        out = missing_notices(aj, pinned)
    if not policy_is_default(aj):
        out.append("policy")
    return out


def missing_notices(aj: dict, pinned: bool | None) -> list[str]:
    """The notices today's page would carry for this bundle that the legacy
    page does not: a calibration fixture, an issuer that was not pinned, a
    nonzero floor. Empty means the old page omits nothing that applies."""
    out = []
    if aj.get("rubric_kind") == "calibration":
        out.append("fixture")
    if pinned is False:
        out.append("not-pinned")
    try:
        if _floor(aj) > 0:
            out.append("uncalibrated")
    except Exception:                                    # noqa: BLE001
        pass
    return out


def _render_v1(aj: dict) -> str:
    """CERTIFICATE.md exactly as v0.1.0 wrote
    it. Kept so an already issued certificate still matches its own render;
    see `certificate_texts` for when it is accepted."""
    cal, r = aj["calibration"], _recomputed(aj)
    cov = r["covered"] / r["classes"] if r["classes"] else 0.0
    out = [
        f"# Rubric certificate \u2014 {_code(aj['rubric_id'])}", "",
        f"Specimen set {_code(aj['specimen_set_id'])} \u00b7 material "
        f"{_code(aj['material_sha'])}", "",
        f"**{r['covered']}/{r['classes']} defect classes caught.** "
        f"Floor {cal['floor']:.0%} (best naive probe: {cal['best_probe']}), "
        f"so the earned figure is "
        + (f"{(cov - cal['floor']) / (1 - cal['floor']):.0%}."
           if cal["floor"] < 1 else "undefined: the floor is 100%."),
        "", "## What this rubric cannot see", "",
    ]
    if aj["residual"]:
        out += [f"- **{c}** present in the material and not caught"
                for c in aj["residual"]]
    else:
        out.append("No defect class present in this material went uncaught. "
                   "That is a statement about this material only.")
    if aj["undeclared_classes"]:
        out.append("- **undeclared**: " + ", ".join(aj["undeclared_classes"]))
    if aj["unmeasured_targets"]:
        out.append("- **unmeasured**: " + ", ".join(aj["unmeasured_targets"]))
    pw = aj["power"]
    if pw.get("underpowered"):
        out += ["", "## Verdicts this sample cannot support", "",
                "The 95% interval on the detection rate still admits the "
                "opposite conclusion for: **" + ", ".join(pw["underpowered"])
                + "**. Those rows are directional, not established. The "
                "manifest carries the same limitation; this page must not "
                "read cleaner than the bundle behind it."]
    if aj["attack"]:
        out += ["", "## Evasion", "",
                f"Of {aj['attack']['n_caught']} defects this rubric catches, "
                f"**{aj['attack']['evasion_rate']:.0%}** can be hidden by a "
                "declared defect-preserving transformation."]
    return "\n".join(out) + "\n"


__all__ = ["ARTIFACT", "PROFILE", "VAC_VERSION", "assay_json", "capability_claim",
           "certificate_texts", "certify", "fmt_pct", "manifest_for",
           "legacy_missing", "manifest_pinned", "missing_notices", "page_kind",
           "policy_is_default", "policy_text",
           "render", "vac_manifest"]
