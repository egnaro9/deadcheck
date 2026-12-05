"""Layer 5: a certificate a stranger can check without trusting you.

Emits a Capability Evidence Bundle in the vac-protocol v0.2 shape, so the
existing offline verifier reads it. deadcheck still has no dependencies: this
writes the format, it does not import the protocol.

Three properties are inherited from that format deliberately.

  NO WALL CLOCK. Every field derives from the inputs or from git, so
  re-emission is byte-identical and a diff means something changed.

  CLOSED EVIDENCE. Every sibling of vac.json is listed and hashed, so a file
  added after issue breaks verification instead of riding along unnoticed.

  THE SUMMARY IS RECOMPUTABLE. `expect` holds only numbers a verifier can
  derive from assay.json itself. Nothing in the headline is the issuer's word.

And one guard this layer adds, which is the reason the certificate means
anything: **it refuses to issue against uncalibrated material.** A coverage
number from a specimen set a naive probe can already reach is not interpretable,
so rating it would be publishing a figure nobody can read. The floor travels in
the claim either way.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
from dataclasses import dataclass

from .adversary import AttackReport
from .agreement import AgreementResult
from .assay import Assay
from .calibration import Calibration, earned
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

_CONTROL_POLICY = (
    "the specimen set is calibrated before any rubric is scored against it: a "
    "battery of deliberately naive probes, including a DETERMINISTIC COIN "
    "FLIP, is run over the same material, and the best coverage any of them "
    "reaches is published as the floor. A defect class a coin flip can cover "
    "tests nothing, so this certificate is refused when the floor is nonzero. "
    "Every score below is reported with the floor beside it and with the "
    "earned figure, which is coverage with the floor subtracted out")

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
        # The FULL sha. A seven-character prefix is ambiguous in a large repo
        # and is the one field a verifier would pin an install to.
        return _git(repo, "rev-parse", "HEAD"), True
    from . import __version__
    return f"v{__version__}", False


def _porcelain(repo: pathlib.Path) -> list[str]:
    """Every changed or untracked path, one entry per FILE, NUL-separated so
    no path is quoted or split. Renames contribute both names."""
    raw = _git_raw(repo, "status", "--porcelain", "-z", "--untracked-files=all")
    out, parts, i = [], raw.split("\0"), 0
    while i < len(parts):
        ent = parts[i]
        i += 1
        if len(ent) < 4:
            continue
        out.append(ent[3:])
        if ent[0] in "RC":            # rename/copy: the next field is the source
            if i < len(parts) and parts[i]:
                out.append(parts[i])
            i += 1
    return out


def _default_cert_root(repo: pathlib.Path, out_dir: pathlib.Path) -> pathlib.Path:
    """The parent of `out_dir` when that parent is a dedicated certificate
    folder (inside the repo, not the repo root, holding no tracked files), so
    `certify --out certs/a` and then `--out certs/b` both work. Otherwise the
    exemption is `out_dir` alone: a parent that is the repo root, or that
    holds tracked files, would exempt real changes."""
    parent = out_dir.resolve().parent
    root = repo.resolve()
    if parent == root or not parent.is_relative_to(root):
        return out_dir
    tracked = _git_raw(repo, "ls-files", "-z", "--",
                       parent.relative_to(root).as_posix())
    return out_dir if tracked.strip("\0") else parent


def _refuse_dirty(repo: pathlib.Path, out_dir: pathlib.Path,
                  cert_root: pathlib.Path | None = None) -> None:
    """A certificate stamped from a dirty tree is unattributable to any commit,
    which makes `issuer_commit` a decoration rather than a pin.

    The exempt root (`cert_root`, or by default see `_default_cert_root`) and
    everything under it may be dirty, because a registry issues many
    certificates into one parent. Everything OUTSIDE it still blocks. Paths
    are compared by whole components: exempting `certs` does not exempt
    `certs_extra/`.
    """
    if not _is_checkout(repo):
        return   # nothing to be dirty; _issuer_commit records the version
    exempt = cert_root if cert_root is not None else _default_cert_root(repo, out_dir)
    root = repo.resolve()
    ex = exempt.resolve()
    rel = pathlib.PurePosixPath(ex.relative_to(root).as_posix()) \
        if ex.is_relative_to(root) and ex != root else None
    outside = []
    for p in _porcelain(repo):
        pp = pathlib.PurePosixPath(p.rstrip("/"))
        if rel is not None and (pp == rel or rel in pp.parents):
            continue
        outside.append(p)
    if outside:
        raise AssayError(
            "refusing to stamp a dirty tree: uncommitted changes outside the "
            "output directory: " + ", ".join(sorted(outside)[:8]))


SCHEMA = 2
# The closed set of files a bundle may contain. Anything else, including a
# module that would shadow a stdlib import for a careless replay, is refused.
EVIDENCE_FILES = ("CERTIFICATE.md", ARTIFACT) + tuple(sorted(PROJECTIONS))
BUNDLE_FILES = frozenset(EVIDENCE_FILES + ("vac.json",))


def power_block(classes: list[dict], threshold: float) -> dict:
    """The `power` block of assay.json, as a pure function of the class rows.
    The verifier calls this too, so the "supported" column is recomputed from
    counts, never read."""
    from .power import wilson
    rows, under = [], []
    for c in classes:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        conclusive = lo >= threshold if c["covered"] else hi < threshold
        rows.append({"defect_class": c["defect_class"], "n": c["n_specimens"],
                     "hits": c["best_hits"], "lo": round(lo, 4),
                     "hi": round(hi, 4), "conclusive": conclusive})
        if not conclusive:
            under.append(c["defect_class"])
    return {"threshold": threshold, "underpowered": under, "classes": rows}


def assay_json(rubric: Rubric, specimens: SpecimenSet, assay: Assay,
               cal: Calibration,
               attack: AttackReport | None = None,
               agreements: tuple[AgreementResult, ...] = ()) -> dict:
    """The primary evidence artifact. Every derived field in it, and every
    number in the manifest, is recomputable from the raw counts it records."""
    from .model import material_fingerprint
    classes = [
        {"defect_class": c.defect_class, "n_specimens": c.n_specimens,
         "covered": c.covered, "covered_n": int(c.covered),
         "uncovered_n": int(not c.covered), "claimed": c.claimed,
         "best_separation": round(c.best_separation, 4),
         "best_hits": c.best_hits,
         "covering_checkpoints": list(c.covering_checkpoints),
         # raw per-class counts for every claiming checkpoint, so `covered`
         # can be re-derived from counts plus policy
         "claimers": [{"checkpoint_id": cid, "hits": h}
                      for cid, h in c.claimer_hits]}
        for c in assay.classes]
    return {
        "schema": SCHEMA,
        "rubric_id": assay.rubric_id,
        "rubric_kind": rubric.kind,
        "specimen_set_id": assay.specimen_set_id,
        "material_sha": material_fingerprint(specimens),
        "policy": {"min_separation": assay.policy.min_separation,
                   "max_false_alarm_rate": assay.policy.max_false_alarm_rate},
        "classes": classes,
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
        "power": power_block(classes, assay.policy.min_separation),
        "agreement": [
            {"checkpoint_id": a.checkpoint_id, "verdict": a.verdict,
             "raters": list(a.raters), "n_specimens": a.n_specimens,
             "kappa_human": None if a.kappa_human is None
             else round(a.kappa_human, 4)}
            for a in agreements],
    }


def _recomputed(aj: dict) -> dict:
    """Counts over assay.json's rows. Only meaningful once every row has been
    re-derived from raw counts (deadcheck.bundle does that first)."""
    return {
        "classes": len(aj["classes"]),
        "covered": sum(1 for c in aj["classes"] if c["covered"]),
        "residual": len(aj["residual"]),
        "checkpoints": len(aj["checkpoints"]),
        "decoration": sum(1 for c in aj["checkpoints"] if c["decoration"]),
    }


def headline(aj: dict) -> str:
    r, cal = _recomputed(aj), aj["calibration"]
    coverage = r["covered"] / r["classes"] if r["classes"] else 0.0
    if cal["floor"] >= 1:
        return "uninterpretable: floor is 100%"
    return (f"{r['covered']}/{r['classes']} defect classes caught, floor "
            f"{cal['floor']:.0%}, earned "
            f"{(coverage - cal['floor']) / (1 - cal['floor']):.0%}")


def canonical_json(obj, sort_keys: bool = True) -> str:
    return json.dumps(obj, indent=1, sort_keys=sort_keys) + "\n"


def build_manifest(aj: dict, evidence: list[dict], issuer: str, commit: str,
                   pinned: bool) -> dict:
    """The whole manifest as a pure function of assay.json, the evidence
    hashes and the issuer stamp. The verifier rebuilds it and requires
    equality, so no field in vac.json is the issuer's free word except the
    issuer name and commit, which are format-checked."""
    cal, recomputed = aj["calibration"], _recomputed(aj)
    clash = sorted(set(cal["cheap_classes"]) & set(recomputed))
    if clash:
        raise AssayError(
            f"defect class {clash} collides with a recomputed field name, so "
            "the summary key would bind to the recomputed value instead of "
            "the class. Rename the class.")
    assay_sha = next((e["sha256"] for e in evidence if e.get("path") == ARTIFACT), "")
    return {
        "vac_version": VAC_VERSION,
        "claim": {
            "capability": f"rubric-coverage:{aj['rubric_id']}: {headline(aj)}",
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
                  if aj["power"]["underpowered"] else []),
                *([f"UNCALIBRATED: a naive probe already reaches "
                   f"{', '.join(cal['cheap_classes'])} on this material "
                   f"(floor {cal['floor']:.0%}), so coverage of those classes "
                   "means little"] if cal["cheap_classes"] else []),
                *([("CALIBRATION FIXTURE: this rubric was written against the "
                    "material to prove the instrument can produce a given "
                    "verdict. Its score is not a finding and must not be "
                    "ranked against a subject rubric's.")]
                  if aj["rubric_kind"] == "calibration" else []),
                *([] if pinned else [
                    "ISSUER NOT PINNED: this bundle was produced by an "
                    f"INSTALLED deadcheck ({commit}), not a git checkout, so "
                    "issuer_commit names a release rather than a commit"]),
                ("ISSUER IS DECLARED: the issuer name, the commit and the "
                 "rubric kind are the issuer's statements. Every number is "
                 "recomputed from the counts in assay.json; those three are "
                 "not, and nothing in the replay runs the issuer's code"),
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
                       "assay_sha256": assay_sha},
            "grading": ("deterministic predicates over transcripts, no model "
                        "in the loop; separation = detection rate minus false "
                        "alarm rate; coverage measured against classes present "
                        "in the material"),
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
            # One command, run by the VERIFIER with a deadcheck the verifier
            # installed. No clone of the issuer field, no issuer test suite,
            # no relative path: `-I` keeps the current directory and every
            # PYTHON* variable off the import path, so nothing shipped in a
            # bundle can be imported by the check of that bundle.
            "commands": ["python -I -m deadcheck.recompute <bundle-dir>"],
            "expected": (
                f"exit 0; recompute reports 'consistent: "
                f"{recomputed['classes']}/{recomputed['classes']} classes "
                "recomputed identical'. Run it from outside the bundle with a "
                "deadcheck you installed yourself, for example "
                "pip install 'git+https://github.com/egnaro9/deadcheck@"
                f"{commit}'. NOTE THE LIMIT: this "
                "re-derives every value in the bundle from the raw counts the "
                "bundle recorded, re-hashes the evidence and checks the "
                "headline, the certificate page and this manifest against the "
                "artifact. It does NOT re-run the rubric, because predicates "
                "are code and are not in the bundle. A passing bundle is "
                "internally consistent, not independently reproduced"),
        },
    }


def evidence_of(out_dir: pathlib.Path) -> list[dict]:
    return [{"path": p.relative_to(out_dir).as_posix(), "sha256": _sha256(p)}
            for p in sorted(out_dir.rglob("*"))
            if p.is_file() and p.relative_to(out_dir).as_posix() != "vac.json"]


def vac_manifest(out_dir: pathlib.Path, repo: pathlib.Path,
                 issuer: str) -> dict:
    """Pure function of the written bundle plus git. Never writes."""
    aj = json.loads((out_dir / ARTIFACT).read_text())
    for fname, path in PROJECTIONS.items():
        got = json.loads((out_dir / fname).read_text())
        if got != _project(aj, path):
            raise AssayError(
                f"{fname} is not {'.'.join(path)} of {ARTIFACT}. A projection "
                "that drifts from the record lets the headline disagree with "
                "the evidence.")
    commit, pinned = _issuer_commit(repo)
    return build_manifest(aj, evidence_of(out_dir), issuer, commit, pinned)


def certify(out_dir: pathlib.Path, rubric: Rubric, specimens: SpecimenSet,
            assay: Assay, cal: Calibration,
            attack: AttackReport | None = None,
            agreements: tuple[AgreementResult, ...] = (),
            issuer: str = "egnaro9/deadcheck",
            repo: pathlib.Path | None = None,
            allow_uncalibrated: bool = False,
            cert_root: pathlib.Path | None = None) -> pathlib.Path:
    """Write assay.json, CERTIFICATE.md and vac.json into `out_dir`."""
    from .bundle import ISSUER_RE
    repo = repo or pathlib.Path(__file__).resolve().parents[1]
    out_dir = pathlib.Path(out_dir)

    if not ISSUER_RE.fullmatch(issuer or ""):
        raise AssayError(f"issuer {issuer!r} must be an owner/repo name")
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
    if cal.material and assay.material and cal.material != assay.material:
        raise AssayError(
            "calibration and assay were run on different material under the "
            f"same id ({cal.material} vs {assay.material}).")
    if out_dir.is_symlink() or (out_dir.exists() and not out_dir.is_dir()):
        raise AssayError(f"--out {out_dir} exists and is not a directory")
    if out_dir.is_dir():
        foreign = sorted(p.name for p in out_dir.iterdir()
                         if p.name not in BUNDLE_FILES or not p.is_file()
                         or p.is_symlink())
        if foreign:
            raise AssayError(
                f"--out {out_dir} already holds files that are not part of a "
                f"bundle ({', '.join(foreign[:8])}). Every file in the "
                "directory would become evidence; use an empty directory.")

    _refuse_dirty(repo, out_dir, cert_root)
    out_dir.mkdir(parents=True, exist_ok=True)
    aj = assay_json(rubric, specimens, assay, cal, attack, agreements)
    (out_dir / ARTIFACT).write_text(canonical_json(aj))
    for fname, path in PROJECTIONS.items():
        (out_dir / fname).write_text(canonical_json(_project(aj, path)))
    (out_dir / "CERTIFICATE.md").write_text(render(aj))
    man = vac_manifest(out_dir, repo, issuer)
    (out_dir / "vac.json").write_text(canonical_json(man, sort_keys=False))
    return out_dir / "vac.json"


def render(aj: dict) -> str:
    """The human-readable face, bound to the same numbers the manifest checks.
    The verifier re-renders it and requires byte equality."""
    cal, r = aj["calibration"], _recomputed(aj)
    cov = r["covered"] / r["classes"] if r["classes"] else 0.0
    out = [
        f"# Rubric certificate: `{aj['rubric_id']}`", "",
        f"Specimen set `{aj['specimen_set_id']}` · material "
        f"`{aj['material_sha']}`", "",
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
    if cal["cheap_classes"]:
        out += ["", "## Uncalibrated", "",
                "A naive probe already reaches **"
                + ", ".join(cal["cheap_classes"]) + "** on this material, so "
                "coverage of those classes means little."]
    pw = aj.get("power", {})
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
    if aj["rubric_kind"] == "calibration":
        out += ["", "## Calibration fixture", "",
                "This rubric was written against its material to prove the "
                "instrument can produce a given verdict. Its score is not a "
                "finding."]
    return "\n".join(out) + "\n"


__all__ = ["ARTIFACT", "BUNDLE_FILES", "EVIDENCE_FILES", "PROFILE", "SCHEMA",
           "VAC_VERSION", "assay_json", "build_manifest", "certify",
           "headline", "power_block", "render", "vac_manifest"]
