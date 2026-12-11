"""Bundle builders shared by the verification tests: a synthetic consistent
assay.json, a sealer that writes a bundle the way any issuer could, and a
helper that issues a real bundle from specimens and a rubric."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from deadcheck import calibrate, run
from deadcheck.adversary import attack
from deadcheck.certificate import ARTIFACT, PROJECTIONS, _project, assay_json, manifest_for, render
from deadcheck.model import Checkpoint, CoveragePolicy, Rubric, Specimen, SpecimenSet
from deadcheck.power import wilson

ROOT = Path(__file__).resolve().parents[1]
REL = ROOT / "tests" / "fixtures" / "release_v0_1_0"


def synth(k=3, n=10, probe_cover=(), rid="synth_rubric", covered=None):
    """A consistent bundle: k classes of n specimens, one checkpoint per
    class, a coin_flip probe covering `probe_cover`."""
    covered = set(range(k)) if covered is None else set(covered)
    names = [f"c{i:03d}" for i in range(k)]
    D = n * k
    classes, cps = [], []
    for i, nm in enumerate(names):
        hit = n if i in covered else 0
        sep = hit / n
        cps.append({"checkpoint_id": f"cp_{nm}", "targets": [nm],
                    "detection": [hit, n], "false_alarms": [0, 10],
                    "off_target": [0, D - n], "separation": round(sep, 4),
                    "decoration": sep <= 0, "decoration_n": int(sep <= 0),
                    "untested": False})
        cov = i in covered
        classes.append({"defect_class": nm, "n_specimens": n, "covered": cov,
                        "covered_n": int(cov), "uncovered_n": int(not cov),
                        "claimed": True, "best_separation": round(sep, 4),
                        "best_hits": hit,
                        "covering_checkpoints": [f"cp_{nm}"] if cov else []})
    pc = [names[i] for i in probe_cover]
    probes = [{"probe_id": "coin_flip", "coverage": round(len(pc) / k, 4),
               "covered_classes": pc},
              {"probe_id": "never", "coverage": 0.0, "covered_classes": []}]
    floor = len(pc) / k
    caught = sum(c["best_hits"] for c in classes)
    aj = {"schema": 1, "rubric_id": rid, "rubric_kind": "subject",
          "specimen_set_id": "synth_set", "material_sha": "0123456789abcdef",
          "policy": {"min_separation": 0.5, "max_false_alarm_rate": 0.0},
          "classes": classes, "checkpoints": cps,
          "residual": sorted(nm for i, nm in enumerate(names) if i not in covered),
          "undeclared_classes": [], "unmeasured_targets": [],
          "calibration": {"floor": round(floor, 4), "difficulty": round(1 - floor, 4),
                          "best_probe": "coin_flip", "cheap_classes": sorted(pc),
                          "probes": probes},
          "attack": {"n_caught": caught, "n_uncaught": D - caught,
                     "evasion_rate": 0.0, "searched_up_to": 2,
                     "exhaustive": True, "evaded": []},
          "agreement": []}
    return fix_power(aj)


def full_aj():
    """synth with an evaded entry and an agreement row, so every nesting
    level carries rows."""
    aj = synth(3, n=10, covered=(0,))
    aj["attack"]["evaded"] = [{"specimen_id": "s1", "evasion_ids": ["x", "y"]}]
    aj["attack"]["evasion_rate"] = round(1 / aj["attack"]["n_caught"], 4)
    aj["agreement"] = [{"checkpoint_id": "cp_c000", "verdict": "inconclusive",
                        "raters": ["a", "b"], "n_specimens": 5, "kappa_human": None}]
    return aj


def fix_power(aj, exact=True):
    """Rewrite the power block from the class rows. exact=False writes the
    binary64-only record a forger (or an old issuer) could write."""
    from deadcheck.recompute import _want_underpowered
    t = aj["policy"]["min_separation"]
    up = _want_underpowered(aj["classes"], t, exact=exact)
    rows = []
    for c in aj["classes"]:
        lo, hi = wilson(c["best_hits"], c["n_specimens"])
        rows.append({"defect_class": c["defect_class"], "n": c["n_specimens"],
                     "hits": c["best_hits"], "lo": round(lo, 4), "hi": round(hi, 4),
                     "conclusive": c["defect_class"] not in up})
    aj["power"] = {"threshold": t, "underpowered": up, "classes": rows}
    return aj


def _sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def seal(tmp_path, name, aj, *, pinned=True, commit=None, man_edit=None,
         page=None, extra=()):
    """Write a bundle the way a consistent forger (or another release) would.
    `page` is the CERTIFICATE.md text; the default is the current render."""
    d = Path(tmp_path) / name
    d.mkdir()
    (d / ARTIFACT).write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")
    for f, p in PROJECTIONS.items():
        (d / f).write_text(json.dumps(_project(aj, p), indent=1, sort_keys=True) + "\n")
    (d / "CERTIFICATE.md").write_text(render(aj, pinned) if page is None else page)
    for fname, text in extra:
        (d / fname).write_text(text)
    ev = [{"path": p.relative_to(d).as_posix(), "sha256": _sha(p)}
          for p in sorted(d.rglob("*")) if p.is_file() and p.name != "vac.json"]
    commit = commit or ("1234567" if pinned else "v0.1.0")
    man = manifest_for(aj, commit=commit, pinned=pinned, issuer="egnaro9/deadcheck",
                       assay_sha256=_sha(d / ARTIFACT), evidence=ev)
    if man_edit:
        man_edit(man)
    (d / "vac.json").write_text(json.dumps(man, indent=1, ensure_ascii=False) + "\n")
    return d


def issued(per_class, clean, fa_hits, policy, multi=False):
    """assay.json from a real run. per_class maps a class to (n, hits); one
    checkpoint per class fires on `hits` of its specimens and on `fa_hits` of
    `clean` clean ones. multi=True puts every class under one checkpoint."""
    specs = [Specimen(f"k{j}", f"clean {j} {'FIRE' if j < fa_hits else ''}")
             for j in range(clean)]
    for c, (n, hits) in per_class.items():
        specs += [Specimen(f"{c}_{j}", f"{c} {j} {'FIRE ' + c if j < hits else ''}",
                           frozenset({c})) for j in range(n)]
    ss = SpecimenSet("set", specs)
    if multi:
        cps = [Checkpoint("cp_all", frozenset(per_class), lambda t: "FIRE" in t)]
    else:
        cps = [Checkpoint(f"cp_{c}", frozenset({c}),
                          lambda t, c=c: "FIRE" in t and (c in t or "clean" in t))
               for c in per_class]
    rub = Rubric("r", cps, kind="subject")
    pol = CoveragePolicy(*policy)
    a = run(rub, ss, pol)
    return assay_json(rub, ss, a, calibrate(ss), attack(rub, ss))


def restamp(aj, sep=None, fa=None, exact=True):
    """The same counts under another stated policy, power rewritten."""
    if sep is not None:
        aj["policy"]["min_separation"] = sep
    if fa is not None:
        aj["policy"]["max_false_alarm_rate"] = fa
    return fix_power(aj, exact=exact)


def from_rubric(specs, cps, policy):
    """assay.json from a real run of an explicit rubric. specs: (id, text,
    classes); cps: (id, targets, substring that makes it fire)."""
    ss = SpecimenSet("set", [Specimen(i, t, frozenset(c)) for i, t, c in specs])
    rub = Rubric("r", [Checkpoint(i, frozenset(tg), lambda t, w=w: w in t)
                       for i, tg, w in cps], kind="subject")
    a = run(rub, ss, CoveragePolicy(*policy))
    return assay_json(rub, ss, a, calibrate(ss), attack(rub, ss))


def flip(aj, cls, covering):
    """The same counts with class `cls` recorded as covered by `covering`."""
    c = next(c for c in aj["classes"] if c["defect_class"] == cls)
    c.update(covered=bool(covering), covering_checkpoints=sorted(covering),
             covered_n=int(bool(covering)), uncovered_n=int(not covering))
    aj["residual"] = sorted(x["defect_class"] for x in aj["classes"] if not x["covered"])
    return fix_power(aj)
