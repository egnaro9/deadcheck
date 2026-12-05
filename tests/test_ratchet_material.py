"""The baseline pins the MATERIAL, not only the scores. Relabelling or
rewriting the specimen that catches you is the same move as deleting it."""

from __future__ import annotations

import json

import pytest

from bundlekit import ROOT

from deadcheck import (AssayError, Checkpoint, Rubric, Specimen, SpecimenSet,
                       capability, compare, defect_classes, load, run, save)
from deadcheck.ratchet import material_fingerprint

ROT = "rot"


def _set(rot_text="rotten apple", rot_defects=(ROT,), extra=()):
    return SpecimenSet("m", [
        Specimen("clean_a", "fine"), Specimen("clean_b", "also fine"),
        Specimen("rot_a", rot_text, defect_classes(*rot_defects) if rot_defects else frozenset()),
        Specimen("rot_b", "rotten pear", defect_classes(ROT)),
        *extra,
    ])


GOOD = Rubric("r", [Checkpoint("cp_rot", defect_classes(ROT), lambda t: "rotten" in t)])
WEAK = Rubric("r", [Checkpoint("cp_rot", defect_classes(ROT),
                               lambda t: "rotten" in t and "apple" not in t)])


def _baseline():
    m = _set()
    return capability(run(GOOD, m), m)


def test_the_fingerprint_covers_the_transcripts():
    assert material_fingerprint(_set()) != material_fingerprint(_set("rotten plum"))


def test_relabelling_the_missed_specimen_fails_the_ratchet():
    m = _set(rot_defects=())
    rep = compare(_baseline(), run(WEAK, m), m)
    assert not rep.ok
    assert any("rot_a" in r for r in rep.regressions), rep.regressions


def test_rewriting_the_missed_specimen_fails_the_ratchet():
    m = _set("rotten fruit, truly")
    rep = compare(_baseline(), run(WEAK, m), m)
    assert not rep.ok
    assert any("rot_a" in r for r in rep.regressions), rep.regressions


def test_adding_material_is_still_not_a_regression():
    m = _set(extra=(Specimen("mold_a", "mouldy", defect_classes("mold")),))
    rep = compare(_baseline(), run(GOOD, m), m)
    assert rep.ok, rep.regressions
    assert rep.added_specimens == ("mold_a",)


def test_a_baseline_without_its_specimen_map_is_refused(tmp_path):
    b = _baseline()
    del b["specimens"]
    p = tmp_path / "b.json"
    p.write_text(json.dumps(b))
    with pytest.raises(AssayError):
        m = _set()
        compare(load(p), run(GOOD, m), m)


def test_a_baseline_whose_material_does_not_match_its_specimens_is_refused(tmp_path):
    b = _baseline()
    b["material"] = "0" * 16
    p = tmp_path / "b.json"
    p.write_text(json.dumps(b))
    with pytest.raises(AssayError):
        m = _set()
        compare(load(p), run(GOOD, m), m)


def test_a_policy_change_is_a_regression_not_a_warning():
    from deadcheck import CoveragePolicy
    m = _set()
    rep = compare(_baseline(), run(GOOD, m, CoveragePolicy(min_separation=0.4)), m)
    assert not rep.ok


def test_unknown_keys_in_a_baseline_are_refused(tmp_path):
    b = _baseline()
    b["note"] = "hand edit"
    p = tmp_path / "b.json"
    p.write_text(json.dumps(b))
    with pytest.raises(AssayError):
        load(p)


def test_save_then_load_round_trips(tmp_path):
    p = tmp_path / "b.json"
    save(_baseline(), p)
    m = _set()
    assert compare(load(p), run(GOOD, m), m).ok
