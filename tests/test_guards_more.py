"""Guards the README lists, each pinned by a test that a mutation of the
guard turns red."""

from __future__ import annotations

import pytest

from bundlekit import ROOT  # noqa: F401  (puts the checkout on sys.path)

from deadcheck import (AssayError, Checkpoint, Rubric, Specimen, SpecimenSet,
                       calibrate, defect_classes, run)
from deadcheck.agreement import cohens_kappa
from deadcheck.calibration import earned
from deadcheck.report import markdown


def _mat():
    return SpecimenSet("m", [
        Specimen("c0", "clean zero"), Specimen("c1", "clean one"),
        Specimen("r0", "rot here", defect_classes("rot")),
        Specimen("m0", "mold here", defect_classes("mold")),
    ])


def test_off_target_fires_are_counted_and_printed():
    cp = Checkpoint("cp_rot", defect_classes("rot"), lambda t: "here" in t)
    a = run(Rubric("r", [cp]), _mat())
    (res,) = a.checkpoints
    assert (res.fired_on_other, res.n_other) == (1, 1)
    assert "off-target" in markdown(a).lower()


def test_duplicate_specimen_ids_are_refused():
    with pytest.raises(AssayError, match="duplicate specimen id"):
        SpecimenSet("m", [Specimen("a", "x"), Specimen("a", "y", defect_classes("rot"))])


def test_duplicate_checkpoint_ids_are_refused():
    cp = Checkpoint("cp", defect_classes("rot"), lambda t: True)
    with pytest.raises(AssayError, match="duplicate checkpoint id"):
        Rubric("r", [cp, cp])


def test_kappa_is_undefined_when_either_rater_never_varies():
    assert cohens_kappa([True, True, True], [False, False, False])[0] is None
    assert cohens_kappa([True, True, True], [True, False, True])[0] is None
    k, _ = cohens_kappa([True, False, True, False], [True, False, False, False])
    assert k is not None


@pytest.mark.parametrize("value", [None, "False", 1, 0, []])
def test_a_predicate_must_return_a_real_bool(value):
    cp = Checkpoint("cp", defect_classes("rot"), lambda t, v=value: v)
    with pytest.raises(AssayError):
        run(Rubric("r", [cp]), _mat())


@pytest.mark.parametrize("bad", ["abc\n", "abc\n\n", "Abc", "a-b", ""])
def test_ids_are_matched_whole(bad):
    with pytest.raises(AssayError):
        Specimen(bad, "text")


def test_earned_refuses_a_floor_from_different_material_with_the_same_id():
    from examples.flight_rubric import SPECIMENS, written_v2
    from packs.flight_v1 import FLIGHT_V1
    a = run(written_v2, SPECIMENS)
    with pytest.raises(AssayError):
        earned(a, calibrate(FLIGHT_V1.build()))
    assert earned(a, calibrate(SPECIMENS)) >= 0
