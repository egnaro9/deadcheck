"""A checkpoint cannot leave the ratchet by changing its name, and a class's
best separation is ratcheted as well as its covered flag."""

from __future__ import annotations

import pytest

from test_ratchet import BASE_SET, GOOD, MOLD, ROT, cp
from deadcheck import AssayError, Rubric, capability, compare, run

RENAMED = Rubric("r", [
    cp("cp_rot", [ROT], lambda t: "rotten" in t),
    cp("cp_mold_v2", [MOLD], lambda t: "mouldy" in t),
])


def base(r=GOOD):
    return capability(run(r, BASE_SET), BASE_SET)


def test_a_renamed_checkpoint_is_a_regression():
    rep = compare(base(), run(RENAMED, BASE_SET), BASE_SET)
    assert not rep.ok
    assert rep.vanished_checkpoints == ("cp_mold",)
    assert "checkpoint cp_mold disappeared" in rep.summary()


def test_retiring_it_with_a_reason_is_allowed_and_printed():
    rep = compare(base(), run(RENAMED, BASE_SET), BASE_SET,
                  retired={"cp_mold": "renamed to cp_mold_v2"})
    assert rep.ok, rep.summary()
    assert "retired on purpose: cp_mold (renamed to cp_mold_v2)" in rep.summary()


@pytest.mark.parametrize("retired", [{"cp_mold": ""}, {"cp_nope": "x"},
                                     {"cp_rot": "still here"}])
def test_a_bad_retirement_is_refused(retired):
    with pytest.raises(AssayError):
        compare(base(), run(RENAMED, BASE_SET), BASE_SET, retired=retired)


def test_a_class_best_separation_drop_is_a_regression():
    # rot is uncovered in both (the predicate also fires on clean text), so
    # the covered flag cannot move; the checkpoint is renamed and retired, so
    # the checkpoint row cannot catch it either. Only the class row can.
    leaky = Rubric("r", [cp("cp_rot", [ROT], lambda t: "rotten" in t or t == "fine"),
                         cp("cp_mold", [MOLD], lambda t: "mouldy" in t)])
    blind = Rubric("r", [cp("cp_rot_b", [ROT], lambda t: False),
                         cp("cp_mold", [MOLD], lambda t: "mouldy" in t)])
    b = base(leaky)
    assert b["classes"][ROT] == {"covered": False, "best_separation": 0.5}
    rep = compare(b, run(blind, BASE_SET), BASE_SET, retired={"cp_rot": "replaced"})
    assert not rep.ok
    assert rep.class_drops == ((ROT, 0.5, 0.0),)


def test_cli_retire_flag(tmp_path, monkeypatch):
    from deadcheck.cli import main
    import deadcheck.cli as cli
    import pathlib
    from deadcheck import save
    save(base(), tmp_path / "cap.json")
    monkeypatch.setattr(cli, "_material", lambda spec: BASE_SET)
    monkeypatch.setattr(cli, "_rubric", lambda spec: RENAMED)
    args = ["ratchet", "--pack", "x:y", "--rubric", "x:z", "--baseline",
            str(pathlib.Path(tmp_path / "cap.json"))]
    assert main(args) == 1
    assert main(args + ["--retire", "cp_mold=renamed"]) == 0
    assert main(args + ["--retire", "cp_mold"]) == 2
