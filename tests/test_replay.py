"""`deadcheck replay` re-earns a bundle's raw counts; `certify` stamps only
source the stamped commit contains.

Each test builds its own issuer repository holding a COPY of the flight pack
and rubric under a unique package name, so the modules a replay imports come
from that checkout and nowhere else.
"""

from __future__ import annotations

import importlib
import json
import shutil
import subprocess
import sys
import uuid

import pytest

from bundlekit import ROOT, forge, git_repo, load_aj
from deadcheck import build, calibrate, certify, render_markdown, run
from deadcheck.adversary import GENERIC_EVASIONS, attack
from deadcheck.model import AssayError
from deadcheck.replay import CANNOT, MISMATCH, REPLAYED, replay


def _git(repo, *a):
    return subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True,
                          text=True).stdout


@pytest.fixture
def issuer(tmp_path):
    pkg = f"rp_{uuid.uuid4().hex[:10]}"
    repo = git_repo(tmp_path / "issuer")
    (repo / pkg).mkdir()
    (repo / pkg / "__init__.py").write_text("")
    (repo / ".gitignore").write_text("__pycache__/\n")
    shutil.copy(ROOT / "packs" / "flight_v1.py", repo / pkg / "pack.py")
    shutil.copy(ROOT / "examples" / "flight_rubric.py", repo / pkg / "rubric.py")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "rubric and pack")
    sys.path.insert(0, str(repo))
    try:
        mod_r = importlib.import_module(f"{pkg}.rubric")
        mod_p = importlib.import_module(f"{pkg}.pack")
        yield repo, pkg, mod_r, mod_p
    finally:
        sys.path.remove(str(repo))
        for k in [k for k in sys.modules if k == pkg or k.startswith(pkg + ".")]:
            del sys.modules[k]


def _issue(repo, pkg, mod_r, mod_p, rubric="written_v2", claim=None, name="b",
           with_attack=True, **kw):
    r = getattr(mod_r, rubric)
    m = mod_p.FLIGHT_V1.build()
    rep = attack(r, m, GENERIC_EVASIONS + tuple(mod_p.EVASIONS), max_combined=2) \
        if with_attack else None
    prov = {"rubric": f"{pkg}.rubric:{claim or rubric}", "pack": f"{pkg}.pack:FLIGHT_V1",
            "evasions": f"{pkg}.pack:EVASIONS" if with_attack else None}
    out = repo / "certs" / name
    certify(out, r, m, run(r, m), calibrate(m), rep, repo=repo, provenance=prov, **kw)
    return out


def test_an_honest_bundle_replays(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p)
    code, msg = replay(d, repo)
    assert code == REPLAYED, msg
    import re
    # the README prints this line with <commit> in place of the hash
    assert re.fullmatch(r"replayed: b re-run at [0-9a-f]{12} from this "
                        r"checkout; all raw counts and 3/3 classes identical", msg), msg


def test_the_board_marks_a_replayed_row(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p)
    plain_board = render_markdown(build([d]))
    assert "| issuer-reported |" in plain_board and "| **replayed** |" not in plain_board
    reg = build([d], replay_from=repo)
    assert reg.rows[0].basis == "replayed"
    assert "| **replayed** |" in render_markdown(reg)


def test_self_consistent_forged_counts_are_caught_only_by_replay(issuer):
    """The evaded list and the evasion rate are edited together and the
    bundle resealed, so every hash, projection and manifest agrees and every
    bound holds: recompute passes it. The replay re-runs the attack from the
    checkout and the counts differ."""
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p, rubric="written_v2", name="forged")

    def lie(aj):
        # a consistent edit no bound can see: the caught count, the
        # evaded list and the rate all moved together
        a = aj["attack"]
        a["evaded"] = a["evaded"][:1]
        a["evasion_rate"] = round(1 / a["n_caught"], 4)
    forge(d, repo, lie)
    from deadcheck.recompute import check
    assert check(d)[0] == 0, "fixture must pass recompute"
    code, msg = replay(d, repo)
    assert code == MISMATCH, msg
    assert "attack" in msg
    reg = build([d], replay_from=repo)
    assert reg.rows == () and "REPLAY MISMATCH" in reg.rejected[0].reasons[0]


def test_a_rubric_relabelled_in_provenance_mismatches(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p, rubric="naive_v1", claim="written_v2", name="swap")
    code, msg = replay(d, repo)
    assert code == MISMATCH, msg


def test_a_checkout_at_another_commit_cannot_replay(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p)
    (repo / "later.txt").write_text("x")
    _git(repo, "add", "later.txt"), _git(repo, "commit", "-qm", "later")
    code, msg = replay(d, repo)
    assert code == CANNOT and "stamps" in msg


def test_a_modified_module_in_the_checkout_cannot_replay(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p)
    with open(repo / pkg / "rubric.py", "a") as fh:
        fh.write("\n# edited\n")
    code, msg = replay(d, repo)
    assert code == CANNOT and "modified" in msg


def test_a_bundle_without_provenance_cannot_replay(tmp_path):
    from bundlekit import issue
    from examples.flight_rubric import written_v2
    d, repo = issue(tmp_path, written_v2)
    assert load_aj(d)["provenance"] == {"rubric": None, "pack": None, "evasions": None}
    code, msg = replay(d, repo)
    assert code == CANNOT and "issuer's word" in msg
    lim = json.loads((d / "vac.json").read_text())["claim"]["limitations"]
    assert any(x.startswith("COUNTS ARE DECLARED AND NOT REPLAYABLE") for x in lim)


def test_a_spec_naming_deadcheck_itself_is_refused(issuer):
    from deadcheck.replay import _module_file
    repo, *_ = issuer
    with pytest.raises(AssayError):
        _module_file(repo, "deadcheck.cli")


def test_replay_cli_exit_codes(issuer, monkeypatch):
    from deadcheck.cli import main
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p)
    monkeypatch.chdir(repo)
    assert main(["replay", str(d)]) == 0
    assert main(["replay", str(repo / "nope")]) == 2


# ------------------------------------------------- certify: sources (M2)

def test_an_untracked_rubric_module_is_refused(issuer):
    repo, pkg, r, p = issuer
    _git(repo, "rm", "-q", "--cached", f"{pkg}/rubric.py")
    _git(repo, "commit", "-qm", "untrack")
    with pytest.raises(AssayError, match="untracked"):
        _issue(repo, pkg, r, p)


def test_an_ignored_rubric_module_is_refused(issuer):
    repo, pkg, r, p = issuer
    _git(repo, "rm", "-q", "--cached", f"{pkg}/rubric.py")
    with open(repo / ".gitignore", "a") as fh:
        fh.write(f"{pkg}/rubric.py\n")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-qm", "ignore it")
    with pytest.raises(AssayError, match="ignored"):
        _issue(repo, pkg, r, p)


def test_a_modified_rubric_module_is_refused(issuer):
    repo, pkg, r, p = issuer
    with open(repo / pkg / "rubric.py", "a") as fh:
        fh.write("\n# edited\n")
    with pytest.raises(AssayError, match="dirty|uncommitted"):
        _issue(repo, pkg, r, p)


@pytest.mark.parametrize("root", [".", "pkg", ".."])
def test_a_cert_root_covering_source_is_refused(issuer, root):
    repo, pkg, r, p = issuer
    cr = {"." : repo, "pkg": repo / pkg, "..": repo.parent}[root]
    with pytest.raises(AssayError, match="cert-root"):
        _issue(repo, pkg, r, p, cert_root=cr)


def test_a_cert_root_holding_the_deadcheck_package_is_refused(tmp_path):
    from deadcheck.certificate import _check_cert_root
    with pytest.raises(AssayError, match="deadcheck package"):
        _check_cert_root(git_repo(tmp_path / "r"), ROOT / "deadcheck")


def test_rubric_source_outside_the_stamped_repo_is_not_replayable(tmp_path):
    # The CLI names examples.* from this checkout but stamps a different
    # repository; the bundle must not claim replayability from it.
    from examples.flight_rubric import written_v2
    from packs.flight_v1 import FLIGHT_V1
    m = FLIGHT_V1.build()
    repo = git_repo(tmp_path / "other")
    out = tmp_path / "certs" / "x"
    certify(out, written_v2, m, run(written_v2, m), calibrate(m), repo=repo,
            cert_root=tmp_path / "certs",
            provenance={"rubric": "examples.flight_rubric:written_v2",
                        "pack": "packs.flight_v1:FLIGHT_V1"})
    assert load_aj(out)["provenance"]["rubric"] is None


# ------------------------------------------------- certify: reissue (M10)

def test_certify_refuses_a_folder_holding_another_bundle(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p, rubric="naive_v1", name="slot")
    before = {f.name: f.read_bytes() for f in d.iterdir()}
    with pytest.raises(AssayError, match="different bundle"):
        _issue(repo, pkg, r, p, rubric="written_v2", name="slot")
    assert {f.name: f.read_bytes() for f in d.iterdir()} == before


def test_a_byte_identical_reissue_is_allowed(issuer):
    repo, pkg, r, p = issuer
    d = _issue(repo, pkg, r, p, name="same")
    before = {f.name: f.read_bytes() for f in d.iterdir()}
    _issue(repo, pkg, r, p, name="same")
    assert {f.name: f.read_bytes() for f in d.iterdir()} == before
