"""Shared helpers for tests that issue real bundles and then attack them.

`reseal` is the forger's tool: after editing assay.json it regenerates every
derived file and the manifest with the package's own emitters, so a forged
bundle is as self-consistent as an issuer could make it. A verifier that only
checks hashes and the manifest's arithmetic passes such a bundle; one that
recomputes from the counts does not.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from deadcheck import calibrate, certify, run  # noqa: E402


def git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for c in (["init", "-q"], ["config", "user.email", "t@t"],
              ["config", "user.name", "t"]):
        subprocess.run(["git", *c], cwd=path, check=True, capture_output=True)
    (path / "x").write_text("x")
    subprocess.run(["git", "add", "x"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "i"], cwd=path, check=True,
                   capture_output=True)
    return path


def flight():
    from packs.flight_v1 import FLIGHT_V1
    return FLIGHT_V1.build()


def issue(tmp_path: Path, rubric, material=None, name: str | None = None,
          attack=None) -> tuple[Path, Path]:
    """Issue a real bundle from a clean throwaway repo. Returns (dir, repo)."""
    repo = tmp_path / "repo"
    if not (repo / ".git").exists():
        git_repo(repo)
    m = material if material is not None else flight()
    root = tmp_path / "certs"
    d = root / (name or rubric.id)
    certify(d, rubric, m, run(rubric, m), calibrate(m), attack, repo=repo,
            cert_root=root)
    return d, repo


def load_aj(d: Path) -> dict:
    return json.loads((d / "assay.json").read_text())


def save_aj(d: Path, aj: dict) -> None:
    (d / "assay.json").write_text(json.dumps(aj, indent=1, sort_keys=True) + "\n")


def reseal(d: Path, repo: Path) -> None:
    """Regenerate projections, CERTIFICATE.md and vac.json from assay.json."""
    from deadcheck.certificate import PROJECTIONS, _project, render, vac_manifest
    aj = load_aj(d)
    for fname, path in PROJECTIONS.items():
        (d / fname).write_text(json.dumps(_project(aj, path), indent=1,
                                          sort_keys=True) + "\n")
    (d / "CERTIFICATE.md").write_text(render(aj))
    issuer = json.loads((d / "vac.json").read_text())["protocol"]["issuer"]
    man = vac_manifest(d, repo, issuer)
    (d / "vac.json").write_text(json.dumps(man, indent=1) + "\n")


def forge(d: Path, repo: Path, fn) -> dict:
    aj = load_aj(d)
    fn(aj)
    save_aj(d, aj)
    reseal(d, repo)
    return aj
