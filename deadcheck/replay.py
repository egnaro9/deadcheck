"""Re-earn a bundle's raw counts by re-running its rubric on its material.

    deadcheck replay <certificate-dir> [...]

`recompute` checks a bundle's arithmetic. It cannot tell a measured hit count
from an invented one, because predicates are code and are not in the bundle.
This can, under three conditions, and it refuses (exit 2) when any is missing:

  1. the bundle names its rubric and pack as `module:attribute` specs
     (`provenance`, written by `deadcheck certify`);
  2. you run it from YOUR OWN git checkout of the issuer's repository, at the
     exact commit the bundle stamps, with the named modules tracked and
     unmodified there;
  3. the named modules live inside that checkout (never `deadcheck` itself,
     never an installed package, never anything in the bundle).

Then it imports those modules FROM YOUR CHECKOUT, rebuilds the material,
checks its fingerprint against `material_sha`, re-runs the assay, the
calibration and the declared attack battery under the recorded policy, and
rebuilds assay.json. Exit 0 only if the rebuilt record is byte-identical to
the bundle's. Exit 1 if it differs, or if the bundle fails `recompute`.

This RUNS CODE: the rubric and pack modules of the checkout you chose. That is
the code at the stamped commit you fetched yourself, the same code `--rubric`
runs for any other command. It never runs anything shipped inside a bundle.

Agreement rows need human ratings that are not in the bundle, so a bundle
carrying them cannot be fully replayed and is reported as such (exit 2).
"""

from __future__ import annotations

import importlib
import pathlib
import subprocess
import sys

from .model import AssayError
from .textsafe import plain

REPLAYED, MISMATCH, CANNOT = 0, 1, 2
_GIT_SAFE = ("-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")


def _git(checkout: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *_GIT_SAFE, *args], cwd=checkout,
                          capture_output=True, text=True)


def _module_file(checkout: pathlib.Path, mod: str) -> pathlib.Path:
    """The file `mod` must come from, inside the checkout, with every package
    on the way having its own tracked __init__.py."""
    parts = mod.split(".")
    if parts[0] == "deadcheck":
        raise AssayError("a replay spec may not name deadcheck itself")
    here = checkout
    files = []
    for p in parts[:-1]:
        here = here / p
        files.append(here / "__init__.py")
    leaf = here / parts[-1]
    files.append(leaf.with_suffix(".py") if leaf.with_suffix(".py").is_file()
                 else leaf / "__init__.py")
    for f in files:
        if not f.is_file() or f.is_symlink():
            raise AssayError(f"{mod}: {f.relative_to(checkout)} is not a file in the checkout")
        rel = f.relative_to(checkout).as_posix()
        if _git(checkout, "ls-files", "--error-unmatch", "--", rel).returncode != 0:
            raise AssayError(f"{mod}: {rel} is not tracked at the stamped commit")
        if _git(checkout, "status", "--porcelain", "--", rel).stdout.strip():
            raise AssayError(f"{mod}: {rel} is modified in this checkout")
    return files[-1].resolve()


def _load(checkout: pathlib.Path, spec: str):
    mod_name, _, attr = spec.partition(":")
    want = _module_file(checkout, mod_name)
    root = str(checkout)
    top = mod_name.split(".")[0]
    loaded = sys.modules.get(top)
    if loaded is not None:
        f = getattr(loaded, "__file__", None)
        if not f or not pathlib.Path(f).resolve().is_relative_to(checkout):
            raise AssayError(f"{top!r} is already imported from outside the checkout")
    sys.path.insert(0, root)
    try:
        mod = importlib.import_module(mod_name)
    except Exception as exc:                          # noqa: BLE001
        raise AssayError(f"importing {mod_name!r} from the checkout raised "
                         f"{type(exc).__name__}: {exc}") from exc
    finally:
        if sys.path and sys.path[0] == root:
            sys.path.pop(0)
    if pathlib.Path(getattr(mod, "__file__", "") or "").resolve() != want:
        raise AssayError(f"{mod_name!r} did not load from {want}")
    try:
        return getattr(mod, attr)
    except AttributeError:
        raise AssayError(f"{mod_name!r} has no attribute {attr!r}") from None


def replay(bundle: pathlib.Path, checkout: pathlib.Path | None = None) -> tuple[int, str]:
    from .adversary import GENERIC_EVASIONS, Evasion, attack
    from .assay import run
    from .bundle import check_bundle
    from .calibration import calibrate
    from .certificate import assay_json, canonical_json
    from .model import CoveragePolicy, Rubric, SpecimenSet, material_fingerprint
    from .specimens import Pack
    from .textsafe import plain

    bundle = pathlib.Path(bundle)
    name = plain(bundle.resolve().name)
    checkout = pathlib.Path(checkout or pathlib.Path.cwd()).resolve()
    if not bundle.is_dir():
        return CANNOT, f"no such bundle directory: {plain(str(bundle))}"
    aj, man, bad = check_bundle(bundle)
    if bad:
        return MISMATCH, (f"NOT REPLAYED: {name} fails recompute\n"
                          + "\n".join(f"  {plain(b)}" for b in bad))
    prov = aj["provenance"]
    if not prov["rubric"] or not prov["pack"]:
        return CANNOT, (f"CANNOT REPLAY {name}: the bundle names no rubric or "
                        "pack spec, so its counts stay the issuer's word")
    if aj["agreement"]:
        return CANNOT, (f"CANNOT REPLAY {name}: agreement rows need human "
                        "ratings that are not in the bundle")
    commit = man["protocol"]["issuer_commit"]
    if len(commit) != 40:
        return CANNOT, f"CANNOT REPLAY {name}: issuer_commit {commit!r} is not a commit"
    head = _git(checkout, "rev-parse", "HEAD")
    if head.returncode != 0:
        return CANNOT, f"CANNOT REPLAY {name}: {checkout} is not a git checkout"
    if head.stdout.strip() != commit:
        return CANNOT, (f"CANNOT REPLAY {name}: this checkout is at "
                        f"{head.stdout.strip()[:12]}, the bundle stamps {commit[:12]}. "
                        f"Check out {commit} and run again")
    try:
        rubric = _load(checkout, prov["rubric"])
        pack = _load(checkout, prov["pack"])
        extra = _load(checkout, prov["evasions"]) if prov["evasions"] else ()
        if not isinstance(rubric, Rubric):
            raise AssayError(f"{prov['rubric']} is not a Rubric")
        mat = pack.build() if isinstance(pack, Pack) else pack
        if not isinstance(mat, SpecimenSet):
            raise AssayError(f"{prov['pack']} is not a Pack or SpecimenSet")
        extra = tuple(extra)
        if not all(isinstance(e, Evasion) for e in extra):
            raise AssayError(f"{prov['evasions']} is not a sequence of Evasion")
    except AssayError as exc:
        return CANNOT, f"CANNOT REPLAY {name}: {plain(str(exc))}"

    if material_fingerprint(mat) != aj["material_sha"]:
        return MISMATCH, (f"REPLAY MISMATCH in {name}: {prov['pack']} at this "
                          f"commit fingerprints to {material_fingerprint(mat)}, "
                          f"the bundle records {aj['material_sha']}")
    pol = aj["policy"]
    policy = CoveragePolicy(pol["min_separation"], pol["max_false_alarm_rate"])
    try:
        a = run(rubric, mat, policy)
        cal = calibrate(mat)
        att = None
        if aj["attack"] is not None:
            pool = {e.id: e for e in GENERIC_EVASIONS + extra}
            missing = [b for b in aj["attack"]["battery"] if b not in pool]
            if missing:
                return CANNOT, (f"CANNOT REPLAY {name}: evasions {missing} are not "
                                "in the generic battery or the provenance evasions")
            att = attack(rubric, mat, tuple(pool[b] for b in aj["attack"]["battery"]),
                         max_combined=aj["attack"]["max_combined"])
        again = assay_json(rubric, mat, a, cal, att, (), provenance=prov)
    except AssayError as exc:
        return MISMATCH, f"REPLAY MISMATCH in {name}: re-running raised: {plain(str(exc))}"
    if canonical_json(again) == canonical_json(aj):
        n = len(aj["classes"])
        return REPLAYED, (f"replayed: {name} re-run at {commit[:12]} from this "
                          f"checkout; all raw counts and {n}/{n} classes identical")
    diffs = sorted(k for k in set(again) | set(aj) if again.get(k) != aj.get(k))
    return MISMATCH, (f"REPLAY MISMATCH in {name}: re-running {prov['rubric']} on "
                      f"{prov['pack']} at {commit[:12]} gives different "
                      f"{', '.join(diffs)}. The bundle's counts are not what "
                      "its own rubric measures")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("deadcheck: usage: deadcheck replay <certificate-dir> [...] "
              "(run from your checkout at the stamped commit)", file=sys.stderr)
        return CANNOT
    codes = []
    for a in args:
        try:
            code, report = replay(pathlib.Path(a))
        except Exception as exc:                      # noqa: BLE001
            code, report = CANNOT, f"could not replay {plain(str(a))}: {type(exc).__name__}: {plain(str(exc))}"
        print(report if code != CANNOT else f"deadcheck: {report}",
              file=sys.stdout if code != CANNOT else sys.stderr)
        codes.append(code)
    # a mismatch is a finding and outranks "could not run" on another bundle
    return MISMATCH if MISMATCH in codes else max(codes)


if __name__ == "__main__":
    raise SystemExit(main())
