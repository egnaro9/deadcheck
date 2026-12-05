# Changelog

## 0.2.0

Bundles issued by 0.1.0 are refused by this verifier (schema 2). Reissue them.

### Verification
- `recompute` and `registry` re-derive every derived field from the raw counts
  and the recorded policy: coverage flags, covering checkpoints, the floor, the
  calibration label and the power block. A bundle whose stored flags disagree
  with its own counts is rejected, even when its hashes and manifest were
  regenerated to match.
- The probe battery recorded in a bundle must be this verifier's battery, and
  each probe's coverage must follow from the classes it covered.
- `power` judges a class by the checkpoint that covers it, not by the best
  detection rate among checkpoints that do not.
- Both verifiers re-hash the evidence, rebuild `CERTIFICATE.md`, the
  projections and `vac.json` from `assay.json`, and require byte equality.
- The replay block is `python -I -m deadcheck.recompute <bundle-dir>`. It runs
  no code from the bundle or from the issuer's repository. Issuer, commit and
  rubric kind are labelled as declared in every certificate.
- Hostile bundles (symlinks, FIFOs, directories, oversized, malformed, deeply
  nested or duplicate-key JSON, NaN) are rejected with a reason. One bad
  bundle never aborts a registry build.

### Ratchet
- The baseline records each specimen's id, labels and transcript hash.
  Relabelled, rewritten or removed specimens and a changed policy are
  regressions. Unknown keys and figures that do not follow from the baseline's
  own rows are refused on load.

### CLI
- Exit codes: 0 clean, 1 a finding, 2 could not run. `calibrate` exits 1 on a
  cheap class. A spec naming the wrong kind of object, a module that raises on
  import, a malformed baseline and `--out` pointing at a file all exit 2 with
  one line, no traceback.
- `certify` stamps the full commit, refuses a non-empty or foreign output
  directory, and by default exempts the output directory's parent so several
  bundles can be issued in a row.

### Adapters
- promptfoo: `contains-any`/`contains-all` split string values the way
  upstream does; `starts-with` and `equals` no longer strip; `equals` with an
  object value compares parsed JSON; malformed configs are refused.
- OpenAI evals and Inspect: exact input matching, duplicate inputs with
  different ideals refused, `limit` must be positive, non-string ideals and
  targets refused, malformed JSONL names its line.
- Install hints use the GitHub URL, never the bare package name.

### Model
- A predicate must return a real `bool`. Ids must match whole (no trailing
  newline). `cohens_kappa` is undefined when either rater is constant.
  `earned` compares material fingerprints, not set ids.

### Docs and CI
- Every number in the README was recomputed from real output and the stale
  ones corrected; doc tests now pin them.
- CI pins actions to commit SHAs, pins readme-test-count to a commit, runs
  read-only, adds Python 3.13, and runs the certify, recompute, registry and
  vac-protocol verifier round trip.
