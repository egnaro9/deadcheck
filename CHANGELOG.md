# Changelog

## 0.3.0

Bundles issued by 0.2.0 are refused by this verifier (schema 3). Reissue them.

### Replay
- New `deadcheck replay <bundle>`, run from your own checkout at the stamped
  commit: imports the rubric, pack and evasions the bundle names (tracked and
  unmodified there, never `deadcheck` itself), re-runs the assay, calibration
  and declared attack under the recorded policy, and exits 0 only if the
  rebuilt `assay.json` is byte-identical. `certify` records those specs.
- `deadcheck registry --replay CHECKOUT` replays every row. Each board row
  says whether it was replayed or is issuer-reported; a replay mismatch is a
  rejection. The board, the certificate page, the manifest limitations and
  `recompute` output say that raw counts are the issuer's word unless replayed.

### Verification
- `assay.json` records the specimen list (ids, labels, text hashes). Every
  denominator, class size and attack total is bounded by it; evaded ids must be
  defective specimens; evasion ids must come from the recorded battery;
  `searched_up_to` and `exhaustive` must follow from it. Agreement rows are
  type- and range-checked.
- Two bundles claiming the same rubric on the same material are both refused
  as a conflict, whatever their names.
- Every name a bundle controls is escaped before it is printed to the board or
  a terminal; a newline in a file name cannot forge a row.
- The coverage policy is printed on every certificate page and board row, and a
  non-default policy is flagged there and in the limitations.

### Certify
- Refuses rubric, pack or evasion modules that are untracked, ignored,
  modified or inside the exempt root, and a `--cert-root` that is the
  repository root or above, holds the deadcheck package, or holds tracked
  files. A rubric whose source lies outside the stamped repository records no
  replay specs.
- Refuses an output directory holding a different bundle; a byte-identical
  reissue may overwrite. (0.2.0's changelog said it refused a non-empty
  directory; it only refused foreign files.)
- New `--evasions` and `--max-combined`. git runs with `core.fsmonitor` and
  hooks disabled.

### Ratchet
- A baseline checkpoint that disappears is a regression unless retired with a
  reason (`--retire cp=reason`). Class best separation is ratcheted too.
- CI compares against the base branch's `capability.json`, not the PR's.

### CLI
- An exception from a pack's injection, a pack build, or any other uncaught
  error exits 2 with one line; a module calling `sys.exit` on import exits 2.
- `recompute` refusals go to stderr with the `deadcheck:` prefix, and `.`
  prints the directory's name.
- `python -m deadcheck.recompute` and `python -m deadcheck.replay` turn an
  unexpected crash into exit 2 as well, so a crash cannot read as a rejection.

### Adapters
- promptfoo `regex` translates JavaScript's dialect (ASCII `\d \w \b`, the JS
  `\s` set, `.` and `$` semantics) and refuses constructs the dialects read
  differently; `equals` on objects is strict like `util.isDeepStrictEqual`;
  numbers print like JavaScript's `String()`. Pinned by a 512-case Node.js table.
- The request/reply boundary is the first line starting with `REPLY:`; the
  evals and Inspect adapters refuse a request containing one.

### Docs and CI
- README registry block regenerated from real CLI output; quickstart runs as
  printed; doc tests pin the registry, agreement and staleness claims.
- CI pins pytest, setuptools and wheel through `ci/constraints.txt`, checks the
  console script from the wheel, lets the power step tolerate only a finding
  (exit 1), asserts the tamper edit applied and that the rejection is exit 1
  with its reason (not any nonzero exit), and replays both bundles.
- `examples/flight_rubric.py` runs as a script again.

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
