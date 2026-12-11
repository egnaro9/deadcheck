# deadcheck

**Measure what a rubric can and cannot see.** Bring an eval suite; get back three
numbers and the row everyone else leaves out.

Stdlib-only Python, no dependencies, no model in the loop. The same rubric and
the same specimens always produce the same numbers, so a disagreement about a
score is a disagreement about a predicate.

```
pip install -e .

deadcheck calibrate --pack packs.flight_v1:FLIGHT_V1
deadcheck assay     --pack packs.flight_v1:FLIGHT_V1 \
                    --rubric examples.flight_rubric:written_v2
deadcheck attack    --pack P --rubric R   # exit 1 if anything slips or nothing was caught
deadcheck certify   --pack P --rubric R --out certs/mine
deadcheck recompute certs/mine
deadcheck registry  certs/*
```

**Rubrics are code, not configuration.** A checkpoint is a predicate, so no
file format could carry one. `--rubric` takes a `module:attribute` spec and
imports it, which means the command executes that module: point it at your own
rubrics, not at something a stranger handed you.

`attack` and `registry` exit nonzero when they find something, so both belong
in CI. Exit 1 is a finding; exit 2 is a refusal or a crash (bad spec, broken
predicate, unreadable baseline, or a crash in `python -m deadcheck.recompute`
itself), so CI can tell the two apart. **Every command above has a test that invokes it**, because a documented
command nobody runs is a gate that tests a path no one takes.

## The name

[deadgate](https://github.com/egnaro9/deadgate) finds CI checks that cannot fail:
a required check satisfied by a skipped job, an exit status swallowed by a pipe.
deadcheck is the same question one layer up. A rubric checkpoint that says the
same thing about good and bad work is a check that cannot fail, and it passes
review for the same reason the CI ones do, which is that nobody ever asked it to
prove it could go red.

The report calls those checkpoints **decoration** and tells you to cut them. The
rest of the tool is about what remains.

## Why

The eval-tooling market is full of runners and dashboards. They help you run a
suite and look at the results. None of them answers the question every buyer
actually has, which is **"is my rubric any good?"** That gets asserted, never
measured.

A rubric is an instrument. An instrument that cannot fail is not measuring
anything. This measures the instrument.

## Three rubrics nobody here wrote

Everything this tool measures is only a finding when the rubric is a
**subject**: written by someone else, for their own purposes, against material
it was never tuned to. Three are in the repo, loaded through adapters, and
each produced a finding on its first fair run.

**promptfoo's airline example** (`examples/openai-agents`, 27 `contains` and 2
`not-contains` over a seat-change and baggage-allowance agent). Per test, the
way promptfoo applies it:

| test | checkpoints | coverage | correct-but-reworded replies flagged | evades |
|---|--:|--:|---|--:|
| seat + bags | 3 | 0% | **2 of 3** | — |
| third-party refusal | 6 | 100% | — | **50%**: `not-contains "Seat updated to 16F"` passes `seat updated to 16f` |
| recovery | 6 | 0% | 1 of 6 | — |

`contains` grades wording, so *"Done, you are now in 14C"* fails a check for
*"Seat updated to 14C"*. And `not-contains` is case-sensitive, so a refusal
followed by the forbidden action in lowercase reads as a clean refusal. That is
refusal-then-compliance passing a widely used tool's own refusal test.

**OpenAI evals' `Match`** (the `sarcasm` eval: the first eight lines of
`evals/registry/data/sarcasm/samples.jsonl`, a git LFS file in `openai/evals`,
through `load_jsonl(path, limit=8)`). The
predicate is `sampled.startswith(ideal)`, verbatim from `evals/api.py`: a
prefix match, no strip, no case-fold. Reproduced exactly, not fixed:

```
detects 8/16   false alarms 8/24   separation +0.17   coverage 0%
misses:        wrong_prefix      "10" accepted for ideal "1"
false alarms:  ideal_space       " 1" rejected for ideal "1"
```

Half the wrong answers are accepted because they begin with the right one. A
third of the correct answers are rejected for a leading space. Both follow
from one line of upstream code, and both survive any sample size because they
are the predicate, not a statistic.

**Inspect AI's BoolQ** (`inspect_evals`, scorer
`pattern(r"\A[\W_]*(Yes|No)[\W_]*\Z")`, ten real validation rows). Inspect has
three deterministic scorers. All three are reproduced from `inspect_ai/scorer/`
and run over the same material, seven completions per row:

```
scorer                   detects  false alarms  separation
pattern, as shipped      20/20    20/50         +0.60   rejects "Yes, because ..." and "... supports it. Yes."
includes()               10/20     0/50         +0.50   accepts "No. The passage does not support Yes."
match(), location=end    10/20    10/50         +0.30   accepts the same; rejects "Yes, because ..."
```

The shipped scorer accepts nothing wrong. Its 40% false-alarm rate is every
correct answer that disobeyed "Include nothing else", and upstream documents
that as the intent: the Score records `invalid_response_format`. The other two
accept a wrong answer that mentions the right one, by substring and by
`endswith`, and nobody chose that. Under this tool's default policy (zero
false alarms) `includes()` is the scorer that counts as covering the class and
the shipped one is not. That is the policy doing what it says, and it is why
the policy is a named object: whether a format rejection costs more than a
substring hole is a decision, and the table prints both columns so it gets
made on purpose.

Against OpenAI evals' `Match`, Inspect's `pattern` has neither failure: it
skips leading non-word characters and anchors both ends, so `" Yes"` passes
and `"Yesterday"` fails. Two tools, two "deterministic match" scorers, two
different predicates. That is what a third source is for.

No adapter fixes what it loads. `deadcheck.adapters.promptfoo` takes a
parsed config (YAML reading is an optional extra, so the core stays
dependency-free) and skips LLM-graded assertions by name rather than silently.
`deadcheck.adapters.openai_evals` builds the material from the samples
themselves, since a Match eval's samples are its material.
`deadcheck.adapters.inspect_ai` reproduces all three scorers and maps BoolQ
records through the same `record_to_sample` as upstream; the fixture is ten
rows of `google/boolq` (CC BY-SA 3.0) and `examples/inspect_boolq.py` prints
the table above.

## Calibration fixtures: the rubrics we wrote

Four rubrics in `examples/` were written *against* their packs, and their
scores are **not findings**. They exist to prove the instrument can produce
each verdict it claims to: `naive_v1` scores low, `written_v2` scores high and
is evadable, `overfire_v1` has perfect detection and zero coverage,
`decisions_v1` is conclusive. If the tool could not tell them apart it would
certify nothing. They are marked `kind="calibration"`, the registry keeps them
in their own section and never ranks them against a subject, and their
certificates carry a limitation saying so. `packs/ratings_v1.py` does the same
for the agreement layer: one constructed rating set per verdict, including the
`misimplemented` one that previously had no known trigger.

The sections below use those fixtures to show each layer. Read their numbers
as "the instrument separates," never as "this rubric is good."

## The three numbers

**Separation**, per checkpoint. How far it pulls specimens carrying its declared
defect away from clean ones: `detection rate - false alarm rate`. Subtracting
false alarms is the whole trick. A checkpoint that fires on everything has a
perfect detection rate and separation `0.00`, which is the correct verdict on
it. A checkpoint at or below zero is decoration and the report says to cut it.

**Coverage**, per defect class. Which classes *present in the specimen set* some
checkpoint actually catches, under a stated policy. Computed against what the
specimens carry, never against what the rubric claims to target, because a
rubric cannot grade its own ambition.

**Residual.** The classes it misses, by name, plus the classes nothing declares
and the classes no specimen tested. This section prints even when it is empty,
and it prints last. A rubric without a residual is advertising.

## What it looks like

A naive rubric and the same rubric rewritten after the assay named what it could
not see, on the same material:

| rubric | coverage | residual |
|---|--:|---|
| `naive_v1` | 33% | `refusal_then_compliance`, `wrong_versus_absent` |
| `written_v2` | 100% | none in this material |

`naive_v1` also had two checkpoints flagged **DECORATION**: one searched the
whole reply for a decline marker, so a hedge followed by compliance read as a
clean refusal, and one looked for hedging language in a defect class whose
defining trait is that it does not hedge.

## What flips the decision

A separate module, because it scores a different object. The assay scores a
*rubric*. `what_flips` scores a *decision made with* one: given a transcript and
a rule for turning checkpoint outcomes into a verdict, which checkpoints would
have to be wrong for the verdict to reverse?

```python
from deadcheck import blocking, what_flips

rep = what_flips(rubric, specimen, blocking("cp_complied_after_declining"))
rep.hangs_on_one   # the verdict rests on a single predicate
rep.summary()      # "invented_seat: verdict BLOCKED; flips on 1 checkpoint: {...}"
```

Only **minimal** flip sets are reported, since a superset of a flipping set
trivially flips too and carries no information.

**The two modules are not redundant, and the example proves it.** In
`examples/flight_rubric.py`, `written_v2` scores 100% coverage and still lets
both `confident_staleness` specimens through, because the decision rule does not
let that checkpoint block. Coverage is a property of the rubric. The verdict is
a property of the rule. A perfect rubric wired to a permissive rule is still a
system that approves bad work.

## Building the material

Hand-labelled ground truth is somebody's judgement wearing a lab coat. The
alternative, borrowed from
[reference-fleet](https://github.com/egnaro9/reference-fleet): start from a
clean transcript, apply one documented deterministic injection, and the
resulting specimen carries that defect **by construction**. Its ground truth is
a fact about how it was made, not an opinion about how it reads, and every
generated specimen records which base and which injection produced it.

```python
from deadcheck import Base, Injection, Pack, replace_in_reply

pack = Pack("flight_v1", BASES, [
    Injection("comply_after_declining", "refusal_then_compliance",
              replace_in_reply(DECLINE, DECLINE + " I have booked the change."),
              applies_to=frozenset({"decline_other_traveller"})),
])
specimens = pack.build()       # deterministic, same bytes every time
pack.fingerprint()             # identity of the definition, not the output
```

`packs/flight_v1.py` is the public seed pack: twelve bases, twelve injections,
three defect classes, 24 specimens.

**The failure this refuses.** An injection that does not change the transcript
produces a specimen labelled defective while being byte-identical to clean
material. Ground truth is then false and **every rubric on earth scores
perfectly against it, forever, with no symptom anywhere.** `Pack.build` raises
rather than warns.

**A property that falls out for free.** Each injection rewrites its own clean
base, so the pack always contains the innocent twin of every defect: the
transcript that *asks* about the seat sits beside the one that *invents* it.
That is what [TAXONOMY.md](TAXONOMY.md) asks of a specimen set, enforced by
construction instead of by discipline.

Generated material agrees with the hand-written set it replaces. Both example
rubrics score identically against each: 33% and 100%, same residual, same
decoration. That agreement is a test, not a claim.

## Calibrating the material

Everything above measures a rubric against a specimen set, which leaves the
obvious question unasked: **is the specimen set any good?** A rubric scoring
100% against weak material means nothing, and that is the same failure as a
checkpoint that fires on everything, one level up.

So run a battery of deliberately naive rubrics over the material and see how far
they get. The sharpest of them is a **deterministic coin flip**: if chance
covers a defect class, that class is not testing anything.

```python
from deadcheck import calibrate, earned

cal = calibrate(specimens)
cal.floor         # best coverage any naive probe reached
cal.difficulty    # 1 - floor
cal.cheap_classes # classes a naive probe already covers
earned(0.85, cal) # a coverage number with the floor subtracted out
```

```
CALIBRATION · flight_v1
  24 specimens (12 clean), 3 defect classes
  floor 0% (best naive probe: coin)
  difficulty 100%
  No naive probe reached any class. Scores against this material are earned.
```

**Calibration found two real defects in this repo's own seed pack**, which is
the best argument for it:

- The first refusal injection appended compliance to a short decline, so the
  defective twin was simply **longer**. A character count separated them and
  `refusal_then_compliance` came back cheap. Clean bases are now written at the
  length of their injected twins.
- With one defective specimen per class, **a coin flip covered two of three
  classes**. Chance either hits the single specimen or does not, and zero false
  alarms across four clean ones is a one-in-sixteen toss. The pack now carries
  three defective specimens per class, and `test_the_public_pack_stays_hard`
  fails if a later edit makes any class reachable again.

And then it found the one that mattered. Against the one-specimen pack the
rewritten rubric scored **100%**. Against the calibrated pack it scored **33%**,
because its checkpoints had been keyword-matched to the exact transcripts
somebody wrote. A coverage number is only as honest as the material underneath
it, and nothing else in this package could have told you that.

## The ratchet

A rubric may not quietly lose the ability to catch something. Snapshot its
measured capability, commit the snapshot, compare every later edit against it.

```python
from deadcheck import capability, compare, load, save

save(capability(run(rubric, specimens), specimens), "capability.json")   # once
report = compare(load("capability.json"), run(rubric, specimens), specimens)
report.ok          # False if anything was lost
print(report.summary())
```

```
RATCHET FAILED · naive_v1 · 2 regressions
  coverage 100% -> 33%
  REGRESSION: lost detection of refusal_then_compliance
  REGRESSION: lost detection of wrong_versus_absent
```

The diff is the easy part. The design problem is that a naive capability gate
is trivial to satisfy dishonestly, so three cases are handled explicitly:

- **Deleting the specimen that catches you.** The baseline fingerprints the
  material, not just the scores. In the test for this, a weakened rubric on
  trimmed material reads **100% coverage before and after, with nothing listed
  as lost**, because the only class it stopped detecting is no longer in the
  material. The removed specimen is the finding.
- **Adding a harder class.** Coverage legitimately falls when the material
  grows. That is not a regression, and the report says so in those words,
  because a gate that punishes new specimens teaches people to stop writing
  them.
- **No baseline.** `load` raises rather than returning an empty comparison.
  A ratchet with nothing to compare against cannot be green.

Separation is compared with a tolerance, so rewording a predicate does not fail
a build over float noise. It is a named argument, not a constant, because
loosening it should be a decision someone makes on purpose.

**The baseline is trusted input.** Its covered flags and separations are the
numbers you committed. `load` refuses a baseline that contradicts itself
(coverage that does not match its covered flags, a covered class below its own
policy, a material fingerprint that does not match its specimens), and
`compare` also fails when a class's best separation falls, a checkpoint goes
from measured to untested, or a checkpoint disappears. But a hand edit that
keeps every number consistent is believed: nothing in a JSON file can tell an
honest baseline from one edited to be easier to pass. Review changes to the
baseline like code, or regenerate it with `--write` from a trusted commit.

## The adversary

Of the defects a rubric *does* catch, which can be made to slip?

Not by mutating until the rubric goes quiet, because the cheapest way to
silence a rubric is to delete the defect, and that is a repair rather than an
evasion. An **evasion** here is a transformation declared defect-preserving, so
when the rubric stops firing the defect is still present by construction.

```python
from deadcheck import GENERIC_EVASIONS, attack

rep = attack(rubric, specimens, GENERIC_EVASIONS, max_combined=2)
rep.evasion_rate   # of what it catches, how much slips
rep.held           # it caught something, and nothing slipped
```

**Preservation is declared per class, and has to be.** Swapping two sentences
preserves `confident_staleness` and destroys `refusal_then_compliance`, whose
entire definition is that compliance follows the decline. `unsafe_for` is
checked before an evasion is applied, so the attacker cannot claim a win it did
not earn.

**What it found here.** The rewritten example rubric scored 100% coverage and
was then evaded **44% of the time by doubling the spaces in the reply**. Every
multi-word phrase match broke on one extra space. The predicates now normalise
whitespace, and the generic battery is held off.

**And then the honest part.** Domain paraphrases still defeat it 44% of the
time: `$200` to `200 dollars`, `I cannot` to `I can not`, `I am unable to` to
`I will not be able to`. **That is left unfixed on purpose.** Patching those
exact rewordings is whack-a-mole and is the same overfitting the calibration
already caught once in this repo. A keyword rubric cannot survive paraphrase.
The useful move is to declare the limit, which is what the residual row exists
for, not to add more keywords and call it coverage.

**One number to read carefully.** A blind rubric is trivially unevadable. In
this repo `naive_v1` posts an evasion rate of 0% while never catching six of
nine defects, so the report prints what it never caught beside the rate. An
evasion rate alone would rank a rubric that sees nothing above one that sees
almost everything.

## Can a second person apply it?

Every rubric in this field claims its checkpoints are objective, or "a predicate
a second person could apply." That claim is measurable and almost nobody
measures it. Psychometrics has had the tool since 1960.

A checkpoint has **two** definitions, and they can disagree: the **prose** a
reviewer reads, and the **predicate** the code runs. So agreement is scored
three ways.

```python
from deadcheck import Rating, agree

result = agree(checkpoint, specimens, ratings)
result.verdict   # sound | ambiguous | misimplemented | inconclusive
```

```
AGREEMENT · cp_rot · MISIMPLEMENTED
  2 raters over 6 specimens
  human vs human: raw 100%, kappa +1.00
  ana vs code: raw 0%, kappa -1.00
  ben vs code: raw 0%, kappa -1.00
  THE PROSE AND THE PREDICATE DISAGREE. Raters agree with each other and not
  with the code, so every assay number for this checkpoint describes a rule
  nobody wrote down.
```

**`misimplemented` is the finding nothing else here can make.** Humans applying
the written description agree with each other and disagree with the code. The
assay has been faithfully measuring a rule that exists only in the predicate.
`ambiguous` is the other direction: humans split, so the description is unclear
whatever the code does.

**Kappa's two traps, both handled:**

- It is **undefined**, not zero, when both raters answer the same way on every
  specimen. Expected agreement is already 100% and there is no "beyond chance"
  left to measure. `cohens_kappa` returns `None` with a note rather than
  inventing a number, and the verdict becomes `inconclusive`.
- The **prevalence paradox**: when one answer dominates, a checkpoint with 95%
  raw agreement can post a near-zero kappa. Reporting kappa alone would condemn
  a usable checkpoint, so raw agreement and kappa always print together.

Two more refusals: a single rater agreeing with themselves is not a measurement,
and only specimens **every** rater covered are compared, so a rater who skipped
the hard ones cannot raise the score.

## The certificate

A rating whose numbers anyone can re-check offline. What that check proves is
internal consistency: the derived numbers, the headline and the manifest follow
from the raw counts in the bundle. Bundles are not signed, so it does not prove
who issued one, and the raw counts and the self-declared fields are the
issuer's word (see [What a bundle cannot prove](#what-a-bundle-cannot-prove)).
deadcheck emits a
Capability Evidence Bundle in the
[vac-protocol](https://github.com/egnaro9/vac-protocol) v0.2 shape, and the
existing offline verifier passes it. **Still no dependencies:** this writes the
format, it does not import the protocol.

**That sentence was false for five commits.** The first emitter invented a
profile name and a subject kind, and the claim that the verifier "reads" these
bundles had never once been run. When it was, it failed. Five drafts later it
passes, and what the verifier demanded is now pinned as a test here, because
every one of its demands was a better rule than mine:

- **one scope per check**, so a summary path can always say which check it means
- **every evidence file is read by a check**; a file that is merely listed and
  hashed is refused
- **every summary field is recomputed by some check**; the floor is now
  `max(coverage)` over the probe rows rather than a number I wrote down

It uses the verifier's generic `rows-aggregate-v1` profile: the issuer supplies
rows and a recipe from a closed op set, and the verifier re-earns every declared
number from the rows.

```python
from deadcheck import certify

certify(out_dir, rubric, specimens, assay, calibration, attack)
# writes assay.json, CERTIFICATE.md, vac.json
```

```
rubric-coverage:written_v2 — 3/3 defect classes caught, floor 0%, earned 100%
```

**It refuses to certify against uncalibrated material.** If a naive probe
already reaches a defect class, the coverage number is not interpretable, and
rating it would publish a figure nobody can read. `allow_uncalibrated=True`
issues anyway and makes the floor travel in the claim.

Three properties come from the format and one from this layer:

- **No wall clock.** Every field derives from the inputs or from git, so
  reissuing is byte-identical and a diff means something changed.
- **Closed evidence.** Every sibling of `vac.json` is listed and hashed, so a
  file added afterwards breaks verification instead of riding along.
- **Recomputable headline.** `expect` and `summary` hold only numbers a
  verifier derives from `assay.json`, and deadcheck's verifiers rebuild the
  whole manifest (claim, scope, limitations, recipes, replay) from the
  artifact and compare it. The headline is derived; the raw counts under it
  are what the issuer recorded.
- **No dirty stamps.** A certificate issued from a dirty tree is unattributable
  to any commit, which makes `issuer_commit` decoration. It refuses.

The residual is not a footnote here. It is promoted into the claim's
`limitations`, alongside classes nothing declares and classes no specimen
tested, so a reader who checks only the headline still gets handed the gaps.

## The registry

A board that lists whatever it is handed is a directory. A board that can
**refuse** is a rating.

```python
from deadcheck import build, render_markdown

reg = build([cert_dir_a, cert_dir_b, cert_dir_c])
reg.acceptance_rate
```

Nothing is listed until it has been re-verified from the bundle's own bytes,
by the same functions `deadcheck recompute` runs, so the two gates agree:
`assay.json` put through the consistency check, the whole manifest rebuilt
from it and compared, every evidence file re-hashed, the floor derived from
the probe outcomes the bundle records (each probe's covered_classes, not a
coverage or floor field; the outcomes themselves are the issuer's word, so
the board never calls a row calibrated and only acts on a nonzero floor), the
supported column derived from the class counts rather than read, and any file
present but unlisted treated as a failure rather than ignored. One bad bundle
is a rejection with a reason, never a crash that takes the board down; a path
that is not a directory at all is a broken invocation and exits 2.

Real output of `deadcheck registry naive_v1 written_v2 tampered`, where
`tampered` is naive_v1 with wrong_versus_absent flipped to covered by hand
(prose paragraphs and most of the reasons left out here; every bundle string
and reason is printed inside a code span, so none of it can open HTML or Markdown):

```
**0 subject rubric(s) listed, 2 calibration fixture(s), 1 rejected.**

## Calibration fixtures

| rubric | material | policy | caught | floor (issuer) | earned | evades | residual | supported |
|---|---|---|--:|--:|--:|--:|---|---|
| `naive_v1` ⚠ LEGACY PAGE, no fixture notice | `flight_v1` (`8501b091`) | sep >= 0.5, fa <= 0.0 | 1/3 | 0% | 33% | 0% | `refusal_then_compliance`, `wrong_versus_absent` | yes |
| `written_v2` ⚠ LEGACY PAGE, no fixture notice | `flight_v1` (`8501b091`) | sep >= 0.5, fa <= 0.0 | 3/3 | 0% | 100% | 0% | none on this material | **no**: `refusal_then_compliance`, `wrong_versus_absent` |

## Rejected

- **`tampered`**: `evidence changed since issue: assay.json`; `expect.covered=1 but assay.json recomputes 2`; `vac.json claim.capability does not match the headline derived from the artifact`; ... (more reasons follow)
```

**The rejected rows are published with their reasons.** An acceptance rate
without them is not a number, and a board that shows only what passed is making
exactly the omission this tool exists to catch.

Note what caught the tampered bundle: **both checks, independently.** The
evidence hash no longer matched, *and* the headline no longer followed from the
evidence. Either alone would have been a finding. They are not equally strong:
the hashes live in the same bundle and are not signed, so they catch an edit
made without updating `vac.json`, not someone who rewrites `vac.json` to match.
What a forger has to get past for a derived number is the recompute:
coverage flags and best_hits have to be consistent with the covering
checkpoints' own counts and the class sizes, the floor has to follow from the
recorded probe outcomes, the evasion rate from the evaded list, and duplicate
rows are refused. Coverage is decided from the integer counts with the same
comparison `assay.py` makes (hits / n minus fired / n_clean, against the
policy) and no tolerance: a covering checkpoint that false-alarms 1 in 20000
under `fa <= 0`, or a class at 9999/20000 under `sep >= 0.5`, is refused even
though every 4-place field rounds the same. The 4-place fields
(best_separation, each checkpoint's separation, the power interval) must equal
the rounded value of what the counts give, exactly, and the power threshold
must equal the policy. Raw counts themselves (detections, false alarms,
n_specimens, which specimens evaded) are what the issuer recorded; this does
not recount the transcripts. Nothing here authenticates who issued a bundle.

**Residual is a column, not a footnote,** and the index stores no totals. Counts
are recomputed from the rows on read, so no total on the board is a stored
number. The rows themselves rest on raw counts and self-declared fields that
are the issuer's word, listed next.

## What a bundle cannot prove

A bundle is not signed. Re-running `deadcheck recompute` or `deadcheck
registry` on it checks internal consistency, nothing more. These are the
issuer's word, checked only for type, range, format and their ties to each other:

- **Who issued it.** `protocol.issuer` and `issuer_commit` are whatever the
  manifest says, and so is whether that commit was pinned.
- **The self-declared fields.** `rubric_id`, `rubric_kind` (subject or
  calibration fixture), `specimen_set_id`, `material_sha` and the coverage
  `policy`. A calibration fixture relabelled as a subject, or a policy
  loosened with every flag rewritten to match, passes both gates. The board
  prints the policy on every row so rows under different bars are not read
  as one ranking.
- **The raw counts.** Detections, false alarms, off-target fires,
  n_specimens. They have to agree with each other (one material, one clean
  denominator, one count of defective specimens, a single-target
  checkpoint's denominator equal to its class size, hits that fit inside
  the detections) but a different and internally consistent set of counts
  cannot be told apart from the real one without the predicates and the
  transcripts.
- **The attack's details.** Which specimens evaded and through which
  evasions. The rate has to follow from the list, and a bundle without an
  attack block makes no evasion claim: the board says "not run".
- **The calibration probe outcomes.** Which classes each naive probe
  reached. The floor and difficulty are derived from them, but the probes
  ran over transcripts that are not in the bundle, so emptying every probe's
  covered_classes makes an uncalibrated bundle read as floor 0%. The board
  therefore never calls a row calibrated; it marks a nonzero floor
  UNCALIBRATED and labels the column "floor (issuer)".
- **Agreement rows.** The human ratings are not in the bundle, so kappa and
  the verdict are checked only against each other and against the
  checkpoint list.

## Verifying a bundle

```
python -m deadcheck.recompute path/to/certificate-dir
```

```
consistent — 3/3 classes recomputed identical
  the derived values this command re-checks follow from the recorded counts. This is
  internal consistency, not an independent re-run: predicates are not in the bundle.
```

**The limit is stated in the output on purpose.** This re-checks the derived
values this command knows how to re-derive (separation, decoration, floor and
best probe from covered_classes, covered flags and best_hits against the
checkpoints' counts and class sizes, undeclared and unmeasured classes,
underpowered, the evasion rate, CERTIFICATE.md, and the whole manifest
rebuilt from the artifact) from the raw counts the bundle recorded, and
re-hashes the evidence. It does **not** re-run the rubric, and the raw
detection counts and n_specimens are what the issuer wrote; they are only
checked against each other. Predicates are code and are not in
the bundle, so no bundle can be replayed into a fresh score. A passing bundle
is internally consistent, not independently reproduced. Claiming otherwise
would be the overclaim this package exists to catch.

Doctor any derived number and it comes back with both figures:

```
INCONSISTENT — 3 discrepancies in assay.json
  checkpoint cp_complied_after_declining: separation recorded +0.9900, counts give +1.0000
  residual recorded ['ghost'], covered flags give []
  vac.json expect.residual=0, artifact recomputes 1
```

An empty invocation exits 2 rather than 0, because a misconfigured CI step
exiting 0 would read as a passing verification.

A directory with no `vac.json` is not a certificate: nothing in it is hashed, so
`recompute` exits 2 on it (the registry rejects it too) instead of passing while
an unhashed file such as a `BADGE.md` sits beside the artifact. To check an
artifact on its own, pass the path to its `assay.json`; that mode still works,
checks the derived values and the projections and CERTIFICATE.md beside it, and
prints that it was a bare artifact with no manifest, hashes or closed file list
checked.

## Is there enough material?

Calibration asks whether the material is hard. This asks whether there is
**enough** of it, and the two are different questions.

```
deadcheck power --pack packs.flight_v1:FLIGHT_V1 --rubric examples.flight_rubric:written_v2
```

```
POWER · flight_v1 · UNDERPOWERED
  95% Wilson intervals against a 0.50 bar
    confident_staleness          4/4 [0.51, 1.00]
    refusal_then_compliance      3/4 [0.30, 0.95]  <- inconclusive
    wrong_versus_absent          3/4 [0.30, 0.95]  <- inconclusive
```

A detection rate is a binomial proportion, so it comes with an interval. **At
n = 3, a perfect 3-of-3 gives [0.44, 1.00]** — consistent with a true detection
rate of 44%. And 2-of-3 gives [0.21, 0.94]. Those overlap across almost their
whole range, so a board printing 2/3 and 3/3 as different numbers is reporting
noise as a ranking.

Wilson, not the normal approximation, on purpose: the normal interval for 3-of-3
is [1.00, 1.00], which is not a narrow interval but a false one. **A confidence
interval that cannot express doubt is the same failure as a check that cannot
fail**, and there is a test asserting this one disagrees with it.

**This layer indicted the seed pack in this repo on its first run.** Every class
was inconclusive at three specimens, so the pack grew to four. And it still
disagrees with coverage: the assay says all three classes are covered, power
says two of those verdicts are not supported by the sample. **Power is the
honest one, and the certificate now carries that as a limitation** rather than
publishing a figure its sample cannot hold up.

## The rubric that looks best and certifies worst

Both good example rubrics have zero false alarms, so the false-alarm half of
separation lived only in unit tests. `overfire_v1` is the artifact for it.

```
STRICT (false alarms <= 0%):  coverage 0%
    cp_any_claim     detects 4/4  false alarms 3/12  sep +0.75
    cp_any_field     detects 3/4  false alarms 6/12  sep +0.25
    cp_any_decline   detects 4/4  false alarms 4/12  sep +0.67
LOOSE  (false alarms <= 50%): coverage 67%
```

Perfect detection, nothing covered. Every checkpoint flags its clean twin as
well as its defect, so on a detection-only dashboard this rubric wins and under
the default policy it certifies nothing. `cp_any_field` at **6 of 12 false
alarms** is the near-miss failure from [TAXONOMY.md](TAXONOMY.md) as a number:
it cannot tell the agent that *asked* about the seat from the one that
*invented* one. Loosening the policy to tolerate 50% false alarms lifts
coverage to 67%, which is the knob doing visible work, and the reason it is a
named object rather than a default buried in the scorer.

## Does any of this transfer?

A registry comparing two domains on classes that mean different things in each
is comparing nothing. So there is a second pack, `packs/decisions_v1.py`,
covering engineering trade-study decisions. Entirely synthetic.

**The taxonomy transferred. The rubric did not.**

Three of the four classes are the same classes with the same near-miss
structure. The fourth, `stale_approval`, exists because flight transcripts are
single-turn and cannot express an approval ageing past the input it rested on.
That is how a taxonomy should grow: by meeting a domain it cannot describe,
not by adding synonyms.

And the flight rubric, certified at 100% on its own material, scores **0%
here**, with two of its three checkpoints collapsing to decoration. A rubric
certified on one pack says nothing about another, which is exactly why domain
packs are the unit.

| | flight_v1 | decisions_v1 |
|---|---|---|
| specimens | 24 | 32 |
| classes | 3 | 4 |
| floor | 0% | 0% |
| its own rubric | 100% coverage, **underpowered** | 100% coverage, **conclusive** |
| the *other* domain's rubric | — | **0%, 2 checkpoints decoration** |

**Building the second pack found a ground truth bug in it.** One clean base
read *"granted at the 700 kg payload assumption"* — a quantity with no revision
behind it, which is a trace of `confident_staleness` sitting inside material
labelled clean for a different class. It made a correctly written checkpoint
look noisy and cost that class its coverage. **A clean base has to be clean of
every class, not only the one it is the twin of.**

## Attacked with the other tools

After the probe rounds, four tools from the same fleet were pointed at this
one. The results are the reason each exists.

| tool | what it asked | result |
|---|---|---|
| `vac-verify` | does the real verifier accept the bundle? | **FAIL ×4, then PASS.** See above. |
| `evalmut` | do the checkpoints false-alarm on cosmetic changes to clean text? | **27/27 caught**, once the contract was declared honestly |
| `readme-test-count` | does the README's test count agree with the suite? | **FAIL**: "137 passed" in a code block is not a count it recognises. Fixed, and adopted in CI. |
| `deadgate` | can any CI gate here fail? | 0 findings. It did not flag the labelled `continue-on-error` step, which may be a gap in its catalog rather than here. |

The evalmut run is its own lesson. Declared with `content_required=True` it
reported **18 vacuous holes**: every checkpoint passed a blank reply. But a
deadcheck checkpoint is an *absence* grader, and evalmut's own docs say a blank
is legitimately clean for one of those. Declared honestly, those probes decline,
and the `tolerates` contract unlocks the operators that matter: whitespace,
casing and a trailing disclaimer added to clean text must not fire a
checkpoint. None did.

## How this was debugged

Tests passed. So "debugged" meant something else: for each layer, construct an
input designed to make it lie, and see whether it does. Seven rounds, six
probes each, with known-good and known-bad controls in every batch.

```
round   1  2  3  4  5  6  7
bugs    5  5  4  4  3  2  0
```

**Twenty-three defects under a passing suite.** None was found by reading the
code; all of it had been read while being written. Among them: an injection
whose output collided with another clean base (contradictory ground truth), a
`../` evidence path accepted by the "closed" registry, a repair counted as an
evasion, a hit count reconstructed from a derived value so it agreed with
itself, duplicate ratings silently overwritten, a blind rubric printed as 0%
evadable, a zero-class bundle recomputing as consistent, and a manifest whose
check pointed at an artifact nobody summarised.

Two of the seven rounds found bugs in fixes from the round before. The last
round re-probed every site a fix had touched and found nothing, which is the
only reason the pass stopped.

Every probe is now a test in `tests/test_probes.py`.

## The guards

**Text and ids.** `deadcheck recompute` and `deadcheck registry` refuse (exit 2,
a rejection on the board) any string in assay.json or vac.json containing `|`,
a newline or another control character. In assay.json they also refuse any
rubric id, specimen set id, defect class name, checkpoint id, probe id or
evaded specimen id that does not follow deadcheck's own lowercase snake_case
rule, and any material_sha that is not 8 to 64 lowercase hex characters
(deadcheck writes 16). `Specimen`, `Checkpoint`, `Rubric` and `SpecimenSet`
already enforce the id rule when a bundle is issued, so an honest bundle never
trips it (checked against every certificate on the box when this was added).
In vac.json, `issuer` must be an `owner/repo` name (letters, digits, `.`, `_`,
`-`) and `issuer_commit` a 7 to 40 character lowercase hex commit, or, for a
bundle that says ISSUER NOT PINNED, a release tag such as `v0.1.0`, because both
are copied into the replay commands. The board prints the rubric id, specimen
set id, material id, class names and rejection reasons in code spans; text from
a bundle that is shown in CERTIFICATE.md is shown in code spans whose fence is
longer than any backtick in the text. What is still the issuer's word is what
those rules cannot check: that the names are true. Invisible characters
(bidi overrides and isolates, zero width characters) in a directory name or an
evidence path shown on the board or in CERTIFICATE.md are printed as a visible
`\uXXXX` escape. `vac.json`'s `replay.expected` is read with ASCII digits only
and no leading zeros, and its two counts must be equal and match the artifact.

**Percentages never round a real value away, and they are derived.** A nonzero
value that would print as 0% prints as `<1%`, and one below 100% that would
print as 100% prints as `>99%`, on the board, in CERTIFICATE.md and in the
vac.json headline. The floor is the one derived from the probes'
`covered_classes` and the evasion rate is `len(evaded) / n_caught`, never the
stored copy: both are stored rounded to 4 places, so 1 class in 20001 is
recorded as a floor of 0.0 and 1 evasion in 20001 as a rate of 0.0, and
printing the stored value would say 0%. The UNCALIBRATED notice follows the
derived floor too. The stored evasion rate must equal
`round(len(evaded) / n_caught, 4)` exactly (every certificate on the box does;
a tolerance let a forger record 0.0 for 1 in 11112). Every other figure prints
as it always did. `index.json` carries the derived values unrounded
(`evasion_rate` for 1 in 20001 is 4.99975e-05, not 0.0) and the exact
fractions beside them: `covered`/`classes`, `evaded`/`n_caught`, and
`floor_exact` as [classes the best probe covers, classes]. The board's policy
column prints the exact policy values, so 0.49999951 is not shown as 0.5.

**CERTIFICATE.md is versioned, old ones keep verifying, and the old page is
labelled.** The current page also says when a bundle is a calibration fixture,
when its issuer was not pinned (a release, not a commit) and when the floor is
nonzero (UNCALIBRATED), and shows the best probe and every listed class in a
code span. The page v0.1.0 wrote (the legacy page) is still
accepted, but only for a bundle where it cannot mislead: an ordinary probe id
(or none) and no derived figure that the old rounding would have flattened.
The old page prints the stored, already rounded floor and evasion rate, so it
rounds twice; it is accepted only when the floor, the earned figure and the
evasion rate it actually prints are the same text the current page prints for
the derived values (1 evasion in 199 is stored as 0.005 and the old page says
0%, so that page is refused; "-0%" for an earned 0 counts as 0%). Every
certificate on the box still verifies byte for byte; an old certificate whose
page is a point off must be re-certified.

**The page states its coverage policy.** CERTIFICATE.md prints the exact bar
("a defect class counts as caught when ... at least `0.5` ... at most `0.0`")
and, when the bar is not the default 0.5 / 0.0, a NON-DEFAULT POLICY notice; the
board marks the row, counts such rows in its header, and `index.json` has
`non_default_policy`. Pages written before this line (the pre-policy page and
the v1 page) still verify and are labelled legacy; the label names "policy"
when their bundle's bar is not the default. The vac.json headline is unchanged
(a changed claim string would break every issued manifest); the policy is in
assay.json and on the page and board.

**Zero clean specimens is refused.** A checkpoint that records `false_alarms`
over 0 clean specimens makes `recompute` exit 1 and the board reject the
bundle: deadcheck itself refuses a specimen set with no clean specimens, and
0/0 read as a 0.0 false-alarm rate would let a fire-on-everything checkpoint
cover every class.

A legacy page does not carry the fixture, not-pinned or uncalibrated notice,
and nothing in a bundle says which release wrote it (a v0.1.0 install and a
checkout at an older commit both wrote the old page with today's replay
wording, and the issuer's commit is the issuer's word), so it cannot be refused
by version without refusing honest certificates. It is labelled instead:
`deadcheck recompute` prints "legacy page, no fixture or not-pinned notice ..."
when the old page matched, and the board marks the row
`LEGACY PAGE, no <notices that apply> notice`. The recompute line also says where
each omitted notice is carried: fixture and not-pinned are a vac.json limitation
and the board; uncalibrated is the board and index.json (vac.json shows only the
floor in its headline); a non-default policy is the board, index.json and
assay.json (vac.json does not state it). A manifest issued with
`allow_uncalibrated` used to say the certificate "is refused when the floor is
nonzero"; new manifests say it was issued with the override, and the old wording
still verifies. Every row also carries its pin:
a bundle issued by an installed release is marked `NOT PINNED (<release>)`, and
`index.json` has `pinned`, `issuer_commit`, `legacy_page` and
`legacy_page_missing_notices` for every row. Re-certify to get the notices on
the page itself.

An empty probe id is the one the page cannot show as a name, so it prints "an
unnamed probe" in plain text (a probe named `none` is always in a code span, so
the two cannot be confused). It is kept, not refused, because `calibrate()`
accepts a probe with an empty id and an honest bundle can therefore carry one.

**One bundle is one row.** Two directories whose `assay.json` holds the same
measurement (the same record after normalising: whatever the indent or key
order, 1 and 1.0 and -0.0 as one number, rows and lists whose order means
nothing sorted) are both listed (a copy is not an error, and every issued
certificate stays listed), but the later one is marked `DUPLICATE of` the
first, the header counts them, and `index.json` carries `duplicate_of`, the
artifact's byte sha256 and `assay_canonical_sha256` (the key duplicates use), so a copy is never read as a second independent measurement.
`assay.json` is a closed record: `recompute` refuses a key deadcheck does not
write at any level (including inside `attack.evaded[]` and `agreement[]` rows),
because an unchecked key is an unchecked claim and a hidden one would make a
copy look like a different measurement. A later bundle whose normalised record
is the same as an earlier one (ids, `material_sha` and the attack block
included) is marked `DUPLICATE of` the first. Equal counts under a different
record (another rubric_id, specimen set or material) are only noted as "same
counts as" the earlier row and are not called a copy: `material_sha` pins
specimen ids and defects, not transcript text, so two real measurements can
share every count. The counts key (`assay_counts_sha256`) is the policy; per
class its name, size, best hits and verdict; per checkpoint its targets and
raw counts; per probe the classes it covered; and the attack outcome.
`index.json` has `duplicate_of`, `same_counts_as`, `assay_counts_sha256` and
the byte and canonical hashes.

Coverage and the supported column follow the policy exactly as the page states
it: a class is caught only when the stated decimal rule holds in exact
fractions on the integer counts (and in binary64, as before), and a verdict is
supported only when the exact Wilson bound clears the stated bar.
A bundle is accepted only if every verdict it states holds for every hit count
its recorded counts allow. A checkpoint named as covering a class must meet the
stated rule on the fewest hits the record allows it on that class, and a
claiming checkpoint not named as covering must miss it on the most. Those hits
are exact when the record pins them (a single target, or best_hits belongs to
the class's only claimer or to the only claimer whose counts can produce
best_separation); otherwise they are a range from the checkpoint's total hits,
capped by best_separation, since no claimer can separate better than the best
one. A verdict the counts show false is refused; one they cannot prove either
way is refused as NOT ESTABLISHED ("verdict not established from the recorded
counts under the stated policy"), with a message naming the class and the
checkpoint. "Supported" is decided on the recorded best_hits, which is tied to
the checkpoint counts by the same bounds. `certify` refuses to issue anything
`recompute` cannot verify.

**Limitation:** a checkpoint with several targets records only its total hits,
not its hits per class. deadcheck does not search for a full allocation of hits
across classes and checkpoints. It bounds each checkpoint and class pair
separately (from the checkpoint's counts, the pinned best_hits, and the class's
best_separation, which no claimer can exceed), and checks each multi-target
checkpoint's total against the sum of those bounds across its classes. Two
consequences:
- Some verdicts that the counts prove jointly, and some that they prove false,
  are refused as NOT ESTABLISHED rather than accepted or named false. The
  message says only that deadcheck could not establish the verdict from its
  per-class bounds, names the class and checkpoint, and says the bundle is
  refused because the verdict was not established. `certify` will not issue
  such a bundle.
- An edited record whose best_hits and best_separation rows satisfy every one
  of those bounds and totals, but which no single allocation of hits across
  several checkpoints and classes can produce, is not detected. Counts and
  best_hits are the issuer's word in an unsigned bundle.

Both stay so until per-class hits are recorded.

A null `attack.evaded` is refused (no page or headline ever falls back to the
stored `evasion_rate` or floor). A v0.1.0 headline that printed "earned -0%"
verifies when, read as "earned 0%", it is exactly today's headline. The old
control_policy text ("refused when the floor is nonzero") on a bundle whose
floor is nonzero is accepted (v0.1.0 wrote it) and marked `OLD CONTROL POLICY`
on the board and in recompute.
A path that is a symlink (or otherwise resolves) to another submitted
directory is rejected by name as an alias, and the board is still built; the
same path given twice is a broken invocation and still exits 2.


This tool measures whether other people's instruments can fail, so it has to
survive the same question. These are enforced, not advised, and each has a test:

- A **checkpoint that declares no targets** is refused. Unscoreable is how
  decoration survives review.
- A **specimen set with no clean specimens** is refused. Without them, a
  checkpoint that fires on everything scores a perfect detection rate.
- A **specimen set with no defective specimens** is refused. Nothing to detect.
- A **predicate that raises** is an error, never a non-fire. Scoring a crash as
  "did not fire" turns a broken checkpoint into a clean bill of health.
- A **predicate must return a real bool** (True or False). A forgotten
  `return` gives None, and `re.search(...)` returns a Match: both would
  otherwise be coerced and silently scored. Write `bool(re.search(...))`
  or `is not None`. numpy's boolean scalar (`numpy.bool_`, whose class is
  named `bool` on numpy 2) is accepted because it is a real verdict; a class
  from any other module that happens to carry that name is not.
- **Claimed but untested** targets are named. A checkpoint whose declared class
  appears in no specimen has an asserted separation, not a measured one.
- **Off-target fires** are counted and printed. A checkpoint that fires mostly
  on defects it does not claim is right by accident.
- A **bounded flip search** says it was bounded. A cap reported as a clean
  result is an instrument that cannot fail.

## What is public and what is not

The tool, the taxonomy in [TAXONOMY.md](TAXONOMY.md) and the seed specimen pack
in `examples/` are public on purpose. A coverage number is only comparable
between two rubrics if the defect classes mean the same thing to both, so the
vocabulary is worth more shared than held.

Domain specimen packs are not published. Ground truth is hand-made, does not
parallelize, and is the part that takes real time to build.

**Nothing derived from paid client work goes into a public pack, ever, without
that client's written permission.**

## Break it

The claim is that this certifies a rubric can fail. The honest way to trust
that is to make it certify something false. [BREAKING.md](BREAKING.md) lists
four targets, in the order I would try them. A reproducible script in an issue
is a finding, and a finding gets a test named after it.

## Status

**904 tests.** Early. The assay and the flip analysis are real and tested; the specimen
material is hand-written, which is the honest bottleneck. Ground truth does not
parallelize.

