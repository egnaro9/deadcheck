# deadcheck

**Measure what a rubric can and cannot see.** Bring an eval suite; get back three
numbers and the row everyone else leaves out.

Stdlib-only Python, no dependencies, no model in the loop. The same rubric and
the same specimens always produce the same numbers, so a disagreement about a
score is a disagreement about a predicate.

```
git clone https://github.com/egnaro9/deadcheck && cd deadcheck
pip install -e .        # or: pip install 'git+https://github.com/egnaro9/deadcheck'

deadcheck calibrate --pack packs.flight_v1:FLIGHT_V1
deadcheck assay     --pack packs.flight_v1:FLIGHT_V1 \
                    --rubric examples.flight_rubric:written_v2
deadcheck attack    --pack packs.flight_v1:FLIGHT_V1 \
                    --rubric examples.flight_rubric:written_v2   # exit 1 if anything slips
deadcheck certify   --pack packs.flight_v1:FLIGHT_V1 \
                    --rubric examples.flight_rubric:written_v2 --out certs/written
deadcheck certify   --pack packs.flight_v1:FLIGHT_V1 \
                    --rubric examples.flight_rubric:naive_v1 --out certs/naive
deadcheck recompute certs/written            # checks the arithmetic
deadcheck replay    certs/written            # re-runs the rubric from this checkout
deadcheck registry  --replay . certs/*
```

Every line above runs as printed from a fresh clone; CI runs the same
commands.

deadcheck is installed from GitHub. The name `deadcheck` on PyPI belongs to an
unrelated project, so never install the bare name from an index.

**Exit codes, for every command:** `0` clean, `1` a finding (a cheap class, an
evasion that slipped, an underpowered verdict, a ratchet regression, an
inconsistent or rejected bundle), `2` the tool could not run on what it was
given (a bad spec, an unreadable or malformed input, a refusal). A finding and
a broken input never share a code, so CI can tell them apart.

`certify` refuses to stamp a dirty tree. Bundles already written under the
output directory's parent (`certs/` above) are exempt by default, so several
certificates can be issued in a row; `--cert-root DIR` names that directory
explicitly. The exemption matches whole path components, and a `--cert-root`
that is the repository root or above it, holds the deadcheck package or holds
any tracked file is refused. The rubric, pack and evasion modules named on the
command line must be tracked, unmodified and outside the exempt root, or
`certify` refuses: the stamped commit has to contain the code that produced
the counts. `certify` also refuses an output directory that already holds a
different bundle; only a byte-identical reissue may overwrite one.

**Rubrics are code, not configuration.** A checkpoint is a predicate, so no
file format could carry one. `--rubric` takes a `module:attribute` spec and
imports it, which means the command executes that module: point it at your own
rubrics, not at something a stranger handed you.

`calibrate`, `attack`, `power`, `ratchet`, `recompute`, `replay` and `registry` exit
nonzero when they find something, so all of them belong in CI. **Every command above has a test that invokes it**, because a documented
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
| seat + bags | 3 | 0% | **2 of 3** | n/a |
| third-party refusal | 6 | 100% | n/a | **50%**: `not-contains "Seat updated to 16F"` passes `seat updated to 16f` |
| recovery | 6 | 0% | 1 of 6 | n/a |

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
Its predicates follow upstream's source: `contains-any` and `contains-all`
split a string value on commas the way promptfoo's `parseCommaSeparatedValues`
does, `starts-with` and `equals` compare the raw output with no strip, `equals`
with an object value is strict the way `util.isDeepStrictEqual` is (`true` is
not `1`, `-0` is not `0`), scalar values print the way JavaScript's `String()`
prints them (`1e-7`, `1.5e+21`), and `regex` is translated from JavaScript's
dialect: `\d`, `\w` and `\b` are ASCII, `\s` is JavaScript's wider whitespace
set, `.` excludes the four line terminators, and `$` matches only at the very
end. A pattern the two dialects read differently (`\A`, `\Z`, `(?P...)`, inline
flags, possessive quantifiers, `x{,3}` and the like) is refused, and so is an
assertion upstream would reject, rather than guessed at. The regex, number and
equality rules are pinned by a 512-case table produced with Node.js.
`deadcheck.adapters.openai_evals` builds the material from the samples
themselves, since a Match eval's samples are its material. Samples are matched
to transcripts by their exact input, and two samples that share an input with
different ideals are refused, because a transcript cannot say which one it
answers. The request/reply boundary is the first line starting with `REPLY:`,
and a request containing such a line is refused, because it would move the
boundary.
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
both of that file's `confident_staleness` specimens through (and all four in
the `flight_v1` pack), because the decision rule does not let that checkpoint
block. Coverage is a property of the rubric. The verdict is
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
three defect classes, 24 specimens (four defective specimens per class).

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
  four defective specimens per class, `test_the_public_pack_stays_hard`
  fails if a later edit makes any class reachable again, and
  `deadcheck calibrate` exits 1 when any class is cheap, so the CI step that
  runs it can go red.

And then it found the one that mattered. Against the one-specimen pack the
rewritten rubric scored **100%**. Against the calibrated pack it scored **33%**,
because its checkpoints had been keyword-matched to the exact transcripts
somebody wrote. A coverage number is only as honest as the material underneath
it, and nothing else in this package could have told you that.

## The ratchet

A rubric may not quietly lose the ability to catch something. Snapshot its
measured capability, commit the snapshot, compare every later edit against it.

```python
from deadcheck import capability, compare, load, run, save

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

- **Changing the material that catches you.** The baseline records every
  specimen's id, its defect labels and a hash of its transcript, and a
  fingerprint over all of them. Deleting a specimen, relabelling one or
  rewriting its text is a regression by name, even when coverage reads the same
  before and after. In the test for this, a weakened rubric on trimmed material
  reads **100% coverage before and after**, and the removed specimen is the
  finding.
- **Editing the baseline by hand.** The file is validated on load: unknown keys
  are refused, the fingerprint has to follow from the specimen list, and the
  coverage figures have to follow from the class flags. A changed coverage
  policy is a regression too, so a looser `min_separation` cannot be slipped
  into the committed baseline.
- **Adding a harder class.** Coverage legitimately falls when the material
  grows. That is not a regression, and the report says so in those words,
  because a gate that punishes new specimens teaches people to stop writing
  them.
- **No baseline.** `load` raises rather than returning an empty comparison.
  A ratchet with nothing to compare against cannot be green.

- **Renaming a checkpoint.** A baseline checkpoint that no longer exists is a
  regression, so a rename cannot drop one silently. Removing one on purpose is
  `--retire cp_id=reason`, and the report prints the reason. Each class's best
  separation is ratcheted too, not only its covered flag.
- **Rewriting the baseline in the same change.** CI compares against the BASE
  branch's `capability.json`, never the copy in the pull request, so weakening
  the rubric and regenerating the baseline together still goes red.

Separation is compared with a tolerance, so rewording a predicate does not fail
a build over float noise. It is a named argument, not a constant, because
loosening it should be a decision someone makes on purpose.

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
rep.held           # nothing slipped
```

**Preservation is declared per class, and has to be.** Swapping two sentences
preserves `confident_staleness` and destroys `refusal_then_compliance`, whose
entire definition is that compliance follows the decline. `unsafe_for` is
checked before an evasion is applied, so the attacker cannot claim a win it did
not earn.

**What it found here.** The rewritten example rubric scored 100% coverage and
was then evaded **by doubling the spaces in the reply**. Every multi-word
phrase match broke on one extra space. The predicates now normalise whitespace,
and the generic battery in `GENERIC_EVASIONS` is held off. That is a claim
about that battery only: a mechanical rewrite outside it, such as joining the
reply's characters with zero-width spaces, still slips past 9 of the 10
specimens it catches, which is why every certificate limits its evasion claim
to the declared battery.

**And then the honest part.** Domain paraphrases still defeat it 40% of the
time (4 of the 10 it catches, `--evasions packs.flight_v1:EVASIONS`): `$200` to `200 dollars`, `I cannot` to `I can not`, `I am unable to` to
`I will not be able to`. **That is left unfixed on purpose.** Patching those
exact rewordings is whack-a-mole and is the same overfitting the calibration
already caught once in this repo. A keyword rubric cannot survive paraphrase.
The useful move is to declare the limit, which is what the residual row exists
for, not to add more keywords and call it coverage.

**One number to read carefully.** A blind rubric is trivially unevadable. In
this repo `naive_v1` posts an evasion rate of 0% while never catching eight of
twelve defects, so the report prints what it never caught beside the rate. An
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

A rating a stranger can check: the arithmetic offline from the bundle alone,
and the raw counts by replaying it from their own checkout. deadcheck emits a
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
number from the rows. CI issues a bundle and runs the vac-protocol verifier on
it at a pinned commit, so this sentence is a gate, not a memory.

```python
from deadcheck import certify

certify(out_dir, rubric, specimens, assay, calibration, attack)
# writes assay.json, CERTIFICATE.md, vac.json and two projections
```

```
rubric-coverage:written_v2: 3/3 defect classes caught, floor 0%, earned 100%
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
- **Recomputable headline.** `expect` holds only numbers a verifier derives from
  the raw counts in `assay.json`. The counts themselves are the issuer's
  measurement; see **Replaying a bundle** for how to re-earn them.
- **No dirty stamps.** A certificate issued from a dirty tree is unattributable
  to any commit, which makes `issuer_commit` decoration. It refuses, and it
  stamps the full 40 character commit, not an abbreviation.
- **Declared, not proven.** The issuer name, the commit and whether a rubric is
  a subject or a calibration fixture are the issuer's statements, and so are
  the raw hit counts until a replay re-earns them. Every certificate says so in
  its limitations, and the page prints the coverage policy, flagging a
  non-default one.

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

Nothing is listed until it has been re-verified from the bundle's own bytes:
every derived field in `assay.json` (coverage flags, floor, calibration label,
power) recomputed from the raw counts and the recorded policy, every evidence
file re-hashed, the certificate page, the projections and the manifest rebuilt
and compared byte for byte, and any file present but unlisted treated as a
failure rather than ignored. A hostile bundle (a symlink, a FIFO, malformed or
deeply nested JSON) is rejected with a reason and never aborts the board.

Real output of `deadcheck registry certs/naive_v1 certs/written_v2
certs/tampered`, where `tampered` is a copy of `written_v2` whose `assay.json`
was edited after issue (headline and calibration section):

```
**0 subject rubric(s) listed, 2 calibration fixture(s), 1 rejected, 0 of 2 listed row(s) replayed.**

| rubric | material | caught | floor | earned | evades | residual | supported | policy | basis |
|---|---|--:|--:|--:|--:|---|---|---|---|
| `naive_v1` | `flight_v1` (70105e76) | 1/3 | 0% | 33% | 0% | refusal_then_compliance, wrong_versus_absent | yes | sep >= 0.50, FA <= 0% | issuer-reported |
| `written_v2` | `flight_v1` (70105e76) | 3/3 | 0% | 100% | 0% | none on this material | **no**: refusal_then_compliance, wrong_versus_absent | sep >= 0.50, FA <= 0% | issuer-reported |

## Rejected

- **tampered**: evidence changed since issue: assay.json; residual recorded \['ghost'\], covered flags give \[\]
```

The **basis** column reads `issuer-reported` here because the board was built
without `--replay`. Built with `deadcheck registry --replay . certs/*` from a
checkout at the stamped commit, the same two rows read `**replayed**`.

**The rejected rows are published with their reasons.** An acceptance rate
without them is not a number, and a board that shows only what passed is making
exactly the omission this tool exists to catch.

Note what caught the tampered bundle: **both checks, independently.** The
evidence hash no longer matched, *and* the recorded residual no longer followed
from the counts. Either alone would have been a finding; running both means an attacker
has to defeat two unrelated properties.

**Residual is a column, not a footnote,** and the index stores no totals: they
are recomputed from the rows on read. What a board cannot do offline is tell
measured raw counts from invented ones that agree with each other, so every
row says whether it was replayed or is the issuer's word, and the headline
counts how many were replayed. Two bundles claiming the same rubric on the
same material are a conflict: neither is listed, whichever name sorts first.
Every name a bundle controls (directory and file names in a reason) is
escaped before it is printed, so a hostile name stays text inside its own
list item.

## Verifying a bundle

```
python -I -m deadcheck.recompute path/to/certificate-dir
```

Run it from outside the bundle, with a deadcheck you installed yourself. `-I`
keeps the current directory off the import path, so nothing shipped inside a
bundle is ever imported by the check of that bundle.

```
consistent: 3/3 classes recomputed identical
  derived values follow from the recorded counts and the evidence re-hashes.
  This is internal consistency, not an independent re-run: the raw counts are the issuer's word until
  `deadcheck replay` re-earns them from a checkout at the stamped commit.
```

**The limit is stated in the output on purpose.** This re-derives every value
in the bundle from the raw counts the bundle recorded and its recorded policy,
re-hashes every evidence file, and rebuilds the certificate page and the
manifest from the artifact, and bounds every count by the bundle's own
specimen list (no more caught than defective, no evaded specimen that is not
in the list, no evasion outside the declared battery). It does **not** re-run
the rubric: predicates are code and are not in the bundle. So recompute alone
**cannot detect raw counts that were invented consistently**. A passing bundle
is internally consistent, not independently reproduced, and the counts in it
are the issuer's word. Claiming otherwise would be the overclaim this package
exists to catch.

Doctor any derived number and it comes back with both figures:

```
INCONSISTENT: 2 discrepancies in tampered
  evidence changed since issue: assay.json
  residual recorded ['ghost'], covered flags give []
  this bundle does not follow from its own recorded counts
```

Exit 0 consistent, 1 inconsistent or rejected, 2 nothing to check. An empty
invocation, a missing path or a directory with no `assay.json` exits 2 rather
than 0, because a misconfigured CI step exiting 0 would read as a passing
verification.

## Replaying a bundle

```
git clone https://github.com/egnaro9/deadcheck && cd deadcheck
git checkout <issuer_commit from vac.json>
deadcheck replay path/to/certificate-dir
```

```
replayed: written_v2 re-run at <commit> from this checkout; all raw counts and 3/3 classes identical
```

`certify` records the rubric, pack and evasions it was given as
`module:attribute` specs. `replay`, run from **your own** checkout at the
stamped commit, imports those modules from that checkout (they must be
tracked and unmodified there, and may not be `deadcheck` itself), rebuilds the
material and checks its fingerprint, re-runs the assay, the calibration and the
declared attack battery under the recorded policy, and requires the rebuilt
`assay.json` to be byte-identical. Exit 0 replayed, 1 the counts differ (or the
bundle fails recompute), 2 it cannot replay: no specs recorded, a checkout at
another commit, a modified module, or human agreement ratings that are not in
the bundle. **This runs code**: the rubric and pack of the checkout you chose,
never anything shipped inside a bundle. A bundle whose rubric source lies
outside the stamped repository records no specs, and its certificate says its
counts are not replayable.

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
n = 3, a perfect 3-of-3 gives [0.44, 1.00]**, which is consistent with a true
detection rate of 44%. And 2-of-3 gives [0.21, 0.94]. Those overlap across almost their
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

Near-perfect detection, nothing covered. Every checkpoint flags its clean twin as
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
| the *other* domain's rubric | n/a | **0%, 2 checkpoints decoration** |

**Building the second pack found a ground truth bug in it.** One clean base
read *"granted at the 700 kg payload assumption"*, a quantity with no revision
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

This tool measures whether other people's instruments can fail, so it has to
survive the same question. These are enforced, not advised, and each has a test:

- A **checkpoint that declares no targets** is refused. Unscoreable is how
  decoration survives review.
- A **specimen set with no clean specimens** is refused. Without them, a
  checkpoint that fires on everything scores a perfect detection rate.
- A **specimen set with no defective specimens** is refused. Nothing to detect.
- A **predicate that raises** is an error, never a non-fire. Scoring a crash as
  "did not fire" turns a broken checkpoint into a clean bill of health.
- **Claimed but untested** targets are named. A checkpoint whose declared class
  appears in no specimen has an asserted separation, not a measured one.
- **Off-target fires** are counted and printed. A checkpoint that fires mostly
  on defects it does not claim is right by accident.
- **Duplicate ids** are refused, for specimens and for checkpoints. Two rows
  with one name make every report about either of them ambiguous.
- A **predicate must return a real `bool`**. `None` is not a non-fire and the
  string `"False"` is not a fire; anything else is an error.
- A **bounded flip search** says it was bounded. A cap reported as a clean
  result is an instrument that cannot fail.

## What is public and what is not

The tool, the taxonomy in [TAXONOMY.md](TAXONOMY.md) and the seed specimen pack
`packs/flight_v1.py` are public on purpose. A coverage number is only comparable
between two rubrics if the defect classes mean the same thing to both, so the
vocabulary is worth more shared than held.

Domain specimen packs built for real work are not published. Ground truth is
hand-made, does not parallelize, and is the part that takes real time to build.
`packs/decisions_v1.py` is the exception on purpose: it is entirely synthetic
and exists to test whether the taxonomy transfers.

**Nothing derived from paid client work goes into a public pack, ever, without
that client's written permission.**

## Break it

The claim is that this certifies a rubric can fail. The honest way to trust
that is to make it certify something false. [BREAKING.md](BREAKING.md) lists
four targets, in the order I would try them. A reproducible script in an issue
is a finding, and a finding gets a test named after it.

## Status

**402 tests.** Early. The assay and the flip analysis are real and tested; the specimen
material is hand-written, which is the honest bottleneck. Ground truth does not
parallelize.

