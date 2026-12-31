# Tuning log

This file records every change made to the rules or to the labels **after seeing the results
on the labeled dataset**. It supports the "threats to validity" section of the article.

The rules and the labels were written by the same team, and some rules were adjusted after
looking at the errors on this dataset. There is no held-out test set, so the rule-based
numbers below are optimistic: they show that the rules are correctly implemented for these
workflows, not that they generalise.

## Initial run (rules only, before any change)

Command: `python -m evaluation.run_baseline --name rules_initial`

| Policy | TP | FP | FN | TN |
|---|---|---|---|---|
| GHA001 | 19 | 1 | 0 | 21 |
| GHA002 | 12 | 0 | 0 | 29 |
| GHA003 | 7 | 0 | 1 | 33 |
| GHA004 | 9 | 0 | 0 | 32 |
| GHA005 | 3 | 0 | 0 | 38 |
| GHA006 | 2 | 0 | 1 | 38 |
| micro | 52 | 1 | 2 | 191 |

Micro precision 98.1%, recall 96.3%, F1 97.2%. Three errors, analysed one by one below.

## Changes

### 1. GHA003 now reports workflow inputs (rule change)

- **Error:** FN in `actions__checkout__update-main-version.yml` (lines 34 and 36).
- **Cause:** the labels counted `${{ github.event.inputs.* }}` inside `run:` as violations
  (`exploitable=no`, the workflow only runs on `workflow_dispatch`), but the rule excluded
  workflow inputs on purpose.
- **Decision:** extend the rule instead of removing the labels. Inputs are reported with
  severity MEDIUM (`context_type: input`), separate from attacker-controlled event data.
- **Side effect accepted:** `choice` inputs are reported too, although they only admit a fixed
  list of values. They are harmless, so they are good `exploitable=no` cases for the triage.
- **Effect:** FN -> TP.

### 2. GHA006 now recognises custom runner labels (rule change)

- **Error:** FN in `fastapi__fastapi__test.yml` (line 219).
- **Cause:** the job runs on `codspeed-macro-x64-ryzen-9950x-ubuntu-24-04`, which the workflow
  itself describes as a self-hosted runner. The rule only knew the literal `self-hosted` label.
- **Decision:** report any `runs-on` label that is not a GitHub-hosted image (`ubuntu-*`,
  `windows-*`, `macos-*`), always as MEDIUM, because the YAML cannot tell a self-hosted runner
  from a managed third-party one. Unresolved expressions (`${{ ... }}`) are ignored.
- **Effect:** FN -> TP.
- **Known false positive introduced:** `astral-sh__ruff__release.yml` runs five jobs on
  `depot-ubuntu-24.04-4`, a managed runner service. A static rule cannot distinguish it from a
  self-hosted runner. **Kept on purpose** and not labeled as a violation: it illustrates a
  limitation of rule-based analysis and is the kind of case the triage should resolve.

### 3. Labels added for `$/` references in ruff's release workflow (label change)

- **Error:** FP in `astral-sh__ruff__release.yml` (17 lines): GHA001 on
  `uses: $/.github/actions/setup-ruff-workspace` and similar references.
- **Cause:** the original file contains `$/...`, not `./...`. It is not a local action path, so
  it is neither local nor pinned. The label was missing, not the rule wrong.
- **Decision:** add the 17 GHA001 rows to `labels.csv`. The criterion is that the reference does
  not start with `./` and has no `@<sha>`; it was not decided because the tool reported it.
- **Effect:** FP -> TP. The rule was not changed.

## Final run

Command: `python -m evaluation.run_baseline --name rules_final`

| Policy | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| GHA001 | 20 | 0 | 0 | 21 | 20/20 (100.0%) | 20/20 (100.0%) | 100.0% | 0/21 (0.0%) |
| GHA002 | 12 | 0 | 0 | 29 | 12/12 (100.0%) | 12/12 (100.0%) | 100.0% | 0/29 (0.0%) |
| GHA003 | 8 | 0 | 0 | 33 | 8/8 (100.0%) | 8/8 (100.0%) | 100.0% | 0/33 (0.0%) |
| GHA004 | 9 | 0 | 0 | 32 | 9/9 (100.0%) | 9/9 (100.0%) | 100.0% | 0/32 (0.0%) |
| GHA005 | 3 | 0 | 0 | 38 | 3/3 (100.0%) | 3/3 (100.0%) | 100.0% | 0/38 (0.0%) |
| GHA006 | 3 | 1 | 0 | 37 | 3/4 (75.0%) | 3/3 (100.0%) | 85.7% | 1/38 (2.6%) |
| micro | 55 | 1 | 0 | 190 | 55/56 (98.2%) | 55/55 (100.0%) | 99.1% | 1/191 (0.5%) |
| macro |  |  |  |  | 95.8% | 100.0% | 97.6% | 0.4% |


Remaining error: the known false positive on ruff's Depot runners (GHA006, see change 2).

## Known limitations of the dataset

- `astral-sh__ruff__release.yml` has 12 `secrets: inherit` lines, but only 6 are listed for
  GHA005 in `labels.csv`. Pair-level metrics are not affected; a per-line analysis would be.
- Labels were produced by the project team without a formal measure of inter-annotator agreement.
- A single static rule cannot see data flow between steps, mitigating `if:` conditions or what a
  runner label really is. These are the cases the AI layer is meant to handle.
