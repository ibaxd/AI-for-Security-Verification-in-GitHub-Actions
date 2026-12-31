# Workflow dataset

- `workflows/`: flat folder with every workflow file in the dataset, named as in `manifest.csv`.
- `manifest.csv`: one row per workflow file (violating or clean), with its provenance.
  - `file`: file name in `workflows/`.
  - `origin`: `real` (taken from a public repository) or `synthetic` (written by the project team).
  - `source_url`: permalink to the file at a specific commit (empty for `lab` files).
  - `difficulty`: `easy`, `medium` or `hard`.
- `labels.csv`: ground truth, manually labeled by the project team. One row per
  violation, with the columns `file`, `policy_id` (`GHA001` to `GHA006`), `line` and
  `exploitable` (see below).
  - A file with several violations has several rows.
  - A (file, policy) pair that does not appear in `labels.csv` means *no violation*. This is
    how clean workflows and true negatives are represented, so every clean file must still
    be listed in `manifest.csv`.

## The `exploitable` column in `labels.csv`

Every row of `labels.csv` is a **policy violation**: the workflow breaks the policy
`policy_id` at `line`. The `exploitable` column adds a second judgement: whether that
violation can **realistically be abused in that specific workflow**.

The column exists to evaluate the AI triage (RQ3). A rule-based tool flags every textual
match, so it cannot tell a dangerous finding from a harmless one. `exploitable` is the
ground truth for that distinction.

### Values

| Value | Meaning |
|---|---|
| `yes` | There is a realistic attack path in this workflow. |
| `no` | It is a formal violation, but the context makes abuse infeasible or very unlikely. |
| `na` | The question does not apply to this policy (see below). |
| `unclear` | The annotators could not decide after discussing it. |

### Which policies are annotated

| Policy | Value used |
|---|---|
| GHA001 (unpinned actions) | always `na` |
| GHA002 (token permissions) | always `na` |
| GHA005 (`secrets: inherit`) | always `na` |
| GHA003 (script injection) | `yes`, `no` or `unclear` |
| GHA004 (`pull_request_target` checkout) | `yes`, `no` or `unclear` |
| GHA006 (self-hosted runners) | `yes`, `no` or `unclear` |

GHA001, GHA002 and GHA005 are hardening policies: the risk comes from events outside the
workflow (a compromised third-party action, a compromised called workflow, a different bug
that abuses broad permissions). Whether they are "exploitable" does not depend on the
workflow context, so a `yes`/`no` label would be arbitrary. They are marked `na` and are
excluded from the triage evaluation. They still count in the main detection metrics.

For GHA003, GHA004 and GHA006 the context changes the risk, so the column is meaningful.

### How to decide

Ask: **could someone without write access to the repository realistically trigger the
vulnerable behavior and benefit from it?** Check, in this order:

1. **Who can trigger the workflow?** Fork pull requests, issue or comment authors and any
   GitHub user count as untrusted. Maintainers, `schedule`, `workflow_dispatch` and pushes
   to protected branches count as trusted.
2. **What does the attacker control?** The value must actually be attacker-controlled under
   that trigger.
3. **Does it reach a dangerous sink?** A shell, a script, or executed code.
4. **Is there a mitigation?** A condition (`if:`), a maintainer-applied label, a required
   environment approval, or restricted permissions.

#### GHA003: script injection
- `yes`: an attacker-controlled expression (issue/PR title or body, comment, branch name,
  commit message...) is interpolated into `run:` or `actions/github-script`, and an
  untrusted user can fire the workflow.
- `no`: the workflow can only be triggered by trusted actors, or the value is not
  controllable by an external party under that trigger, or a condition blocks untrusted
  input before the step runs.

#### GHA004: `pull_request_target` checkout
- `yes`: the PR head (or fork repository) is checked out and later steps execute it
  (`run:` build or test commands, local actions), with no gate for fork PRs.
- `no`: the checkout is gated (for example `if:` allows only same-repository PRs, or a
  maintainer label or environment approval is required), or the checked-out code is never
  executed (only read or uploaded as data).

#### GHA006: self-hosted runners
- `yes`: the job runs on a self-hosted runner and the workflow can be triggered by
  untrusted users in a repository that accepts outside contributions.
- `no`: the workflow is triggered only by trusted events (`schedule`,
  `workflow_dispatch`, protected-branch pushes), or the job is restricted by an `if:` condition
  to the main repository or its own branches (for example `github.repository == ...` and
  `github.event.pull_request.head.repo.full_name == github.repository`, so fork pull requests
  never reach the runner), or the repository does not accept outside contributions.
  Repository visibility is not in the YAML: check it on GitHub.
  A job counts as a violation when it runs on the literal self-hosted label or on a runner the workflow itself describes as self-hosted. Runners from managed third-party services (for example Depot) are not counted.

### `unclear`
Use it only when, after discussing the case, the annotators still cannot decide. Always
explain why in `notes`. `unclear` rows are reported separately and excluded from the triage
metrics. Do not use it for hard cases that can be decided with some effort, because those
are the cases the experiment is meant to measure.

### How the column is used
- **Detection metrics** (precision, recall, F1 per policy) use only whether a violation
  exists. They ignore `exploitable`.
- **Triage metrics** use only rows with `yes` or `no` (GHA003, GHA004, GHA006):
  - *False-positive reduction*: share of `no` rows the triage correctly discards.
  - *Threat retention*: share of `yes` rows the triage keeps. A triage that discards
    everything would score 100% on the first metric and 0% on the second, so both are
    always reported together.
- Absolute counts (for example 4/5) are reported next to percentages, because each class
  has few rows.