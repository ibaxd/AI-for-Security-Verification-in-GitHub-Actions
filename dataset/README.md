# Workflow dataset

- `workflows/vulnerable/`: workflows with at least one policy violation.
- `workflows/safe/`: workflows without violations (needed to measure false positives).
- `labels.csv`: ground truth. One row per (file, rule, line). Two independent
  annotators; compute Cohen's kappa before resolving disagreements.

## Labeling criteria

(To be completed: what counts as a violation of each GHAxxx policy, edge cases, sources.)

## Sources

Public repositories (sampled with the GitHub API), advisories, laboratory examples.
