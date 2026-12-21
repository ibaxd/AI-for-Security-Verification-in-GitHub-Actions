# gha-policy-checker

Hybrid tool (deterministic rules + AI) for verifying security policies
in GitHub Actions workflows. Academic project for Advanced Information Security.

## Status

- **Intermediate submission:** deterministic engine, CLI, SARIF output, tests, dataset v0, baselines.
- **Final submission:** AI layer (`ai/`, `remediation/`), GitHub Action (`action.yml`), full evaluation.

## Requirements

- Python 3.10 or higher.
- Git (optional, only needed to clone the repository).

## Installation

Run these commands from the project root folder (the one that contains `pyproject.toml`).

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

If PowerShell blocks the activation script, run this first in the same window:
`Set-ExecutionPolicy -Scope Process Bypass`

**Windows (CMD)**

```bat
python -m venv .venv
.venv\Scripts\activate.bat
pip install -e ".[dev]"
```

## Usage

The commands are the same on every system, with the virtual environment activated.
Run each command on its own line.

```
ghapolicy scan .github/workflows
ghapolicy scan dataset/workflows --format sarif -o results.sarif
ghapolicy rules          # lists the available rules
```

## Tests

```
pytest --cov=ghapolicy
ruff check .
```

## Structure

See `docs/` (policy catalog and threat model) and `dataset/README.md` (labeling criteria).

## Reproducing the experiments

```
python evaluation/run_baseline.py
```

On Linux and macOS, use `python3` if `python` is not available.

## Troubleshooting

- **`ghapolicy` is not recognized:** the virtual environment is not activated, or `pip install -e ".[dev]"` was run outside the project folder.
- **`pip` cannot find `pyproject.toml`:** change to the repository folder first (use `cd` until you are in the folder that contains that file).
