import csv

import pytest

SHA = "b4ffde65f46336ab88eb53be808477a3936bae11"

# Clean workflow: pinned action, explicit permissions, GitHub-hosted runner. No rule fires.
CLEAN = (
    "name: ok\n"
    "on: push\n"
    "permissions:\n"
    "  contents: read\n"
    "jobs:\n"
    "  build:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{SHA}\n"
)
# Same workflow with an unpinned action on line 9: GHA001 fires.
UNPINNED = CLEAN.replace(SHA, "v4")


@pytest.fixture
def build_dataset(tmp_path):
    """Factory: write a tiny dataset (workflows/, manifest.csv, labels.csv) and return its root."""

    def _build(workflows, labels, manifest_files=None):
        root = tmp_path / "ds"
        (root / "workflows").mkdir(parents=True)
        for name, text in workflows.items():
            (root / "workflows" / name).write_text(text, encoding="utf-8")
        files = list(workflows) if manifest_files is None else manifest_files
        # csv.writer uses CRLF by default, like the real (Windows-edited) files.
        with (root / "manifest.csv").open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["file", "origin", "source_url", "difficulty"])
            for name in files:
                writer.writerow([name, "lab", "", "easy"])
        with (root / "labels.csv").open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["file", "policy_id", "line", "exploitable"])
            writer.writerows(labels)
        return root

    return _build
