import argparse
import sys

from ghapolicy import engine
from ghapolicy.reporters import console, json_reporter, sarif
from ghapolicy.rules import all_rules

_FORMATS = {"console": console.render, "json": json_reporter.render, "sarif": sarif.render}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ghapolicy")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Scan GitHub Actions workflows")
    scan.add_argument("path", help="File or directory containing workflows")
    scan.add_argument("--format", choices=_FORMATS, default="console")
    scan.add_argument("-o", "--output", help="Output file (stdout by default)")
    scan.add_argument("--rules", help="Comma-separated rule IDs (all by default)")
    scan.add_argument("--fail-on-findings", action="store_true",
                      help="Exit code 1 if there are findings")

    sub.add_parser("rules", help="List the available rules")

    args = parser.parse_args(argv)

    if args.cmd == "rules":
        for r in all_rules():
            print(f"{r.id}  [{r.severity.value}]  {r.title}")
        return 0

    enabled = set(args.rules.split(",")) if args.rules else None
    findings = engine.scan(args.path, enabled)
    text = _FORMATS[args.format](findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)
    return 1 if (args.fail_on_findings and findings) else 0


if __name__ == "__main__":
    sys.exit(main())