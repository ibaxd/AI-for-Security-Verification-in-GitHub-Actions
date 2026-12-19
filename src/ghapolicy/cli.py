import argparse
import sys

from ghapolicy import engine
from ghapolicy.reporters import console, json_reporter, sarif
from ghapolicy.rules import all_rules

_FORMATS = {"console": console.render, "json": json_reporter.render, "sarif": sarif.render}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ghapolicy")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Analiza workflows de GitHub Actions")
    scan.add_argument("path", help="Archivo o directorio con workflows")
    scan.add_argument("--format", choices=_FORMATS, default="console")
    scan.add_argument("-o", "--output", help="Archivo de salida (por defecto stdout)")
    scan.add_argument("--rules", help="IDs de reglas separados por coma (por defecto todas)")
    scan.add_argument("--fail-on-findings", action="store_true",
                      help="Código de salida 1 si hay hallazgos")

    sub.add_parser("rules", help="Lista las reglas disponibles")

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
