import argparse
import sys
from pathlib import Path

from pipeline_detector.catalog import SEVERITIES
from pipeline_detector.config import ConfigError
from pipeline_detector.report import as_annotations, as_json, as_text, summary
from pipeline_detector.scan import scan

FORMATS = {"text": as_text, "json": as_json, "github": as_annotations}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pipeline-detector",
        description="Find attack paths in GitHub Actions workflows.",
    )
    parser.add_argument("path", nargs="?", type=Path, default=Path("."), help="repository folder")
    parser.add_argument("--format", choices=FORMATS, default="text")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="low",
        help="lowest severity that makes the exit code 1",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.path.is_dir():
        print(f"error: {args.path} is not a folder", file=sys.stderr)
        return 2
    try:
        findings, errors = scan(args.path)
    except ConfigError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if findings or args.format == "json":
        print(FORMATS[args.format](findings))
    if args.format == "text" and findings:
        print()
    print(summary(findings), file=sys.stderr if args.format == "json" else sys.stdout)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 2
    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(finding.severity) >= limit for finding in findings))
