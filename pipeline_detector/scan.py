from pathlib import Path

from secrets_scanner.config import ScanError
from secrets_scanner.sources import scan_files

from pipeline_detector.catalog import EXPOSED_SECRET, Finding
from pipeline_detector.config import CONFIG_NAME, Config, load_config
from pipeline_detector.rules import check
from pipeline_detector.workflow import WorkflowError, parse

PATTERNS = (
    ".github/workflows/*.yml",
    ".github/workflows/*.yaml",
    ".github/actions/**/action.yml",
    ".github/actions/**/action.yaml",
    "action.yml",
    "action.yaml",
)


def scan_workflow(path: str, content: str, config: Config) -> list[Finding]:
    return check(parse(path, content), config.allowed_hosts)


def scan_workflows(root: Path, config: Config, errors: list[str]) -> list[Finding]:
    findings = []
    for file in sorted({file for pattern in PATTERNS for file in root.glob(pattern)}):
        path = file.relative_to(root).as_posix()
        try:
            findings += scan_workflow(path, file.read_text(encoding="utf-8"), config)
        except WorkflowError as error:
            errors.append(str(error))
        except (OSError, ValueError) as error:
            errors.append(f"Cannot read {path}: {error}")
    return findings


def scan_secrets(root: Path, errors: list[str]) -> list[Finding]:
    skipped = []
    try:
        found = list(scan_files([root], root, skipped))
    except ScanError as error:
        errors.append(str(error))
        return []
    errors.extend(f"{path} is larger than 5 MB and was not checked for secrets" for path in skipped)
    return [
        Finding(EXPOSED_SECRET, "high", item.path, item.line, f"{item.name}: {item.masked}")
        for item in found
    ]


def scan(root: Path) -> tuple[list[Finding], list[str]]:
    root = root.resolve()
    config = load_config(root / CONFIG_NAME)
    errors = []
    findings = scan_workflows(root, config, errors) + scan_secrets(root, errors)
    kept = [f for f in findings if not any(a.covers(f) for a in config.allowances)]
    return sorted(kept, key=lambda f: (f.path, f.line, f.rule.id)), errors
