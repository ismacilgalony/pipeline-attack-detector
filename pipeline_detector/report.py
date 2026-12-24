import json

from secrets_scanner.report import CONTROL, escape

from pipeline_detector.catalog import Finding


def clean(value: str) -> str:
    return CONTROL.sub("?", value)


def as_text(findings: list[Finding]) -> str:
    return "\n\n".join(
        f"{clean(f.path)}:{f.line}  {f.severity}  [{f.rule.id}]\n"
        f"  {clean(f.message)}\n"
        f"  {f.rule.technique.id} {f.rule.technique.name}\n"
        f"  Fix: {f.rule.fix}"
        for f in findings
    )


def as_json(findings: list[Finding]) -> str:
    rows = [
        {
            "rule": f.rule.id,
            "severity": f.severity,
            "path": f.path,
            "line": f.line,
            "message": f.message,
            "technique": f.rule.technique.id,
            "technique_name": f.rule.technique.name,
            "technique_url": f.rule.technique.url,
            "fix": f.rule.fix,
        }
        for f in findings
    ]
    return json.dumps(rows, indent=2)


def as_annotations(findings: list[Finding]) -> str:
    rows = []
    for f in findings:
        level = "error" if f.severity in ("high", "critical") else "warning"
        title = escape(f"{f.rule.technique.id} {f.rule.id}", attribute=True)
        path = escape(f.path, attribute=True)
        body = escape(f"{f.message}. {f.rule.fix}")
        rows.append(f"::{level} file={path},line={f.line},title={title}::{body}")
    return "\n".join(rows)


def summary(findings: list[Finding]) -> str:
    if not findings:
        return "No problems found."
    return f"Found {len(findings)} {'problem' if len(findings) == 1 else 'problems'}."
