import re
from collections.abc import Iterator

from pipeline_detector.catalog import SECRET_EXFILTRATION, Finding
from pipeline_detector.workflow import EXPRESSION, Step, Workflow, expressions

DEFAULT_HOSTS = (
    "github.com",
    "api.github.com",
    "uploads.github.com",
    "ghcr.io",
    "localhost",
    "127.0.0.1",
)
SECRET = re.compile(r"\bsecrets\b|\bgithub\.token\b")
SENDS = re.compile(
    r"\b(?:curl|wget|nc|ncat|http|https|xh|invoke-webrequest|invoke-restmethod|iwr|irm)(?:\.exe)?\s"
    r"|\brequests\.\w+\(|\burlopen\(|\bfetch\(|\baxios\b|/dev/(?:tcp|udp)/",
    re.IGNORECASE,
)
DESTINATIONS = (
    re.compile(r"\b(?:https?|ftp|wss?)://([^/\s\"'`?#\\]+)", re.IGNORECASE),
    re.compile(r"\b(?:nc|ncat)\s+(?:-\S+\s+)*([\w-]+(?:\.[\w-]+)+)"),
    re.compile(r"/dev/(?:tcp|udp)/([^/\s\"']+)/"),
)
VARIABLE = re.compile(r"\$\{\{.*?\}\}|\$\{?\w+\}?")
ENV_VALUE = re.compile(r"\$\{(\w+)\}|\$(\w+)|\$\{\{\s*env\.(\w+)\s*\}\}")
DUMPS_ENVIRONMENT = re.compile(
    r"(?:^|[|;&(`])\s*(?:env|printenv|set|export\s+-p)\s*(?:$|[|;&>)`])|/proc/[^/\s]+/environ"
)
ASSIGNMENT = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+)?(\w+)=")
WRITTEN_FILE = re.compile(
    r"(?<![0-9&])>{1,2}\s*[\"']?([\w./~-]+)|\btee\s+(?:-a\s+)?[\"']?([\w./~-]+)"
)


def has_secret(value: str, env: dict) -> bool:
    return any(SECRET.search(expression) for _, expression in expressions(value, env))


def logical_lines(script: str) -> Iterator[tuple[int, str]]:
    parts = []
    start = 0
    for number, line in enumerate(script.split("\n")):
        if not parts:
            start = number
        continued = line.endswith("\\")
        parts.append(line.removesuffix("\\"))
        if not continued:
            yield start, " ".join(parts)
            parts = []
    if parts:
        yield start, " ".join(parts)


def mentions(line: str, names: set[str], files: set[str]) -> bool:
    if names:
        joined = "|".join(re.escape(name) for name in sorted(names))
        if re.search(rf"(?:\$\{{?|%|env:|env\.|[\[(][\"'])(?:{joined})\b", line):
            return True
    return any(re.search(rf"(?<![\w/.-]){re.escape(file)}(?![\w/-])", line) for file in files)


def expand(line: str, env: dict) -> str:
    def replace(match: re.Match) -> str:
        value = env.get(match[1] or match[2] or match[3])
        return match[0] if value is None or "${{" in value else str(value)

    return ENV_VALUE.sub(replace, line)


def is_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    return any(
        host.endswith(entry[1:]) if entry.startswith("*.") else host == entry
        for entry in (*DEFAULT_HOSTS, *allowed)
    )


def outside_hosts(line: str, allowed: tuple[str, ...]) -> list[str]:
    compact = EXPRESSION.sub(lambda match: re.sub(r"\s", "", match[0]), line)
    hosts = []
    for pattern in DESTINATIONS:
        for authority in pattern.findall(compact):
            host = VARIABLE.sub("", authority.rpartition("@")[2]).partition(":")[0]
            host = host.strip(".").lower()
            if host in hosts or not host:
                continue
            if "." in host and not is_allowed(host, allowed):
                hosts.append(host)
    return hosts


def script_leaks(step: Step, files: set[str], allowed: tuple[str, ...]) -> Iterator[tuple]:
    names = {name for name, value in step.env.items() if has_secret(value, step.env)}
    script = step.script
    for offset, line in logical_lines(script):
        tainted = (
            has_secret(line, step.env)
            or mentions(line, names, files)
            or (bool(names) and bool(DUMPS_ENVIRONMENT.search(line)))
        )
        if not tainted:
            continue
        if assigned := ASSIGNMENT.match(line):
            names.add(assigned[1])
        files.update(a or b for a, b in WRITTEN_FILE.findall(line) if (a or b) != "/dev/null")
        if SENDS.search(line):
            for host in outside_hosts(expand(line, step.env), allowed):
                yield script.body_line + offset, host


def input_leaks(step: Step, allowed: tuple[str, ...]) -> Iterator[tuple]:
    if not step.uses or not any(has_secret(v, step.env) for v in step.inputs.values()):
        return
    for name, value in step.inputs.items():
        if name != "script":
            for host in outside_hosts(expand(value, step.env), allowed):
                yield value.line, host


def find_exfiltration(workflow: Workflow, allowed: tuple[str, ...]) -> Iterator[Finding]:
    for job in workflow.jobs:
        files = set()
        for step in job.steps:
            for line, host in [*script_leaks(step, files, allowed), *input_leaks(step, allowed)]:
                message = f"A secret is sent to {host}"
                yield Finding(SECRET_EXFILTRATION, "high", workflow.path, line, message)
