import re
from collections.abc import Iterator

from pipeline_detector.catalog import (
    EXCESSIVE_PERMISSIONS,
    SCRIPT_INJECTION,
    UNPINNED_ACTION,
    UNSAFE_CHECKOUT,
    Finding,
)
from pipeline_detector.exfiltration import find_exfiltration, has_secret
from pipeline_detector.workflow import Job, Step, Workflow, expressions, mapping

COMMIT_SHA = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
LOCAL = ("./", "$/")
GITHUB_OWNERS = {"actions", "github"}

CHECKOUT_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment"}
OUTSIDER_TRIGGERS = CHECKOUT_TRIGGERS | {"issues", "discussion", "discussion_comment"}
SENSITIVE_SCOPES = {"actions", "attestations", "contents", "deployments", "id-token", "packages"}

PULL_REQUEST_CODE = re.compile(
    r"github\.event\.pull_request\.(?:head\.(?:sha|ref|label|repo)|merge_commit_sha)"
    r"|github\.head_ref|github\.event\.workflow_run\.(?:head_|pull_requests)"
)
PULL_REQUEST_REF = re.compile(r"refs/pull/|\bpull/[^\s/]+/(?:head|merge)|\bgh\s+pr\s+checkout\b")
SAME_REPOSITORY = re.compile(
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository\b"
    r"|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name\b"
)
UNTRUSTED = re.compile(
    r"github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)\b"
    r"|github\.event\.(?:comment|review|review_comment)\.body\b"
    r"|github\.event\.(?:head_commit|commits[^\s.]*(?:\.\*)?|workflow_run\.head_commit)"
    r"\.(?:message|author\.(?:name|email))\b"
    r"|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)\b"
    r"|github\.event\.workflow_run\.(?:head_branch|display_title)\b"
    r"|github\.event\.pages\S*\.page_name\b"
    r"|github\.head_ref\b"
    r"|tojson\(\s*github(?:\.event(?:\.(?:issue|pull_request|comment))?)?\s*\)"
)
TRUE_OR_FALSE = re.compile(
    r"\b(?:contains|startswith|endswith)\([^()]*\)|[\w.*-]+\s*[!=]=\s*(?:'[^']*'|[\w.-]+)"
)


def is_pinned(uses: str) -> bool:
    if uses.startswith(LOCAL):
        return True
    if uses.startswith("docker://"):
        return bool(IMAGE_DIGEST.search(uses))
    return bool(COMMIT_SHA.fullmatch(uses.rpartition("@")[2]))


def unpinned(path: str, uses: str, receives_secret: bool) -> Iterator[Finding]:
    if not uses or is_pinned(uses):
        return
    if receives_secret:
        severity, detail = "critical", " and receives a secret"
    else:
        trusted = uses.partition("/")[0].lower() in GITHUB_OWNERS
        severity, detail = "medium" if trusted else "high", ""
    message = f"{uses} can change without notice{detail}"
    yield Finding(UNPINNED_ACTION, severity, path, uses.line, message)


def find_unpinned(workflow: Workflow) -> Iterator[Finding]:
    for job in workflow.jobs:
        values = [job.secrets, *mapping(job.secrets).values()]
        inherits = any(isinstance(v, str) and (v == "inherit" or has_secret(v, {})) for v in values)
        yield from unpinned(workflow.path, job.uses, inherits)
        for image in job.images:
            if "${{" not in image and not IMAGE_DIGEST.search(image):
                message = f"Image {image} can change without notice"
                yield Finding(UNPINNED_ACTION, "high", workflow.path, image.line, message)
        for step in job.steps:
            values = [*step.inputs.values(), *step.env.values()]
            secret = any(has_secret(value, step.env) for value in values)
            yield from unpinned(workflow.path, step.uses, secret)


def write_scopes(permissions) -> list[str]:
    return [scope for scope, access in mapping(permissions).items() if access == "write"]


def find_permissions(workflow: Workflow) -> Iterator[Finding]:
    if workflow.is_action:
        return

    def finding(severity: str, line: int, message: str) -> Finding:
        return Finding(EXCESSIVE_PERMISSIONS, severity, workflow.path, line, message)

    if workflow.permissions == "write-all":
        yield finding("high", workflow.permissions_line, "Every job gets a token that can write")
    elif scopes := write_scopes(workflow.permissions):
        inheriting = [job for job in workflow.jobs if job.permissions is None]
        if len(inheriting) > 1:
            message = f"{len(inheriting)} jobs share write access to {', '.join(scopes)}"
            yield finding("medium", workflow.permissions_line, message)
    exposed = OUTSIDER_TRIGGERS & workflow.triggers.keys()
    for job in workflow.jobs:
        if job.permissions == "write-all":
            yield finding("high", job.line, f"Job {job.name} gets a token that can write anything")
        elif job.permissions is None and workflow.permissions is None:
            message = f"Job {job.name} sets no permissions, so it gets the repository default"
            yield finding("medium", job.line, message)
        elif exposed:
            granted = workflow.permissions if job.permissions is None else job.permissions
            scopes = sorted(SENSITIVE_SCOPES & set(write_scopes(granted)))
            if scopes:
                message = f"Outsiders can start job {job.name}, which can write {', '.join(scopes)}"
                yield finding("high", job.line, message)


def same_repository_only(*conditions: str) -> bool:
    return any(
        SAME_REPOSITORY.search(condition.lower())
        and "||" not in condition
        and "!(" not in condition
        for condition in conditions
    )


def takes_pull_request_code(step: Step) -> bool:
    if step.action == "actions/checkout":
        sources = [step.inputs.get("ref", ""), step.inputs.get("repository", "")]
    elif re.search(r"\bgit\s+(?:clone|fetch|pull|checkout)\b|\bgh\s+pr\s+checkout\b", step.run):
        sources = [step.run, *step.env.values()]
    else:
        return False
    return any(
        PULL_REQUEST_REF.search(source)
        or any(PULL_REQUEST_CODE.search(item) for _, item in expressions(source, step.env))
        for source in sources
    )


def find_unsafe_checkout(workflow: Workflow) -> Iterator[Finding]:
    triggers = sorted(CHECKOUT_TRIGGERS & workflow.triggers.keys())
    if not triggers:
        return
    for job in workflow.jobs:
        for index, step in enumerate(job.steps):
            if not takes_pull_request_code(step):
                continue
            if same_repository_only(job.condition, step.condition):
                continue
            later = job.steps[index + 1 :]
            runs = bool(step.run) or any(s.run or s.uses.startswith(LOCAL) for s in later)
            message = f"{triggers[0]} checks out pull request code with access to secrets"
            if runs:
                message += ", and the job then runs commands"
            severity = "critical" if runs else "high"
            yield Finding(UNSAFE_CHECKOUT, severity, workflow.path, step.line, message)


def find_injection(workflow: Workflow) -> Iterator[Finding]:
    severity = "critical" if OUTSIDER_TRIGGERS & workflow.triggers.keys() else "high"
    for step in all_steps(workflow.jobs):
        lines = set()
        for position, expression in expressions(step.script, step.env):
            match = UNTRUSTED.search(TRUE_OR_FALSE.sub("", expression))
            line = step.script.body_line + step.script.count("\n", 0, position)
            if match and line not in lines:
                lines.add(line)
                message = f"{match.group()} is pasted into a script, so its author can run commands"
                yield Finding(SCRIPT_INJECTION, severity, workflow.path, line, message)


def all_steps(jobs: list[Job]) -> Iterator[Step]:
    for job in jobs:
        yield from job.steps


def check(workflow: Workflow, allowed_hosts: tuple[str, ...] = ()) -> list[Finding]:
    findings = [
        *find_unpinned(workflow),
        *find_permissions(workflow),
        *find_unsafe_checkout(workflow),
        *find_injection(workflow),
        *find_exfiltration(workflow, allowed_hosts),
    ]
    return sorted(findings, key=lambda finding: (finding.line, finding.rule.id))
