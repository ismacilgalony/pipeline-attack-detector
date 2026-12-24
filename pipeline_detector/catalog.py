from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str

    @property
    def url(self) -> str:
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"


@dataclass(frozen=True)
class Rule:
    id: str
    technique: Technique
    fix: str


@dataclass(frozen=True)
class Finding:
    rule: Rule
    severity: str
    path: str
    line: int
    message: str


POISONED_PIPELINE = Technique("T1677", "Poisoned Pipeline Execution")
SUPPLY_CHAIN = Technique(
    "T1195.001",
    "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
)
CREDENTIALS_IN_FILES = Technique("T1552.001", "Unsecured Credentials: Credentials In Files")
WEB_EXFILTRATION = Technique("T1567", "Exfiltration Over Web Service")

UNPINNED_ACTION = Rule(
    "unpinned-action",
    SUPPLY_CHAIN,
    "Pin it to a full commit SHA, or to a sha256 digest for a Docker image.",
)
EXCESSIVE_PERMISSIONS = Rule(
    "excessive-permissions",
    POISONED_PIPELINE,
    "Set permissions to contents: read for the workflow and grant write scopes only to the job "
    "that needs them.",
)
UNSAFE_CHECKOUT = Rule(
    "unsafe-checkout",
    POISONED_PIPELINE,
    "Use the pull_request trigger to build pull requests, and keep secrets and write access in a "
    "separate workflow that never runs their code.",
)
SCRIPT_INJECTION = Rule(
    "script-injection",
    POISONED_PIPELINE,
    'Pass the value through env and read it as a quoted shell variable, such as "$TITLE".',
)
SECRET_EXFILTRATION = Rule(
    "secret-exfiltration",
    WEB_EXFILTRATION,
    "Remove the request and replace the secret. If the host is trusted, add it to allowed_hosts.",
)
EXPOSED_SECRET = Rule(
    "exposed-secret",
    CREDENTIALS_IN_FILES,
    "Cancel the secret with the service that issued it, then store the new one in GitHub secrets.",
)

RULES = (
    UNPINNED_ACTION,
    EXCESSIVE_PERMISSIONS,
    UNSAFE_CHECKOUT,
    SCRIPT_INJECTION,
    SECRET_EXFILTRATION,
    EXPOSED_SECRET,
)
