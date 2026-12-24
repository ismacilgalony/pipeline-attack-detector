import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
INDEX = re.compile(r"\[\s*'([\w-]+)'\s*\]")
ENV_REFERENCE = re.compile(r"\benv\.([\w-]+)")


class WorkflowError(Exception):
    pass


class Text(str):
    line = 1
    body_line = 1


class Loader(yaml.BaseLoader):
    def construct_scalar(self, node):
        text = Text(super().construct_scalar(node))
        text.line = node.start_mark.line + 1
        text.body_line = text.line + (node.style in ("|", ">"))
        return text


@dataclass(frozen=True)
class Step:
    line: int
    uses: str
    run: str
    condition: str
    inputs: dict
    env: dict

    @property
    def action(self) -> str:
        return self.uses.partition("@")[0].lower()

    @property
    def script(self) -> str:
        if self.action == "actions/github-script":
            return self.inputs.get("script", Text())
        return self.run


@dataclass(frozen=True)
class Job:
    name: str
    line: int
    uses: str
    condition: str
    permissions: object
    secrets: object
    steps: list[Step]
    images: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Workflow:
    path: str
    triggers: dict
    permissions: object
    jobs: list[Job]
    is_action: bool = False
    permissions_line: int = 1


def mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def text(value) -> str:
    return value if isinstance(value, Text) else Text()


def texts(value) -> dict:
    return {key.lower(): item for key, item in mapping(value).items() if isinstance(item, Text)}


def variables(value) -> dict:
    return {key: item for key, item in mapping(value).items() if isinstance(item, Text)}


def key_line(data: dict, name: str, default: int = 1) -> int:
    return next((key.line for key in data if key == name), default)


def normalize(expression: str) -> str:
    return INDEX.sub(r".\1", expression).lower()


def expressions(value: str, env: dict) -> list[tuple[int, str]]:
    lowered = {name.lower(): item for name, item in env.items()}
    found = []
    for match in EXPRESSION.finditer(value):
        expression = normalize(match[1])
        for name in ENV_REFERENCE.findall(expression):
            for inner in EXPRESSION.findall(lowered.get(name, "")):
                expression += " " + normalize(inner)
        found.append((match.start(), expression))
    return found


def read_steps(items, env: dict) -> list[Step]:
    steps = []
    for item in items if isinstance(items, list) else []:
        data = mapping(item)
        if data:
            steps.append(
                Step(
                    line=next(iter(data)).line,
                    uses=text(data.get("uses")),
                    run=text(data.get("run")),
                    condition=text(data.get("if")),
                    inputs=texts(data.get("with")),
                    env={**env, **variables(data.get("env"))},
                )
            )
    return steps


def read_images(job: dict) -> list[str]:
    containers = [job.get("container"), *mapping(job.get("services")).values()]
    images = [text(mapping(item).get("image", item)) for item in containers]
    return [image for image in images if image]


def read_triggers(value) -> dict:
    if isinstance(value, dict):
        return value
    names = value if isinstance(value, list) else [value]
    return {name: Text() for name in names if isinstance(name, Text)}


def parse(path: str, content: str) -> Workflow:
    try:
        data = yaml.load(content, Loader)
    except (yaml.YAMLError, RecursionError, ValueError, TypeError) as error:
        raise WorkflowError(f"Cannot parse {path}: {str(error).splitlines()[0]}") from error
    if not isinstance(data, dict):
        raise WorkflowError(f"Cannot parse {path}: expected a mapping")
    if Path(path).stem == "action" and "runs" in data:
        steps = read_steps(mapping(data["runs"]).get("steps"), {})
        line = key_line(data, "runs")
        job = Job("action", line, Text(), Text(), None, None, steps)
        return Workflow(path, {}, None, [job], is_action=True)
    if not isinstance(data.get("jobs"), dict):
        raise WorkflowError(f"Cannot parse {path}: it has no jobs")
    env = variables(data.get("env"))
    jobs = []
    for name, value in data["jobs"].items():
        job = mapping(value)
        jobs.append(
            Job(
                name=name,
                line=name.line,
                uses=text(job.get("uses")),
                condition=text(job.get("if")),
                permissions=job.get("permissions"),
                secrets=job.get("secrets"),
                steps=read_steps(job.get("steps"), {**env, **variables(job.get("env"))}),
                images=read_images(job),
            )
        )
    return Workflow(
        path=path,
        triggers=read_triggers(data.get("on")),
        permissions=data.get("permissions"),
        jobs=jobs,
        permissions_line=key_line(data, "permissions"),
    )
