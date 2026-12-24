import tomllib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from pipeline_detector.catalog import RULES, Finding

CONFIG_NAME = ".pipeline-detector.toml"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Allowance:
    path: str
    reason: str
    rule: str = "*"

    def covers(self, finding: Finding) -> bool:
        return fnmatchcase(finding.path, self.path) and self.rule in ("*", finding.rule.id)


@dataclass(frozen=True)
class Config:
    allowed_hosts: tuple[str, ...] = ()
    allowances: tuple[Allowance, ...] = ()


def load_config(file: Path) -> Config:
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Config()
    except (OSError, ValueError) as error:
        raise ConfigError(f"Cannot read {file}: {error}") from error
    hosts = data.pop("allowed_hosts", [])
    if not isinstance(hosts, list) or not all(isinstance(host, str) and host for host in hosts):
        raise ConfigError(f"{file}: allowed_hosts must be a list of host names")
    try:
        allowances = tuple(Allowance(**entry) for entry in data.pop("allow", []))
    except TypeError as error:
        raise ConfigError(f"{file}: each [[allow]] needs a path and a reason") from error
    if data:
        raise ConfigError(f"{file}: unknown setting {next(iter(data))}")
    if any(not isinstance(v, str) or not v for a in allowances for v in vars(a).values()):
        raise ConfigError(f"{file}: path, reason and rule must be text")
    known = {"*", *(rule.id for rule in RULES)}
    for allowance in allowances:
        if allowance.rule not in known:
            raise ConfigError(f"{file}: unknown rule {allowance.rule}")
    return Config(tuple(host.lower() for host in hosts), allowances)
