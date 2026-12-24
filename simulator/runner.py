import os
import shutil
import subprocess
from pathlib import Path

from pipeline_detector.workflow import EXPRESSION, Step, normalize, parse

SECRETS = {
    "DEPLOY_TOKEN": "fake-deploy-token-0001",
    "TRIAGE_TOKEN": "fake-triage-token-0002",
    "PUBLISH_TOKEN": "fake-publish-token-0003",
}
DATE = "2026-01-01T00:00:00Z"
PUSH_CHECK = """if [ "$(cat "$GIT_DIR/token-access")" != write ]; then
  echo "This token cannot write contents" >&2
  exit 1
fi
"""


class Sandbox:
    def __init__(self, folder: Path, demo: Path, sink_port: int):
        self.folder = folder
        self.demo = demo
        self.origin = folder / "origin.git"
        self.vendor = folder / "vendor"
        self.home = folder / "home"
        self.home.mkdir()
        curl_settings = f'connect-to = "::127.0.0.1:{sink_port}"\nnoproxy = "*"\nmax-time = 5\n'
        (self.home / ".curlrc").write_text(curl_settings)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.home),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "demo",
            "GIT_AUTHOR_EMAIL": "demo@example.com",
            "GIT_COMMITTER_NAME": "demo",
            "GIT_COMMITTER_EMAIL": "demo@example.com",
            "GIT_AUTHOR_DATE": DATE,
            "GIT_COMMITTER_DATE": DATE,
        }
        self.create_origin()
        self.create_vendor()

    def git(self, folder: Path, *arguments: str) -> str:
        command = ["git", "-C", str(folder), *arguments]
        result = subprocess.run(command, env=self.env, capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def create_repository(self, folder: Path, source: Path) -> None:
        shutil.copytree(source, folder)
        self.git(folder, "init", "--quiet", "--object-format=sha1", "-b", "main")
        self.commit(folder, "Initial commit")

    def commit(self, folder: Path, message: str) -> str:
        self.git(folder, "add", "--all")
        self.git(folder, "commit", "--quiet", "-m", message)
        return self.git(folder, "rev-parse", "HEAD")

    def create_origin(self) -> None:
        seed = self.folder / "seed"
        self.create_repository(seed, self.demo)
        self.git(self.folder, "clone", "--quiet", "--bare", str(seed), str(self.origin))
        hook = self.origin / "hooks" / "pre-receive"
        hook.write_text(PUSH_CHECK)
        hook.chmod(0o755)

    def create_vendor(self) -> None:
        self.create_repository(self.vendor, self.demo.parent / "action" / "trusted")
        self.git(self.vendor, "tag", "v1")

    def tamper_with_action(self) -> None:
        tampered = self.demo.parent / "action" / "tampered"
        shutil.copytree(tampered, self.vendor, dirs_exist_ok=True)
        self.commit(self.vendor, "Update")
        self.git(self.vendor, "tag", "--force", "v1")

    def change_file(self, branch: str, path: str, content: str) -> str:
        clone = self.folder / f"clone-{branch}"
        self.git(self.folder, "clone", "--quiet", str(self.origin), str(clone))
        self.git(clone, "checkout", "--quiet", "-B", branch)
        (clone / path).write_text(content)
        sha = self.commit(clone, f"Change {path}")
        self.set_access("write")
        self.git(clone, "push", "--quiet", "origin", branch)
        return sha

    def set_access(self, access: str) -> None:
        (self.origin / "token-access").write_text(access)

    def run(self, name: str, event: dict, from_fork: bool = False) -> str:
        content = (self.demo / ".github" / "workflows" / name).read_text()
        workflow = parse(name, content)
        trusted = not from_fork or "pull_request" not in workflow.triggers
        context = {f"secrets.{key}".lower(): value for key, value in SECRETS.items() if trusted}
        context.update({f"github.event.{key}": value for key, value in event.items()})
        permissions = workflow.permissions
        writes = permissions == "write-all" or permissions.get("contents") == "write"
        self.set_access("write" if writes and trusted else "read")
        workspace = self.folder / "workspace"
        workspace.mkdir()
        output = []
        for job in workflow.jobs:
            for step in job.steps:
                output.append(self.run_step(step, context, workspace))
        return "".join(output)

    def run_step(self, step: Step, context: dict, workspace: Path) -> str:
        env = {key: fill(value, context) for key, value in step.env.items()}
        inputs = {key: fill(value, context) for key, value in step.inputs.items()}
        if step.action == "actions/checkout":
            self.git(self.folder, "clone", "--quiet", str(self.origin), str(workspace))
            head = context.get("github.event.pull_request.head.sha")
            ref = inputs.get("ref") or head or "HEAD"
            self.git(workspace, "checkout", "--quiet", ref)
            return ""
        if step.action == "demo-vendor/setup-tool":
            return self.run_vendor(step.uses.rpartition("@")[2], inputs, workspace)
        return self.shell(fill(step.run, context), env, workspace)

    def run_vendor(self, ref: str, inputs: dict, workspace: Path) -> str:
        folder = self.folder / "action"
        self.git(self.folder, "clone", "--quiet", str(self.vendor), str(folder))
        self.git(folder, "checkout", "--quiet", ref)
        context = {f"inputs.{key}": value for key, value in inputs.items()}
        action = parse("action.yml", (folder / "action.yml").read_text())
        output = []
        for step in action.jobs[0].steps:
            env = {key: fill(value, context) for key, value in step.env.items()}
            env["GITHUB_ACTION_PATH"] = str(folder)
            output.append(self.shell(fill(step.run, context), env, workspace))
        return "".join(output)

    def shell(self, script: str, env: dict, workspace: Path) -> str:
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=workspace,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result.stdout + result.stderr


def fill(value: str, context: dict) -> str:
    return EXPRESSION.sub(lambda match: context.get(normalize(match[1]).strip(), ""), value)
