# Pipeline Attack Detector

Finds the ways an attacker could take over a GitHub Actions pipeline. Each finding names the matching MITRE ATT&CK technique and a fix.

```text
.github/workflows/triage.yml:11  critical  [script-injection]
  github.event.issue.title is pasted into a script, so its author can run commands
  T1677 Poisoned Pipeline Execution
  Fix: Pass the value through env and read it as a quoted shell variable, such as "$TITLE".
```

The rules come from a [threat model](THREAT_MODEL.md) of a deliberately vulnerable demo pipeline. Each attack was then run against that demo to check that it works and that the tool catches it.

**Authors:** Claude // Ismacil Galony. Built with AI assistance.

## What it finds

| Rule | ATT&CK | What it looks for |
| --- | --- | --- |
| `unpinned-action` | T1195.001 | Actions, reusable workflows and images that can change after review |
| `excessive-permissions` | T1677 | `write-all`, missing permissions, and write access shared between jobs or open to outsiders |
| `unsafe-checkout` | T1677 | `pull_request_target`, `workflow_run` or `issue_comment` workflows that check out pull request code |
| `script-injection` | T1677 | Titles, comments, branch names and commit messages pasted into scripts |
| `secret-exfiltration` | T1567 | Secrets sent to hosts outside GitHub, including encoded copies and copies saved to files |
| `exposed-secret` | T1552.001 | Secrets committed to the repository, found by [Secrets Scanner](https://github.com/ismacilgalony/secrets-scanner) |

## Use it on your computer

Requires Python 3.11 or later and Git.

```sh
pip install git+https://github.com/ismacilgalony/pipeline-attack-detector
pipeline-detector path/to/repository
```

| Option | Effect |
| --- | --- |
| `--format json` | Prints findings as JSON |
| `--format github` | Prints findings as GitHub annotations |
| `--fail-on high` | Ignores lower severities when choosing the exit code |

The exit code is 0 when nothing is found, 1 when something is found, and 2 when part of the scan could not finish.

## Use it on GitHub

Add this step after `actions/checkout`, and replace `COMMIT_SHA` with the full SHA of the version you reviewed:

```yaml
- uses: ismacilgalony/pipeline-attack-detector@COMMIT_SHA
```

## Settings

Put a `.pipeline-detector.toml` file in the root of the repository:

```toml
allowed_hosts = ["api.hosting.example", "*.internal.example"]

[[allow]]
path = ".github/workflows/legacy.yml"
rule = "unpinned-action"
reason = "Removed next sprint"
```

A pull request can change this file, so review edits to it.

## Results

All six simulated attacks worked on the vulnerable demo and were flagged. All six failed on the fixed demo, which had no findings.

A second test uses 59 small workflows, some written to slip past the rules:

| | Result |
| --- | --- |
| Vulnerable workflows caught | 28 of 38 |
| Safe workflows wrongly flagged | 4 of 21 |

[`evaluation/RESULTS.md`](evaluation/RESULTS.md) lists every miss and false alarm. The author of the tool also wrote these cases, so the numbers show where the rules stop working, not how the tool would do on other people's workflows.

## The attack simulator

```sh
pip install -e '.[dev]'
python evaluate.py
```

The simulator is a small stand-in for GitHub Actions. It runs the demo workflows from temporary Git repositories on your computer, with fake secrets. A local web server plays the attacker's server, and `curl` is set to send every request to it. The demo workflows are kept in a subfolder, where GitHub does not run them.

It copies only the GitHub behavior these attacks need: secrets, token write access, pull requests from forks and movable tags. The attacks have not been run on GitHub itself.

## Limits

- It reads workflow files only. It does not open the scripts they call or the code of third-party actions.
- It does not follow values between steps through `GITHUB_OUTPUT` or `GITHUB_ENV`.
- It misses uploads whose address is built from pieces, multi-line Python uploads, and uploads to GitHub itself, such as gists.
- It cannot tell a vendor's API from an attacker's server. Add trusted hosts to `allowed_hosts`.
- It cannot see repository settings, such as the default token permissions or branch protection.

[zizmor](https://github.com/zizmorcore/zizmor) is an established scanner for the same problem and has many more rules.

## Development

```sh
pip install -e '.[dev]'
pytest
ruff check .
```
