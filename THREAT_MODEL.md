# Threat model

This covers the demo pipeline in [`demo/vulnerable`](demo/vulnerable): five GitHub Actions workflows that test pull requests, label issues, publish releases, format code and report metrics.

ATT&CK techniques were checked against Enterprise ATT&CK v20.2 in December 2026, using [MITRE's published data](https://github.com/mitre-attack/attack-stix-data).

## How code, secrets and builds move

```mermaid
flowchart LR
  subgraph outside[Outside: anyone on the internet]
    fork[Pull request from a fork]
    issue[Issue title]
    collector[Unknown web server]
  end
  subgraph vendor[Third party]
    action[demo-vendor/setup-tool]
  end
  subgraph repository[Repository: maintainers only]
    code[Code and workflow files]
    store[GitHub secrets]
  end
  subgraph runner[Runner: temporary machine]
    job[Workflow job]
    token[GITHUB_TOKEN]
  end
  release[Published release]

  fork -->|1 code| job
  issue -->|2 text| job
  action -->|3 code| job
  code -->|4 code| job
  store -->|5 secrets| job
  token -->|6 repository access| job
  job -->|7 commits| code
  job -->|8 builds| release
  job -->|9 web requests| collector
```

Each box with a title is a trust zone, and an arrow between two zones crosses a trust boundary.

## What needs protecting

| Asset | If it is lost |
| --- | --- |
| Deploy, triage and publish tokens | An attacker can deploy, publish or act as the project |
| `GITHUB_TOKEN` | An attacker can change whatever its permissions allow |
| Code on `main` | Every later build includes the attacker's change |
| Published releases | Users install the attacker's code |

## Attackers

- **Outsider.** Can open issues and pull requests and read a public repository.
- **Third party.** Controls an action or tool the pipeline uses, or has taken over its account.
- **Insider.** Can get a workflow change merged, or uses a stolen maintainer account.

## Threats

| # | STRIDE | Threat | Flow | ATT&CK | Rule |
| --- | --- | --- | --- | --- | --- |
| 1 | Elevation of privilege | Pull request code runs in a job that has secrets | 1, 5 | [T1677](https://attack.mitre.org/techniques/T1677/) | `unsafe-checkout` |
| 2 | Elevation of privilege | Text in an issue title runs as a shell command | 2 | [T1677](https://attack.mitre.org/techniques/T1677/) | `script-injection` |
| 3 | Tampering | An action's tag is moved to malicious code | 3 | [T1195.001](https://attack.mitre.org/techniques/T1195/001/) | `unpinned-action` |
| 4 | Tampering | Bad code in a job uses a strong token to change `main` | 6, 7 | [T1677](https://attack.mitre.org/techniques/T1677/) | `excessive-permissions` |
| 5 | Information disclosure | A password is committed to the repository | 4 | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | `exposed-secret` |
| 6 | Information disclosure | A step sends a secret to an outside server | 5, 9 | [T1567](https://attack.mitre.org/techniques/T1567/) | `secret-exfiltration` |
| 7 | Spoofing | A stolen publish token is used to release as the project | 8 | [T1195.002](https://attack.mitre.org/techniques/T1195/002/) | None |
| 8 | Repudiation | Commits made with a shared bot token hide who caused them | 7 | None | None |
| 9 | Denial of service | Many pull requests use up the build minutes | 1 | [T1499](https://attack.mitre.org/techniques/T1499/) | None |

### Notes on the mapping

- **T1195.001 rather than T1195.** The sub-technique covers development tools, and its description names GitHub Actions.
- **T1552.001 rather than T1552.** The sub-technique covers credentials in files.
- **Excessive permissions.** This is a weakness rather than a technique. It is mapped to T1677 because it decides how much damage a poisoned pipeline can do.
- **T1567.** It describes sending data through an established web service. A request to a server the attacker owns is closer to [T1041](https://attack.mitre.org/techniques/T1041/) or [T1048](https://attack.mitre.org/techniques/T1048/). A workflow file does not show who owns a host, so the tool reports T1567 for all of them.

## Defenses

| # | Fix used in [`demo/fixed`](demo/fixed) | Still possible |
| --- | --- | --- |
| 1 | `pull_request` trigger with no secrets | Pull request code can still use the runner during the job |
| 2 | Title passed through `env` and quoted | A later script could still misuse the value |
| 3 | Action pinned to a full commit SHA | The pinned version could already be malicious |
| 4 | `contents: read` | Code on the runner can still read that job's secrets |
| 5 | Password removed from the file | It stays in Git history until it is cancelled |
| 6 | Upload removed | A script or action can hide an upload from this tool |

Threats 7 to 9 cannot be seen in a workflow file. Trusted publishing, protected environments, signed commits and approval for first-time contributors reduce them.
