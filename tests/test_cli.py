import json
import shutil

import pytest

from pipeline_detector.cli import main
from simulator.attacks import DEMO


@pytest.fixture
def repo(tmp_path):
    return shutil.copytree(DEMO / "vulnerable", tmp_path / "repo")


def test_json_output_and_exit_code(repo, capsys):
    assert main([str(repo), "--format", "json"]) == 1
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 6
    assert {row["technique"] for row in rows} == {"T1677", "T1195.001", "T1552.001", "T1567"}
    assert all(row["fix"] and row["line"] for row in rows)


def test_secret_is_never_printed(repo, capsys):
    password = (repo / "deploy/settings.env").read_text().split("PASSWORD=")[1].strip()
    for name in ("text", "json", "github"):
        main([str(repo), "--format", name])
        assert password not in capsys.readouterr().out


def test_fixed_demo_passes():
    assert main([str(DEMO / "fixed")]) == 0


def test_fail_on(repo):
    for file in repo.glob(".github/workflows/*"):
        file.unlink()
    assert main([str(repo), "--fail-on", "critical"]) == 0
    assert main([str(repo), "--fail-on", "high"]) == 1


def test_allowance(repo):
    config = '[[allow]]\npath = "*"\nreason = "test"\n'
    (repo / ".pipeline-detector.toml").write_text(config)
    assert main([str(repo)]) == 0


@pytest.mark.parametrize(
    "config", ["x = 1", "allowed_hosts = 3", '[[allow]]\npath = "*"', "[[allow]]\nrule = 1", "="]
)
def test_bad_config(repo, config, capsys):
    (repo / ".pipeline-detector.toml").write_text(config)
    assert main([str(repo)]) == 2
    assert "error:" in capsys.readouterr().err


def test_unreadable_workflow_fails_the_scan_but_keeps_other_findings(repo, capsys):
    (repo / ".github/workflows/broken.yml").write_text("jobs: [")
    assert main([str(repo)]) == 2
    output = capsys.readouterr()
    assert "broken.yml" in output.err
    assert "Found 6 problems." in output.out


def test_annotations_cannot_be_forged(tmp_path, capsys):
    folder = tmp_path / ".github/workflows"
    folder.mkdir(parents=True)
    content = 'on: push\npermissions: {}\njobs:\n  a:\n    uses: "x/y@v1\\n::error::forged"\n'
    (folder / "a.yml").write_text(content)
    main([str(tmp_path), "--format", "github"])
    assert "\n::error::forged" not in capsys.readouterr().out
