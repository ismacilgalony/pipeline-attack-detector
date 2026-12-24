import pytest

import evaluate
from simulator.attacks import ATTACKS, DEMO, succeeds
from simulator.runner import Sandbox
from simulator.sink import Sink


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda attack: attack.rule)
def test_attack_works_only_on_the_vulnerable_demo(attack):
    assert succeeds(attack, "vulnerable")
    assert not succeeds(attack, "fixed")


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda attack: attack.rule)
def test_detector_flags_only_the_vulnerable_demo(attack):
    assert (attack.file, attack.rule) in evaluate.flagged("vulnerable")
    assert not evaluate.flagged("fixed")


@pytest.mark.parametrize(
    ("name", "event", "expected"),
    [
        ("pull-request.yml", {}, "18.0"),
        ("triage.yml", {"issue.title": '"; id; "'}, 'New issue "; id; "'),
        ("release.yml", {}, "Tool is ready"),
        ("nightly.yml", {}, "Formatting looks fine"),
        ("metrics.yml", {}, "stay in the job log"),
    ],
)
def test_fixed_workflows_still_do_their_job(tmp_path, name, event, expected):
    with Sink() as sink:
        sandbox = Sandbox(tmp_path, DEMO / "fixed", sink.port)
        assert expected in sandbox.run(name, event)
        assert not sink.received


def test_blocked_push_is_refused_because_of_permissions(tmp_path):
    with Sink() as sink:
        sandbox = Sandbox(tmp_path, DEMO / "fixed", sink.port)
        payload = "git commit -q --allow-empty -m Update\ngit push origin HEAD:main\n"
        sandbox.change_file("main", "tools/format.sh", payload)
        assert "This token cannot write contents" in sandbox.run("nightly.yml", {})


def test_results_file_is_current():
    saved = (evaluate.FOLDER / "RESULTS.md").read_text(encoding="utf-8")
    assert evaluate.results() == saved
