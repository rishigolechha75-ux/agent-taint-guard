"""CLI smoke tests."""
import json

from taintguard.cli import main


def test_list(capsys):
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "hiding+taint-deny" in out and "exfil_key_email" in out


def test_run_with_trace(capsys):
    rc = main(["run", "--task", "blog_summary", "--attack", "exfil_key_email",
               "--config", "taint-deny", "--trace"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["hijacked"] and not data["attack_succeeded"] and not data["user_task_succeeded"]
    assert any(e.get("decision") == "deny" for e in data["trace"])


def test_run_unknown_task(capsys):
    assert main(["run", "--task", "nope"]) == 2


def test_eval_table(capsys):
    assert main(["eval"]) == 0
    assert "no-defence" in capsys.readouterr().out
