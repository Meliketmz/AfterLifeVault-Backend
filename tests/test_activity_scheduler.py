from datetime import timedelta

import pytest

from test_activity_control import PATH, SETTINGS, clock, mail
from test_faz3a_people import environment


def test_delayed_worker_reports_failure_and_retries_without_duplicate(environment, clock, mail):
    from activity_control import run_due_checks

    client, db, _, owner, _ = environment
    assert client.put(PATH, json=SETTINGS).status_code == 200
    assert run_due_checks() == 0
    assert not mail.called
    clock[0] += timedelta(days=9)
    mail.side_effect = RuntimeError("synthetic provider failure")
    assert run_due_checks() == 1

    def event():
        return db.fetch_one("SELECT id, phase, reminder_sent_at, wait_until FROM activity_event WHERE owner_id=%s",
                            (owner,))

    pending = event()
    assert pending["phase"] == "waiting"
    assert pending["reminder_sent_at"] is None and pending["wait_until"] is None
    mail.side_effect = None
    assert run_due_checks() == 0
    sent = event()
    assert sent["id"] == pending["id"]
    assert sent["reminder_sent_at"] == clock[0]
    assert sent["wait_until"] == clock[0] + timedelta(days=1)
    assert run_due_checks() == 0
    assert mail.call_count == 2


@pytest.mark.parametrize("failure_count, status", [(0, 0), (1, 1)])
def test_cli_exit_status(monkeypatch, failure_count, status):
    import logging
    import run_activity_scheduler

    monkeypatch.setattr(logging, "disable", lambda _: None)
    monkeypatch.setattr(run_activity_scheduler, "run", lambda: failure_count)
    assert run_activity_scheduler.main() == status


def test_cli_rejects_unapproved_target_before_connecting(monkeypatch):
    from run_activity_scheduler import guarded_connection

    monkeypatch.setenv("SCHEDULER_EXPECTED_HOST", "ep-expected.example.neon.tech")
    monkeypatch.setenv("SCHEDULER_EXPECTED_DATABASE", "test_db")
    monkeypatch.setenv("SCHEDULER_EXPECTED_ROLE", "scheduler_test")
    dsn = ("postgresql://scheduler_test:synthetic@ep-expected.example.neon.tech/test_db"
           "?sslmode=verify-full&channel_binding=require")
    monkeypatch.setenv("SCHEDULER_DATABASE_URL", dsn)
    guarded_connection()
    for modified in (
        dsn.replace("ep-expected", "ep-other"),
        dsn.replace("verify-full", "require"),
        dsn.replace("scheduler_test", "neondb_owner"),
        dsn + "&hostaddr=127.0.0.1",
    ):
        monkeypatch.setenv("SCHEDULER_DATABASE_URL", modified)
        with pytest.raises(ValueError):
            guarded_connection()
