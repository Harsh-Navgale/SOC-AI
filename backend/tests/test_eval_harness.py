import asyncio

from mongomock_motor import AsyncMongoMockClient

from app import eval_harness


def _db(monkeypatch):
    mock_client = AsyncMongoMockClient()
    db = mock_client["soc_ai_eval_harness_test"]
    monkeypatch.setattr(eval_harness, "incidents", db["incidents"])
    monkeypatch.setattr(eval_harness, "eval_reports", db["eval_reports"])
    monkeypatch.setattr(eval_harness, "eval_history", db["eval_history"])

    # Real notifications.create()/ws_manager.broadcast() would hit the actual Mongo/websocket
    # this test container is connected to — no-op by default; the regression test below
    # overrides this explicitly to verify the notification itself.
    async def fake_notify(*args, **kwargs):
        return None

    monkeypatch.setattr(eval_harness.notifications, "create", fake_notify)
    monkeypatch.setattr(eval_harness.ws_manager, "broadcast", fake_notify)
    return db


def _closed_incident(incident_id, disposition, **overrides):
    doc = {
        "_id": incident_id, "source_ip": "1.2.3.4", "rule_description": "test rule",
        "alert_count": 1, "max_level": 5, "mitre_tactics": [],
        "case_status": "closed", "disposition": disposition,
    }
    doc.update(overrides)
    return doc


def test_run_eval_excludes_the_incidents_own_precedent(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    captured = {}

    async def fake_investigate(incident, **kwargs):
        captured["exclude_precedent_source"] = kwargs.get("exclude_precedent_source")
        return {"verdict": "false_positive"}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)

    asyncio.run(eval_harness.run_eval(1))

    assert captured["exclude_precedent_source"] == "case-case-1"


def test_run_eval_only_samples_closed_incidents_with_a_disposition(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    asyncio.run(db["incidents"].insert_one({**_closed_incident("case-2", "false_positive"), "case_status": "open"}))
    asyncio.run(db["incidents"].insert_one({
        "_id": "case-3", "source_ip": "1.2.3.4", "rule_description": "x", "alert_count": 1,
        "max_level": 5, "mitre_tactics": [], "case_status": "closed",  # no disposition at all
    }))
    called_ids = []

    async def fake_investigate(incident, **kwargs):
        called_ids.append(incident["_id"])
        return {"verdict": "false_positive"}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)

    asyncio.run(eval_harness.run_eval(10))

    assert called_ids == ["case-1"]


def test_run_eval_builds_the_confusion_matrix_and_agreement_rate(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-2", "true_positive")))

    verdicts = {"case-1": "false_positive", "case-2": "benign_positive"}  # one agrees, one doesn't

    async def fake_investigate(incident, **kwargs):
        return {"verdict": verdicts[incident["_id"]]}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)

    asyncio.run(eval_harness.run_eval(2))

    report = asyncio.run(eval_harness.get_latest_report())
    assert report["status"] == "done"
    assert report["sample_size_scored"] == 2
    assert report["agreement_rate"] == 0.5
    assert report["confusion_matrix"]["false_positive"]["false_positive"] == 1
    assert report["confusion_matrix"]["true_positive"]["benign_positive"] == 1


def test_run_eval_counts_a_failed_investigation_as_an_error_not_a_crash(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-2", "true_positive")))

    async def fake_investigate(incident, **kwargs):
        if incident["_id"] == "case-1":
            raise RuntimeError("AI unavailable")
        return {"verdict": "true_positive"}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)

    asyncio.run(eval_harness.run_eval(2))

    report = asyncio.run(eval_harness.get_latest_report())
    assert report["status"] == "done"
    assert report["errors"] == 1
    assert report["sample_size_scored"] == 1
    assert report["agreement_rate"] == 1.0


def test_run_eval_treats_an_unparsed_verdict_as_disagreement_not_a_crash(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))

    async def fake_investigate(incident, **kwargs):
        return {"verdict": None}  # the model didn't follow the format

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)

    asyncio.run(eval_harness.run_eval(1))

    report = asyncio.run(eval_harness.get_latest_report())
    assert report["agreement_rate"] == 0.0
    assert report["confusion_matrix"]["false_positive"]["unparsed"] == 1


def test_get_latest_report_returns_none_when_no_run_has_ever_happened(monkeypatch):
    _db(monkeypatch)
    assert asyncio.run(eval_harness.get_latest_report()) is None


def _run_full_agreement(monkeypatch, sample_size):
    # sample_size equal to the exact current collection size, same precedent as
    # test_run_eval_builds_the_confusion_matrix_and_agreement_rate above — mongomock's $sample
    # returns every matching doc exactly once when size >= the matching collection size, so this
    # is deterministic rather than a random subset.
    async def fake_investigate(incident, **kwargs):
        return {"verdict": incident["disposition"]}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate)
    asyncio.run(eval_harness.run_eval(sample_size))


def test_run_eval_records_each_run_in_history(monkeypatch):
    db = _db(monkeypatch)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    _run_full_agreement(monkeypatch, 1)
    asyncio.run(db["incidents"].insert_one(_closed_incident("case-2", "true_positive")))
    _run_full_agreement(monkeypatch, 2)

    history = asyncio.run(eval_harness.get_history())

    assert len(history) == 2
    assert all(run["agreement_rate"] == 1.0 for run in history)


def test_run_eval_fires_a_notification_when_agreement_rate_drops_sharply(monkeypatch):
    db = _db(monkeypatch)
    notified = {}

    async def fake_notify(message, type_, user=None):
        notified["message"] = message
        notified["type"] = type_

    monkeypatch.setattr(eval_harness.notifications, "create", fake_notify)

    asyncio.run(db["incidents"].insert_one(_closed_incident("case-1", "false_positive")))
    _run_full_agreement(monkeypatch, 1)  # first run: 100% agreement

    asyncio.run(db["incidents"].insert_one(_closed_incident("case-2", "true_positive")))

    async def fake_investigate_all_wrong(incident, **kwargs):
        return {"verdict": "needs_review"}  # wrong for every incident

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate_all_wrong)
    asyncio.run(eval_harness.run_eval(2))  # second run: 0% agreement — a sharp drop

    assert notified["type"] == "eval_regression"
    assert "100%" in notified["message"]
    assert "0%" in notified["message"]


def test_run_eval_does_not_notify_on_normal_run_to_run_variance(monkeypatch):
    db = _db(monkeypatch)
    notified = {}

    async def fake_notify(message, type_, user=None):
        notified["called"] = True

    monkeypatch.setattr(eval_harness.notifications, "create", fake_notify)

    # Seed a prior run directly rather than re-running eval twice — avoids $sample drawing from
    # a growing, shared incidents collection across runs, which would make the rate itself random.
    asyncio.run(db["eval_history"].insert_one({
        "_id": "seed", "agreement_rate": 1.0, "sample_size_requested": 10,
        "sample_size_scored": 10, "finished_at": "2026-01-01T00:00:00+00:00",
    }))

    for i in range(1, 11):
        asyncio.run(db["incidents"].insert_one(_closed_incident(f"case-{i}", "false_positive")))

    async def fake_investigate_one_wrong(incident, **kwargs):
        # 9/10 agree — exactly a 10-point dip from the seeded 100% baseline, not over threshold.
        return {"verdict": "false_positive" if incident["_id"] != "case-1" else "true_positive"}

    monkeypatch.setattr(eval_harness, "investigate_incident", fake_investigate_one_wrong)
    asyncio.run(eval_harness.run_eval(10))

    assert "called" not in notified


def test_get_history_caps_at_the_configured_limit(monkeypatch):
    db = _db(monkeypatch)
    monkeypatch.setattr(eval_harness, "_HISTORY_KEEP", 2)
    for i in range(1, 4):
        asyncio.run(db["incidents"].insert_one(_closed_incident(f"case-{i}", "false_positive")))
        _run_full_agreement(monkeypatch, 1)

    assert len(asyncio.run(eval_harness.get_history())) == 2
