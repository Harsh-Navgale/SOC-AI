"""Measures whether the AI's own verdicts actually agree with human-confirmed dispositions —
distinct from every existing test in this codebase, which mocks the LLM and only checks that a
response *parses*, never whether it's *right*. Re-runs investigate_incident() against a random
sample of already-closed incidents (which still carry their saved threat_intel/asset/risk/
unique_values/org_context from when they were first investigated) and compares the fresh verdict
to the incident's recorded disposition.

Runs as a detached background task (see main.py's /api/eval/run), same asyncio.create_task
pattern as main.py's _run_large_alert_import — a sample of real AI calls takes real time and
burns real Bedrock budget, so it must never block the request that starts it.

Critical correctness requirement: a closed incident's own confirmed disposition is embedded into
ChromaDB at close time (rag.py's embed_case_resolution) and would otherwise be the single closest
precedent match when re-investigating that same incident — handed back to it as "evidence" about
itself. exclude_precedent_source (rag.py's investigate_incident()/_retrieve_context()) strips
exactly that one document out of retrieval for every eval call below.
"""
import logging
import uuid
from datetime import datetime, timezone

from app.db import db, incidents
from app.rag import investigate_incident
from app.risk_score import compute_risk_score
from app import notifications, ws_manager

logger = logging.getLogger("soc.eval_harness")

eval_reports = db["eval_reports"]
_REPORT_ID = "latest"

# Separate from eval_reports (which only ever holds the one "latest" doc) — this is what makes
# the harness a regression gate instead of a one-off snapshot: each run's agreement_rate is kept
# so the next run can be compared against it, not just read in isolation.
eval_history = db["eval_history"]
_HISTORY_KEEP = 50
# A drop of more than this many percentage points vs. the previous run's agreement_rate is
# treated as a real regression worth paging an admin about, not normal sampling noise (each run
# is a different random sample of closed incidents, so some run-to-run variance is expected).
_REGRESSION_THRESHOLD = 0.10

DISPOSITIONS = ("true_positive", "false_positive", "benign_positive")
# "needs_review" is a valid AI verdict but never a valid disposition (schemas.CloseIncidentRequest
# excludes it) — a fresh verdict landing there is scored as disagreement, not matched to any row.
_MATRIX_COLUMNS = DISPOSITIONS + ("needs_review", "unparsed")


async def get_latest_report() -> dict | None:
    return await eval_reports.find_one({"_id": _REPORT_ID})


async def get_history(limit: int = _HISTORY_KEEP) -> list[dict]:
    cursor = eval_history.find({}, {"_id": 0}).sort("finished_at", -1).limit(limit)
    return [doc async for doc in cursor]


async def _record_history_and_check_regression(report: dict) -> None:
    """Appends this run to eval_history and compares it against the immediately preceding run
    — the one real behavior a bare "latest report" snapshot can't provide. A None agreement_rate
    (every sampled case errored) can't be compared, so it's skipped rather than treated as 0."""
    previous = await eval_history.find_one({}, sort=[("finished_at", -1)])

    await eval_history.insert_one({
        "_id": str(uuid.uuid4()),
        "sample_size_requested": report["sample_size_requested"],
        "sample_size_scored": report["sample_size_scored"],
        "agreement_rate": report["agreement_rate"],
        "finished_at": report["finished_at"],
    })

    stale_ids = [doc["_id"] async for doc in eval_history.find({}, {"_id": 1}).sort("finished_at", -1).skip(_HISTORY_KEEP)]
    if stale_ids:
        await eval_history.delete_many({"_id": {"$in": stale_ids}})

    if previous and previous.get("agreement_rate") is not None and report["agreement_rate"] is not None:
        drop = previous["agreement_rate"] - report["agreement_rate"]
        if drop > _REGRESSION_THRESHOLD:
            await notifications.create(
                f"AI accuracy eval dropped from {previous['agreement_rate']:.0%} to "
                f"{report['agreement_rate']:.0%} agreement with confirmed dispositions "
                "(previous run vs. this one) — review recent prompt/RAG/model changes.",
                "eval_regression", user=None,
            )
            await ws_manager.broadcast({"type": "notifications_changed"})


async def run_eval(sample_size: int) -> None:
    """The actual sampling + scoring loop. Call via asyncio.create_task from a request handler,
    not directly — this makes real, billed AI calls and can run for a while."""
    started_at = datetime.now(timezone.utc).isoformat()
    await eval_reports.update_one(
        {"_id": _REPORT_ID},
        {"$set": {"status": "running", "sample_size_requested": sample_size, "started_at": started_at}},
        upsert=True,
    )

    try:
        pipeline = [
            {"$match": {"case_status": "closed", "disposition": {"$in": list(DISPOSITIONS)}}},
            {"$sample": {"size": sample_size}},
        ]
        sample = [doc async for doc in incidents.aggregate(pipeline)]

        matrix = {d: {c: 0 for c in _MATRIX_COLUMNS} for d in DISPOSITIONS}
        agreements = 0
        errors = 0

        for case in sample:
            disposition = case["disposition"]
            try:
                report = await investigate_incident(
                    case,
                    threat_intel=case.get("threat_intel"),
                    asset=case.get("asset"),
                    risk=compute_risk_score(case),
                    unique_values=case.get("unique_values"),
                    org_context=case.get("org_context"),
                    exclude_precedent_source=f"case-{case['_id']}",
                )
            except Exception:
                logger.exception("Eval run: investigation failed for incident %s; counted as an error", case["_id"])
                errors += 1
                continue

            verdict = report.get("verdict") or "unparsed"
            if verdict not in _MATRIX_COLUMNS:
                verdict = "unparsed"
            matrix[disposition][verdict] += 1
            if verdict == disposition:
                agreements += 1

        scored = len(sample) - errors
        finished_report = {
            "status": "done",
            "sample_size_requested": sample_size,
            "sample_size_scored": scored,
            "errors": errors,
            "agreement_rate": round(agreements / scored, 4) if scored else None,
            "confusion_matrix": matrix,
            "started_at": started_at,
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }
        await eval_reports.update_one({"_id": _REPORT_ID}, {"$set": finished_report})
        await _record_history_and_check_regression(finished_report)
    except Exception as exc:
        logger.exception("Eval run failed")
        await eval_reports.update_one(
            {"_id": _REPORT_ID},
            {"$set": {"status": "error", "error": str(exc), "finished_at": datetime.now(timezone.utc).isoformat()}},
        )
