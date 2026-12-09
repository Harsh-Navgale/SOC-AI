"""Persisted pause switch for the case-correlation stage of the pipeline (raw alert -> case
-> AI investigation -> incident). Unlike the AI-investigation pause (an in-memory flag on the
backend, fine since only the backend's own scheduler reads it) and the alert-ingestion pause
(same — it only gates the backend's own Wazuh-polling job), the correlator is a separate
container/process with no shared memory with the backend, so its pause has to live somewhere
both sides can see it. Mongo is that shared place.
"""
from datetime import datetime, timezone

from app.db import broken_ai_models, system_settings

_STAGE_ID = "case_correlation"


async def is_correlation_paused() -> bool:
    doc = await system_settings.find_one({"_id": _STAGE_ID})
    return bool(doc and doc.get("paused"))


async def set_correlation_paused(paused: bool) -> None:
    await system_settings.update_one({"_id": _STAGE_ID}, {"$set": {"paused": paused}}, upsert=True)


# The admin-configured default AI model (a Bedrock model id, conventionally prefixed
# "bedrock:" — see rag.py's _generate()) that every background job uses when nobody's present
# to pick one per call. Same shared-Mongo reasoning as the pause switch above, even though this
# isn't a pause: it's read by rag.py, which the backend and any future additional backend
# instance would both need to see consistently.
_DEFAULT_MODEL_ID = "default_ai_model"


async def get_default_ai_model() -> str | None:
    doc = await system_settings.find_one({"_id": _DEFAULT_MODEL_ID})
    return doc.get("model_id") if doc else None


async def set_default_ai_model(model_id: str) -> None:
    await system_settings.update_one({"_id": _DEFAULT_MODEL_ID}, {"$set": {"model_id": model_id}}, upsert=True)


# The admin-configured second choice _generate() crosses over to when the default model is
# unavailable outright (Bedrock not connected/credentials expired, or that specific
# model/region having an outage) — not when the model itself just produces a bad answer.
# Explicit and admin-set, same as DEFAULT_BEDROCK_CHAT_MODEL, rather than auto-picked: picking
# an unvetted model automatically on failure would risk silently invoking one with real,
# unexpected per-token cost.
_FALLBACK_MODEL_ID = "fallback_ai_model"


async def get_fallback_ai_model() -> str | None:
    doc = await system_settings.find_one({"_id": _FALLBACK_MODEL_ID})
    return doc.get("model_id") if doc else None


async def set_fallback_ai_model(model_id: str) -> None:
    await system_settings.update_one({"_id": _FALLBACK_MODEL_ID}, {"$set": {"model_id": model_id}}, upsert=True)


# Same idea, for embeddings (RAG retrieval into ChromaDB) — a Bedrock model id, conventionally
# "bedrock:"-prefixed, same convention as the chat-model setting above. Unlike the
# chat model, this one isn't safe to change casually once org_knowledge holds real vectors —
# see bedrock_client.py's embed() docstring — but nothing here enforces that; it's on whoever
# changes this setting to know the collection is empty first, or to accept re-embedding it.
_DEFAULT_EMBEDDING_MODEL_ID = "default_embedding_model"


async def get_default_embedding_model() -> str | None:
    doc = await system_settings.find_one({"_id": _DEFAULT_EMBEDDING_MODEL_ID})
    return doc.get("model_id") if doc else None


async def set_default_embedding_model(model_id: str) -> None:
    await system_settings.update_one({"_id": _DEFAULT_EMBEDDING_MODEL_ID}, {"$set": {"model_id": model_id}}, upsert=True)


# Routes investigate_incident() (rag.py) through app/investigation_pipeline.py's staged
# rule-health + verdict agents instead of its own single prompt. Off by default — it roughly
# doubles AI-generation cost/latency per incident (two model calls instead of one), so an admin
# opts in deliberately rather than it silently changing behavior (and cost) on upgrade.
_MULTI_AGENT_INVESTIGATION_ID = "multi_agent_investigation"


async def is_multi_agent_investigation_enabled() -> bool:
    doc = await system_settings.find_one({"_id": _MULTI_AGENT_INVESTIGATION_ID})
    return bool(doc and doc.get("enabled"))


async def set_multi_agent_investigation_enabled(enabled: bool) -> None:
    await system_settings.update_one({"_id": _MULTI_AGENT_INVESTIGATION_ID}, {"$set": {"enabled": enabled}}, upsert=True)


# Monthly ceiling (USD) on AI-generation spend (ai_usage.month_to_date_cost()), checked by
# scheduler.py's auto_investigate_cases before each tick. None means no cap — the default,
# since this is an opt-in safety valve, not a default-on restriction nobody asked for.
_MONTHLY_BUDGET_CAP_ID = "monthly_budget_cap_usd"


async def get_monthly_budget_cap() -> float | None:
    doc = await system_settings.find_one({"_id": _MONTHLY_BUDGET_CAP_ID})
    return doc.get("amount") if doc else None


async def set_monthly_budget_cap(amount: float | None) -> None:
    await system_settings.update_one({"_id": _MONTHLY_BUDGET_CAP_ID}, {"$set": {"amount": amount}}, upsert=True)


# How many auto-investigations scheduler.py's auto_investigate_cases runs concurrently per
# tick. Defaults to 1 — today's exact serial behavior — since going higher trades faster
# backlog drain for more simultaneous Bedrock calls (higher burst cost, more risk of hitting
# an account rate limit); this is an opt-in speed-up, not a default-on change.
_AUTO_INVESTIGATE_CONCURRENCY_ID = "auto_investigate_concurrency"


async def get_auto_investigate_concurrency() -> int:
    doc = await system_settings.find_one({"_id": _AUTO_INVESTIGATE_CONCURRENCY_ID})
    return doc.get("value", 1) if doc else 1


async def set_auto_investigate_concurrency(value: int) -> None:
    await system_settings.update_one({"_id": _AUTO_INVESTIGATE_CONCURRENCY_ID}, {"$set": {"value": value}}, upsert=True)


# The model investigate_incident() routes a mechanically-simple case to instead of the admin
# default (rag.py: a vulnerability/CVE-match alert, or one with a close confirmed-disposition
# precedent for its rule) — None means no routing, every case uses the default model, same as
# before this existed.
_CHEAP_AI_MODEL_ID = "cheap_ai_model"


async def get_cheap_ai_model() -> str | None:
    doc = await system_settings.find_one({"_id": _CHEAP_AI_MODEL_ID})
    return doc.get("model_id") if doc else None


async def set_cheap_ai_model(model_id: str | None) -> None:
    await system_settings.update_one({"_id": _CHEAP_AI_MODEL_ID}, {"$set": {"model_id": model_id}}, upsert=True)


# Routes investigate_incident()'s single-prompt path (rag.py) through Bedrock's schema-constrained
# tool-use instead of freeform-text + regex parsing, when the resolved model is Claude-on-Bedrock.
# Off by default — this touches the already-tested core investigation prompt, so an admin opts in
# deliberately and is expected to validate with the eval harness before relying on it.
_STRUCTURED_OUTPUT_ID = "structured_output"


async def is_structured_output_enabled() -> bool:
    doc = await system_settings.find_one({"_id": _STRUCTURED_OUTPUT_ID})
    return bool(doc and doc.get("enabled"))


async def set_structured_output_enabled(enabled: bool) -> None:
    await system_settings.update_one({"_id": _STRUCTURED_OUTPUT_ID}, {"$set": {"enabled": enabled}}, upsert=True)


# Bedrock's list_foundation_models() (bedrock_client.list_models()) returns every model AWS
# lists for this account/region, including ones that list fine but fail on actual invoke (seen
# live: catalog entries _generate() always has to cross over from). Rather than guessing from
# the model id which ones are real, this records a model the first time it actually fails an
# invoke, so the picker (GET /api/ai/models) can stop offering it. A single failure is enough to
# record it — the same broad, one-shot-per-outage treatment _generate() already gives any
# primary-model failure (see _fallback_notified) — so a model wrongly flagged from a transient
# error needs an admin to clear it (clear_broken_ai_models()). One document per model id in its
# own collection (app.db.broken_ai_models), not a dict nested inside a system_settings doc —
# every real Bedrock model id contains a dot (e.g. "anthropic.claude-..."), which Mongo's $set
# would otherwise interpret as a nested-field path instead of a literal key.


async def get_broken_ai_models() -> dict[str, dict]:
    return {doc["_id"]: doc async for doc in broken_ai_models.find({})}


async def mark_ai_model_broken(model_id: str, error: str) -> None:
    await broken_ai_models.update_one(
        {"_id": model_id},
        {"$set": {"error": error[:300], "failed_at": datetime.now(timezone.utc).isoformat()}},
        upsert=True,
    )


async def clear_broken_ai_models() -> None:
    await broken_ai_models.delete_many({})


# Admin-maintained, on top of broken_ai_models above: that one only hides a model after it's
# actually failed once; this lets an admin pre-emptively hide whole families by name (e.g. "gpt",
# "kimi") they already know they don't want offered, without waiting for a failed call. Matched
# case-insensitively against both the model's label and its id in GET /api/ai/models. A plain
# list value, not a dict keyed by the keyword — no dotted-key pitfall here since keywords aren't
# used as Mongo field paths.
_EXCLUDED_MODEL_KEYWORDS_ID = "excluded_model_keywords"


async def get_excluded_model_keywords() -> list[str]:
    doc = await system_settings.find_one({"_id": _EXCLUDED_MODEL_KEYWORDS_ID})
    return doc.get("keywords", []) if doc else []


async def set_excluded_model_keywords(keywords: list[str]) -> None:
    cleaned = sorted({kw.strip() for kw in keywords if kw.strip()})
    await system_settings.update_one(
        {"_id": _EXCLUDED_MODEL_KEYWORDS_ID}, {"$set": {"keywords": cleaned}}, upsert=True
    )
