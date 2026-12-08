import asyncio

from app import ti_whitelist


def test_seed_from_file_loads_entries_and_skips_comments(mock_db, tmp_path, monkeypatch):
    seed = tmp_path / "whitelist_seed.csv"
    seed.write_text("# comment\n203.0.113.4\n\n198.51.100.0/24\n")
    monkeypatch.setattr(ti_whitelist, "_SEED_FILE", str(seed))

    asyncio.run(ti_whitelist.seed_from_file())

    async def _values():
        return {doc["value"] async for doc in ti_whitelist.whitelist.find({}, {"value": 1})}

    assert asyncio.run(_values()) == {"203.0.113.4", "198.51.100.0/24"}


def test_seed_from_file_is_idempotent_across_restarts(mock_db, tmp_path, monkeypatch):
    seed = tmp_path / "whitelist_seed.csv"
    seed.write_text("203.0.113.4\n")
    monkeypatch.setattr(ti_whitelist, "_SEED_FILE", str(seed))

    asyncio.run(ti_whitelist.seed_from_file())
    asyncio.run(ti_whitelist.seed_from_file())  # simulates a second backend startup

    async def _docs():
        return [doc async for doc in ti_whitelist.whitelist.find({}, {"value": 1})]

    assert len(asyncio.run(_docs())) == 1


def test_seed_from_file_does_nothing_when_file_is_absent(mock_db, tmp_path, monkeypatch):
    monkeypatch.setattr(ti_whitelist, "_SEED_FILE", str(tmp_path / "missing.csv"))

    asyncio.run(ti_whitelist.seed_from_file())  # must not raise

    async def _docs():
        return [doc async for doc in ti_whitelist.whitelist.find({}, {"value": 1})]

    assert asyncio.run(_docs()) == []
