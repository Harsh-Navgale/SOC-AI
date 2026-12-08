"""Threat-intel whitelist — admin-maintained IPs/CIDR subnets (e.g. a known monitoring vendor
or VPN exit node an analyst has separately vetted) that should be skipped by threat_intel.py's
lookup_all(), same rationale as its private-IP skip but for public ranges an admin has decided
are safe, not just RFC1918.
"""
import io
import ipaddress
import logging
import os
import uuid
from datetime import datetime, timezone

import openpyxl

from app.db import db

logger = logging.getLogger("soc.ti_whitelist")

whitelist = db["threat_intel_whitelist"]

_SEED_FILE = os.path.join(os.path.dirname(__file__), "data", "whitelist_seed.csv")


def _parse_line(line: str) -> str | None:
    # Tolerates a pasted CSV export: takes the first comma/whitespace-separated token per line,
    # so a trailing note column or a header row doesn't need to be stripped out by hand first.
    token = line.strip().split(",")[0].split()[0] if line.strip() else ""
    if not token:
        return None
    try:
        ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None
    return token


def parse_file_values(filename: str, raw: bytes) -> list[str]:
    """Returns raw line/cell values for add_entries() to parse — same per-line tolerance
    (first comma/whitespace token, skip what doesn't look like an IP/subnet) applies
    downstream regardless of whether the source was a CSV or an XLSX."""
    if filename.lower().endswith(".xlsx"):
        wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        values = []
        for row in wb.active.iter_rows(values_only=True):
            if row and row[0] is not None:
                values.append(str(row[0]))
        return values
    # .csv/.txt: utf-8-sig strips a BOM some CSV exporters (Excel, PowerShell) prepend, which
    # otherwise glues onto the first line and breaks parsing it as an IP (same handling as
    # s3_inventory.py's _parse_body).
    return raw.decode("utf-8-sig", errors="replace").splitlines()


async def add_entries(lines: list[str], created_by: str) -> dict:
    existing = {doc["value"] async for doc in whitelist.find({}, {"value": 1})}
    docs = []
    skipped = 0
    for line in lines:
        entry = _parse_line(line)
        if entry is None:
            skipped += (1 if line.strip() else 0)
            continue
        if entry in existing:
            continue
        existing.add(entry)
        docs.append({
            "_id": str(uuid.uuid4()),
            "value": entry,
            "created_by": created_by,
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
    if docs:
        await whitelist.insert_many(docs)
    return {"added": docs, "skipped": skipped}


async def seed_from_file() -> None:
    """Merges backend/app/data/whitelist_seed.csv into the DB on startup — a repo-committed
    list an admin can edit and redeploy, on top of (not instead of) UI-managed entries.
    add_entries() already dedups against what's in the DB, so this is safe to run every
    startup without ever re-adding or duplicating anything."""
    if not os.path.exists(_SEED_FILE):
        return
    with open(_SEED_FILE, "rb") as f:
        lines = parse_file_values(_SEED_FILE, f.read())
    result = await add_entries(lines, created_by="seed-file")
    if result["added"]:
        logger.info("Loaded %d new whitelist entries from %s", len(result["added"]), _SEED_FILE)


async def is_whitelisted(indicator: str) -> bool:
    try:
        addr = ipaddress.ip_address(indicator.strip())
    except ValueError:
        return False
    async for doc in whitelist.find({}, {"value": 1}):
        try:
            if addr in ipaddress.ip_network(doc["value"], strict=False):
                return True
        except ValueError:
            continue
    return False
