import asyncio
import io

import openpyxl

from app import ti_whitelist


def _login(client, username="admin", password="test-password"):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def test_add_entries_parses_ips_and_subnets(mock_db):
    result = asyncio.run(ti_whitelist.add_entries(["203.0.113.4", "198.51.100.0/24"], "admin"))
    assert result["skipped"] == 0
    assert {d["value"] for d in result["added"]} == {"203.0.113.4", "198.51.100.0/24"}


def test_add_entries_skips_unparseable_lines_and_blanks(mock_db):
    result = asyncio.run(ti_whitelist.add_entries(["not-an-ip", "", "   ", "203.0.113.4"], "admin"))
    assert result["skipped"] == 1
    assert [d["value"] for d in result["added"]] == ["203.0.113.4"]


def test_add_entries_tolerates_csv_style_lines(mock_db):
    """A pasted CSV export often has a trailing note column or a header row — both should be
    handled without the caller pre-cleaning the paste."""
    result = asyncio.run(ti_whitelist.add_entries(["IP Address,Note", "203.0.113.4,known vendor"], "admin"))
    assert result["skipped"] == 1  # the header row
    assert [d["value"] for d in result["added"]] == ["203.0.113.4"]


def test_add_entries_deduplicates_against_existing(mock_db):
    asyncio.run(ti_whitelist.add_entries(["203.0.113.4"], "admin"))
    result = asyncio.run(ti_whitelist.add_entries(["203.0.113.4", "198.51.100.9"], "admin"))
    assert [d["value"] for d in result["added"]] == ["198.51.100.9"]


def test_is_whitelisted_matches_exact_ip(mock_db):
    asyncio.run(ti_whitelist.add_entries(["203.0.113.4"], "admin"))
    assert asyncio.run(ti_whitelist.is_whitelisted("203.0.113.4")) is True
    assert asyncio.run(ti_whitelist.is_whitelisted("203.0.113.5")) is False


def test_is_whitelisted_matches_subnet(mock_db):
    asyncio.run(ti_whitelist.add_entries(["198.51.100.0/24"], "admin"))
    assert asyncio.run(ti_whitelist.is_whitelisted("198.51.100.42")) is True
    assert asyncio.run(ti_whitelist.is_whitelisted("198.51.101.1")) is False


def test_is_whitelisted_rejects_non_ip_input(mock_db):
    assert asyncio.run(ti_whitelist.is_whitelisted("example.com")) is False


# ---- parse_file_values ----

def test_parse_file_values_reads_csv_bytes():
    raw = b"IP Address,Note\n203.0.113.4,known vendor\n198.51.100.0/24,\n"
    assert ti_whitelist.parse_file_values("whitelist.csv", raw) == [
        "IP Address,Note", "203.0.113.4,known vendor", "198.51.100.0/24,",
    ]


def test_parse_file_values_reads_xlsx_first_column():
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["IP Address", "Note"])
    ws.append(["203.0.113.4", "known vendor"])
    ws.append(["198.51.100.0/24", None])
    buf = io.BytesIO()
    wb.save(buf)

    values = ti_whitelist.parse_file_values("whitelist.xlsx", buf.getvalue())
    assert values == ["IP Address", "203.0.113.4", "198.51.100.0/24"]


# ---- endpoints ----

def test_add_whitelist_endpoint_requires_admin(client, mock_db):
    from app.auth import hash_password
    asyncio.run(mock_db["users"].insert_one({
        "_id": "alice", "password_hash": hash_password("alice-pw"), "role": "analyst",
        "created_at": "2026-01-01T00:00:00+00:00",
    }))
    token = _login(client, "alice", "alice-pw")
    resp = client.post(
        "/api/threat-intel/whitelist", json={"text": "203.0.113.4"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


def test_add_and_list_and_delete_whitelist_endpoint(client, mock_db):
    headers = {"Authorization": f"Bearer {_login(client)}"}

    resp = client.post("/api/threat-intel/whitelist", json={"text": "203.0.113.4\n198.51.100.0/24"}, headers=headers)
    assert resp.status_code == 200
    assert len(resp.json()["added"]) == 2

    listed = client.get("/api/threat-intel/whitelist", headers=headers).json()
    assert {d["value"] for d in listed} == {"203.0.113.4", "198.51.100.0/24"}

    entry_id = listed[0]["_id"]
    resp = client.delete(f"/api/threat-intel/whitelist/{entry_id}", headers=headers)
    assert resp.status_code == 200
    assert len(client.get("/api/threat-intel/whitelist", headers=headers).json()) == 1


def test_upload_whitelist_endpoint_accepts_multiple_csvs_and_xlsx(client, mock_db):
    headers = {"Authorization": f"Bearer {_login(client)}"}

    wb = openpyxl.Workbook()
    wb.active.append(["203.0.113.4"])
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)

    resp = client.post(
        "/api/threat-intel/whitelist/upload",
        files=[
            ("files", ("a.csv", b"198.51.100.0/24\n", "text/csv")),
            ("files", ("b.csv", b"192.0.2.55\n", "text/csv")),
            ("files", ("c.xlsx", xlsx_buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")),
        ],
        headers=headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert {d["value"] for d in body["added"]} == {"198.51.100.0/24", "192.0.2.55", "203.0.113.4"}
    assert body["errors"] == []


def test_delete_missing_whitelist_entry_404s(client, mock_db):
    headers = {"Authorization": f"Bearer {_login(client)}"}
    resp = client.delete("/api/threat-intel/whitelist/does-not-exist", headers=headers)
    assert resp.status_code == 404
