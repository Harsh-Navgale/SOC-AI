import asyncio
from unittest.mock import MagicMock

from app.main import _chunk_text, _extract_hostnames, _extract_ips_and_cidrs, _structured_facts_for_text


def _login(client, username="admin", password="test-password"):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def test_delete_knowledge_doc_accepts_a_filename_containing_slashes(client, mock_db, monkeypatch):
    # Regression test: filenames here are full ingest paths like
    # "/data/org_docs/sample-playbook.md", not bare names. A "/api/knowledge/{filename:path}"
    # route looked right in TestClient (in-process, raw slash) but broke for real browsers:
    # encodeURIComponent escapes the leading "/" to %2F, and something between the browser
    # and the ASGI app (nginx, or ASGI path decoding) dropped it before the handler ever saw
    # it, so every real delete 404'd. A query param sidesteps path-slash decoding entirely.
    fake_collection = MagicMock()
    fake_collection.get.return_value = {"ids": ["chunk-1"]}
    monkeypatch.setattr("app.main.collection", fake_collection)

    token = _login(client)
    filename = "/data/org_docs/sample-playbook.md"
    resp = client.delete(f"/api/knowledge?filename={filename}", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    assert resp.json() == {"deleted_chunks": 1}
    fake_collection.delete.assert_called_once_with(where={"source": filename})


async def _fake_embed_text(_text):
    return [0.1, 0.2, 0.3]


def test_upload_knowledge_docs_ingests_txt_and_md_and_rejects_other_extensions(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    resp = client.post(
        "/api/knowledge/upload",
        headers={"Authorization": f"Bearer {token}"},
        files=[
            ("files", ("notes.md", b"# Title\nSome content here.", "text/markdown")),
            ("files", ("bad.pdf", b"%PDF-1.4", "application/pdf")),
        ],
    )

    assert resp.status_code == 200
    results = resp.json()["results"]
    assert results[0] == {"filename": "notes.md", "ingested_chunks": 1}
    assert results[1] == {"filename": "bad.pdf", "error": "Only .txt, .md, and .csv files are supported"}
    fake_collection.upsert.assert_called_once()


def test_upload_knowledge_docs_converts_csv_rows_to_one_labeled_paragraph_each(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    csv_bytes = b"ip,client\n203.0.113.4,Acme Corp\n198.51.100.9,Example Ltd\n"
    resp = client.post(
        "/api/knowledge/upload",
        headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("assets.csv", csv_bytes, "text/csv"))],
    )

    assert resp.status_code == 200
    assert resp.json()["results"] == [{"filename": "assets.csv", "ingested_chunks": 1}]
    document = fake_collection.upsert.call_args.kwargs["documents"][0]
    assert "ip: 203.0.113.4 | client: Acme Corp" in document
    assert "ip: 198.51.100.9 | client: Example Ltd" in document


def test_upload_knowledge_docs_csv_drops_placeholder_labels_for_blank_header_columns(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    # A real-world sparse export: only the "client" header is named, the rest are blank —
    # parse_csv_rows names those "", "_1", "_2" rather than losing the data outright.
    csv_bytes = b",client,,\n203.0.113.4,Acme Corp,210.0.0.1,Pune Office\n"
    resp = client.post(
        "/api/knowledge/upload",
        headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("sparse.csv", csv_bytes, "text/csv"))],
    )

    assert resp.status_code == 200
    document = fake_collection.upsert.call_args.kwargs["documents"][0]
    assert document == "203.0.113.4 | client: Acme Corp | 210.0.0.1 | Pune Office"


def test_chunk_text_merges_short_paragraphs_without_splitting_one_mid_sentence():
    text = "First paragraph, kept whole.\n\nSecond short paragraph, also kept whole."

    chunks = _chunk_text(text, chunk_size=800, overlap=150)

    assert chunks == [text]  # both paragraphs fit in one chunk together, neither is cut


def test_chunk_text_carries_the_section_label_into_every_slice_of_an_oversized_list():
    # Regression test: a client's full IP/CIDR whitelist is one long paragraph (one entry per
    # line) under a label like "Pune Office:". The old flat 800-char slicer only kept that
    # label in the first chunk — every later chunk of the same list was retrieved as a bare,
    # unattributed dump of ranges, which is exactly what broke an analyst's lookup in Ask AI.
    label = "Pune Office:"
    entries = "\n".join(f"10.{i}.0.0/24" for i in range(200))  # long enough to force 2+ slices
    text = f"{label}\n{entries}"

    chunks = _chunk_text(text, chunk_size=800, overlap=150)

    assert len(chunks) >= 2
    assert chunks[0].startswith(label)
    for chunk in chunks[1:]:
        assert chunk.startswith(label)


def test_ingest_chunks_overlap_so_boundary_text_isnt_split_across_both(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    # One long paragraph (no blank lines), distinct position-identifiable characters so the
    # overlap assertion below can't pass by coincidence.
    text = "".join(chr(ord("a") + (i % 26)) for i in range(900))
    resp = client.post("/api/ingest", json={"filename": "big.md", "text": text}, headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    assert resp.json() == {"ingested_chunks": 2}
    documents = [call.kwargs["documents"][0] for call in fake_collection.upsert.call_args_list]
    assert documents[0] == text[:800]
    # chunk1 covers text[650:900] (step=800-150), so the shared 150-char overlap with chunk0's
    # tail sits at chunk1's start, not its end.
    assert documents[1][:150] == text[650:800]


def test_extract_ips_and_cidrs_finds_a_bare_ip_inside_surrounding_text():
    assert _extract_ips_and_cidrs("114.143.247.102 ( Pune Office )") == [("114.143.247.102", False)]


def test_extract_ips_and_cidrs_finds_a_cidr():
    assert _extract_ips_and_cidrs("allowed range: 163.116.199.0/24") == [("163.116.199.0/24", True)]


def test_extract_ips_and_cidrs_rejects_out_of_range_octets():
    # Shaped like an IP but not a valid one — must not slip through as a false positive.
    assert _extract_ips_and_cidrs("version 999.999.999.999 build") == []


def test_structured_facts_for_text_extracts_one_fact_per_distinct_ip():
    raw = "ip,office\n114.143.247.102,Pune Office\n103.231.42.170,Mumbai Region\n"

    facts = _structured_facts_for_text("clients.csv", raw)

    keys = {f["key"] for f in facts}
    assert keys == {"114.143.247.102", "103.231.42.170"}
    assert all(f["source"] == "clients.csv" and not f["is_cidr"] for f in facts)
    pune_fact = next(f for f in facts if f["key"] == "114.143.247.102")
    assert "Pune Office" in pune_fact["row_text"]


def test_structured_facts_for_text_returns_nothing_for_a_line_with_no_ip():
    assert _structured_facts_for_text("notes.csv", "note\njust some text, no addresses here\n") == []


def test_extract_hostnames_finds_serviceurl_in_hostnames_case_insensitively():
    assert _extract_hostnames("hits on HTTPS://7104365897053.ServiceURL.in/ today") == [
        "7104365897053.serviceurl.in"
    ]


def test_structured_facts_for_text_extracts_hostname_facts_from_an_endpoint_table():
    # The real-world gap this closes: *.serviceurl.in hostnames in the Lentra endpoint docs
    # were never structured facts, only IP/CIDR was — so a hostname lookup fell back entirely
    # on fragile vector retrieval of a dense multi-client table.
    md = "| IndusInd | 7104365890046.serviceurl.in | */web/ -> Folder |\n"

    facts = _structured_facts_for_text("Lentra_Endpoints_Url_Generator.md", md)

    assert facts[0]["key"] == "7104365890046.serviceurl.in"
    assert facts[0]["is_cidr"] is False
    assert "IndusInd" in facts[0]["row_text"]


def test_structured_facts_for_text_extracts_from_a_markdown_table_line():
    # The real-world bug this generalization fixes: an IP->client table pasted into a .md
    # file (not a .csv) must get the same exact-match treatment, not just CSV uploads.
    md = "| Peneto labs | 3.108.153.251 |\n| Lentra | 122.187.212.114 |\n"

    facts = _structured_facts_for_text("whitelist.md", md)

    keys = {f["key"] for f in facts}
    assert keys == {"3.108.153.251", "122.187.212.114"}
    peneto_fact = next(f for f in facts if f["key"] == "3.108.153.251")
    assert "Peneto labs" in peneto_fact["row_text"]


def test_upload_knowledge_docs_csv_populates_structured_facts(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    csv_bytes = b"ip,office\n114.143.247.102,Pune Office\n"
    resp = client.post(
        "/api/knowledge/upload",
        headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("clients.csv", csv_bytes, "text/csv"))],
    )

    assert resp.status_code == 200
    fact = asyncio.run(mock_db["structured_facts"].find_one({"key": "114.143.247.102"}))
    assert fact is not None
    assert fact["source"] == "clients.csv"
    assert "Pune Office" in fact["row_text"]


def test_upload_knowledge_docs_csv_reingestion_drops_facts_no_longer_present(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)
    token = _login(client)

    client.post(
        "/api/knowledge/upload", headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("clients.csv", b"ip,office\n114.143.247.102,Pune Office\n", "text/csv"))],
    )
    client.post(
        "/api/knowledge/upload", headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("clients.csv", b"ip,office\n103.231.42.170,Mumbai Region\n", "text/csv"))],
    )

    assert asyncio.run(mock_db["structured_facts"].find_one({"key": "114.143.247.102"})) is None
    assert asyncio.run(mock_db["structured_facts"].find_one({"key": "103.231.42.170"})) is not None


def test_ingest_endpoint_also_populates_structured_facts_for_a_markdown_doc(client, mock_db, monkeypatch):
    # /api/ingest is the console's upload path (console/console.py's ingest_docs()) — the
    # structured-facts extraction has to run here too, not just on the dashboard's CSV-only
    # upload branch, since that's how a non-.csv IP/client table reaches the knowledge base.
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)
    token = _login(client)

    resp = client.post(
        "/api/ingest",
        headers={"Authorization": f"Bearer {token}"},
        json={"filename": "whitelist.md", "text": "| Peneto labs | 3.108.153.251 |\n"},
    )

    assert resp.status_code == 200
    fact = asyncio.run(mock_db["structured_facts"].find_one({"key": "3.108.153.251"}))
    assert fact is not None
    assert fact["source"] == "whitelist.md"


def test_remember_chat_note_ingests_the_qa_pair_as_a_knowledge_doc(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)
    token = _login(client)

    resp = client.post(
        "/api/knowledge/remember",
        headers={"Authorization": f"Bearer {token}"},
        json={"question": "What range does Cortex XDR use?", "answer": "203.0.113.0/24, confirmed with the vendor."},
    )

    assert resp.status_code == 200
    filename = resp.json()["filename"]
    assert filename.startswith("chat-note-")
    fact = asyncio.run(mock_db["structured_facts"].find_one({"key": "203.0.113.0/24"}))
    assert fact is not None
    assert fact["source"] == filename
    fake_collection.upsert.assert_called()
    doc_text = fake_collection.upsert.call_args.kwargs["documents"][0]
    assert "Cortex XDR" in doc_text and "203.0.113.0/24" in doc_text


def test_list_resolved_case_precedents_excludes_uploaded_docs(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    fake_collection.get.return_value = {
        "metadatas": [
            {"source": "case-abc123", "type": "resolved_case", "disposition": "false_positive", "rule_key": "100100"},
        ],
        "documents": ["Resolved case for ...\nHuman-confirmed disposition: false_positive\nResolution: Test"],
    }
    monkeypatch.setattr("app.main.collection", fake_collection)
    token = _login(client)

    resp = client.get("/api/knowledge/resolved-cases", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    cases = resp.json()["cases"]
    assert len(cases) == 1
    assert cases[0]["source"] == "case-abc123"
    assert cases[0]["disposition"] == "false_positive"
    assert cases[0]["rule_key"] == "100100"
    fake_collection.get.assert_called_with(where={"type": "resolved_case"}, include=["metadatas", "documents"])


def test_delete_knowledge_doc_also_clears_structured_facts_for_that_source(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    fake_collection.get.return_value = {"ids": ["clients.csv-0"]}
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)
    token = _login(client)

    client.post(
        "/api/knowledge/upload", headers={"Authorization": f"Bearer {token}"},
        files=[("files", ("clients.csv", b"ip,office\n114.143.247.102,Pune Office\n", "text/csv"))],
    )
    assert asyncio.run(mock_db["structured_facts"].find_one({"key": "114.143.247.102"})) is not None

    resp = client.delete("/api/knowledge?filename=clients.csv", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    assert asyncio.run(mock_db["structured_facts"].find_one({"key": "114.143.247.102"})) is None
