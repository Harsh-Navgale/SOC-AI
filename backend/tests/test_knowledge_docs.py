from unittest.mock import MagicMock

from app.main import _chunk_text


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
