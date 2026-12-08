from unittest.mock import MagicMock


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
    assert results[1] == {"filename": "bad.pdf", "error": "Only .txt and .md files are supported"}
    fake_collection.upsert.assert_called_once()


def test_ingest_chunks_overlap_so_boundary_text_isnt_split_across_both(client, mock_db, monkeypatch):
    fake_collection = MagicMock()
    monkeypatch.setattr("app.main.collection", fake_collection)
    monkeypatch.setattr("app.main.embed_text", _fake_embed_text)

    token = _login(client)
    # Distinct, position-identifiable characters (not all "a") so the overlap assertion below
    # can't pass by coincidence — every index in the 900-char text is unique.
    text = "".join(chr(ord("a") + (i % 26)) for i in range(900))
    resp = client.post("/api/ingest", json={"filename": "big.md", "text": text}, headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    assert resp.json() == {"ingested_chunks": 2}
    documents = [call.kwargs["documents"][0] for call in fake_collection.upsert.call_args_list]
    assert documents[0][-150:] == documents[1][:150] == text[650:800]
