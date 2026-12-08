from unittest.mock import MagicMock


def _login(client, username="admin", password="test-password"):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def test_delete_knowledge_doc_accepts_a_filename_containing_slashes(client, mock_db, monkeypatch):
    # Regression test: filenames here are full ingest paths like
    # "/data/org_docs/sample-playbook.md", not bare names. The route used to be
    # "/api/knowledge/{filename}" (str converter), which can't match a path
    # param containing "/" and always 404'd once decoded — every real doc hit this.
    fake_collection = MagicMock()
    fake_collection.get.return_value = {"ids": ["chunk-1"]}
    monkeypatch.setattr("app.main.collection", fake_collection)

    token = _login(client)
    filename = "/data/org_docs/sample-playbook.md"
    resp = client.delete(f"/api/knowledge/{filename}", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200
    assert resp.json() == {"deleted_chunks": 1}
    fake_collection.delete.assert_called_once_with(where={"source": filename})
