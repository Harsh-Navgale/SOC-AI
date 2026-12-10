import pytest
from botocore.exceptions import NoCredentialsError

from app import aws_session, s3_inventory
from app.s3_inventory import S3CredentialsRequired


@pytest.fixture(autouse=True)
def _reset_aws_session():
    aws_session.clear_credentials()
    yield
    aws_session.clear_credentials()


def test_client_passes_no_explicit_keys_when_no_session_or_env_creds(monkeypatch):
    # No dashboard session and no .env keys must not short-circuit boto3's own default
    # credential chain, which is what actually discovers an EC2 instance profile via IMDS.
    monkeypatch.setattr(s3_inventory, "AWS_ACCESS_KEY_ID", "")
    monkeypatch.setattr(s3_inventory, "AWS_SECRET_ACCESS_KEY", "")
    monkeypatch.setattr(s3_inventory, "AWS_S3_ENDPOINT_URL", "")
    captured = {}

    def fake_boto3_client(service, **kwargs):
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(s3_inventory.boto3, "client", fake_boto3_client)

    s3_inventory._client()

    assert "aws_access_key_id" not in captured["kwargs"]
    assert "aws_secret_access_key" not in captured["kwargs"]


def test_fetch_sync_reads_from_local_path_when_set_skipping_s3_entirely(monkeypatch, tmp_path):
    local_file = tmp_path / "latest-inventory.csv"
    local_file.write_bytes(b"ip,hostname\n10.0.0.1,web-1\n")
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_LOCAL_PATH", str(local_file))
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_FORMAT", "csv")

    def fail_if_called():
        raise AssertionError("_client() must not be called when S3_INVENTORY_LOCAL_PATH is set")

    monkeypatch.setattr(s3_inventory, "_client", fail_if_called)

    records = s3_inventory._fetch_sync()

    assert records[0]["ip"] == "10.0.0.1"


def test_fetch_sync_raises_a_clear_error_when_local_path_is_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_LOCAL_PATH", str(tmp_path / "does-not-exist.csv"))

    with pytest.raises(S3CredentialsRequired):
        s3_inventory._fetch_sync()


def test_fetch_sync_translates_no_credentials_error_to_s3_credentials_required(monkeypatch):
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_BUCKET", "some-bucket")

    class FakeS3:
        def get_object(self, **kwargs):
            raise NoCredentialsError()

    monkeypatch.setattr(s3_inventory, "_client", lambda: FakeS3())
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_KEY", "latest.csv")

    with pytest.raises(S3CredentialsRequired):
        s3_inventory._fetch_sync()
