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


def test_fetch_sync_translates_no_credentials_error_to_s3_credentials_required(monkeypatch):
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_BUCKET", "some-bucket")

    class FakeS3:
        def get_object(self, **kwargs):
            raise NoCredentialsError()

    monkeypatch.setattr(s3_inventory, "_client", lambda: FakeS3())
    monkeypatch.setattr(s3_inventory, "S3_INVENTORY_KEY", "latest.csv")

    with pytest.raises(S3CredentialsRequired):
        s3_inventory._fetch_sync()
