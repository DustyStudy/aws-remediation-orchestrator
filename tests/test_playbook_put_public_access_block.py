from unittest.mock import MagicMock

import pytest

SCRIPT = "terraform/ssm-documents/scripts/put_public_access_block.py"


@pytest.fixture
def script(load_module, monkeypatch):
    module = load_module(SCRIPT)
    s3 = MagicMock()
    monkeypatch.setattr(module.boto3, "client", lambda service: s3)
    module.s3 = s3
    return module


def test_blocks_all_public_access_and_pins_the_owner(script):
    result = script.handler({"BucketName": "b", "AccountId": "123456789012"}, None)

    kwargs = script.s3.put_public_access_block.call_args.kwargs
    assert kwargs["Bucket"] == "b"
    assert kwargs["ExpectedBucketOwner"] == "123456789012"
    assert all(kwargs["PublicAccessBlockConfiguration"].values())
    assert len(kwargs["PublicAccessBlockConfiguration"]) == 4
    assert result == {"ExpectedBucketOwner": "123456789012"}


def test_omits_the_owner_when_no_account_is_given(script):
    script.handler({"BucketName": "b", "AccountId": ""}, None)

    assert "ExpectedBucketOwner" not in script.s3.put_public_access_block.call_args.kwargs
