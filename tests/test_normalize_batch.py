import pytest


def finding(identifier):
    return {
        "Id": identifier, "ProductArn": "arn:aws:securityhub:us-east-1:123456789012:product/test",
        "Title": "Example", "GeneratorId": "test", "AwsAccountId": "123456789012",
    }


def test_every_finding_in_a_batch_is_normalized(load_module):
    module = load_module("terraform/lambda/normalize_finding/handler.py")
    result = module.handler({"detail": {"findings": [finding("one"), finding("two")]}}, None)
    assert [item["finding"]["finding_id"] for item in result["findings"]] == ["one", "two"]
    assert all(not item["skip"] for item in result["findings"])


@pytest.mark.parametrize("bad", [
    {}, None, "invalid", {**finding("bad"), "Severity": "HIGH"},
    {**finding("bad"), "Resources": {"bad": {}}},
    {**finding("bad"), "Types": {"bad": "x"}},
    {**finding("bad"), "Id": None}, {**finding("bad"), "Id": ""},
])
def test_malformed_finding_is_recordable_without_losing_its_neighbor(load_module, bad):
    module = load_module("terraform/lambda/normalize_finding/handler.py")
    result = module.handler({"id": "event-1", "detail": {"findings": [bad, finding("valid")]}}, None)
    rejected, valid = result["findings"]
    assert rejected["skip"]
    assert rejected["finding"]["finding_id"]
    assert rejected["guardrail_result"]["reason"].startswith("malformed_finding")
    assert valid["finding"]["finding_id"] == "valid"


@pytest.mark.parametrize("payload", [{}, {"detail": {"findings": []}}, {"detail": None}, {"detail": {"findings": "invalid"}}])
def test_empty_or_malformed_envelope_has_an_auditable_outcome(load_module, payload):
    module = load_module("terraform/lambda/normalize_finding/handler.py")
    result = module.handler(payload, None)
    assert len(result["findings"]) == 1
    assert result["findings"][0]["skip"]
    assert result["findings"][0]["finding"]["finding_id"].startswith("rejected:")


class HubContext:
    invoked_function_arn = "arn:aws:lambda:us-east-1:111111111111:function:normalize"


def wiz_finding(importer):
    return {
        "Id": "wiz/1", "Title": "IIS CVE", "GeneratorId": "wiz/IIS CVE", "AwsAccountId": importer,
        "ProductArn": f"arn:aws:securityhub:us-east-1:{importer}:product/{importer}/default",
        "Resources": [{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:222222222222:instance/i-0abc1234def567890"}],
    }


@pytest.mark.parametrize(
    ("importer", "context", "account"),
    [("111111111111", HubContext(), "222222222222"), ("333333333333", HubContext(), "333333333333"),
     ("111111111111", None, "111111111111")],
)
def test_handler_reroutes_only_hub_imported_wiz_findings(load_module, importer, context, account):
    module = load_module("terraform/lambda/normalize_finding/handler.py")
    result = module.handler({"detail": {"findings": [wiz_finding(importer)]}}, context)
    assert result["findings"][0]["finding"]["account_id"] == account


def test_non_string_resource_id_is_recorded_as_malformed(load_module):
    module = load_module("terraform/lambda/normalize_finding/handler.py")
    result = module.handler({"detail": {"findings": [{**finding("bad"), "Resources": [{"Id": 7}]}]}}, None)
    assert result["findings"][0]["guardrail_result"]["reason"].startswith("malformed_finding")
