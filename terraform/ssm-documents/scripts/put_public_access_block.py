import boto3


def handler(events, context):
    kwargs = {
        "Bucket": events["BucketName"],
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    }
    if events.get("AccountId"):
        # S3 refuses the call if another account owns the bucket.
        kwargs["ExpectedBucketOwner"] = events["AccountId"]
    boto3.client("s3").put_public_access_block(**kwargs)
    return {"ExpectedBucketOwner": kwargs.get("ExpectedBucketOwner", "")}
