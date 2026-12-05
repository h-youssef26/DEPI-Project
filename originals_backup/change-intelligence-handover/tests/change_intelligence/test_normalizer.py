import json
from pathlib import Path

from src.change_intelligence.normalizer import normalize

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_normalize_s1():
    event = normalize(load("s1_authorize_sg_ingress.json"))

    assert event.actor == "ahmed"
    assert event.resource_id == "sg-0a1b2c3d"
    assert event.resource_type == "security_group"
    assert event.source_ip == "41.65.10.20"


def test_normalize_s2():
    event = normalize(load("s2_put_role_policy.json"))

    assert event.actor == "ahmed"
    assert event.event_name == "PutRolePolicy"
    assert event.resource_type == "iam_role"
    assert event.resource_id == "AppRole"
    #اللي اتغيّر: عملنا دالة صغيرة load بتقرا أي ملف JSON من مجلد fixtures بالاسم، عشان منكرّرش نفس 3 سطور في كل اختبار. وضفنا اختبار test_normalize_s2 بيتأكد إن حدث S2 اتحوّل صح: النوع iam_role واسم المورد AppRole.
def test_normalize_s3a_delete_public_access_block():
    event = normalize(load("s3a_delete_public_access_block.json"))

    assert event.actor == "ahmed"
    assert event.event_name == "DeletePublicAccessBlock"
    assert event.resource_type == "s3_bucket"
    assert event.resource_id == "customer-data"

def test_normalize_s3b_put_bucket_policy():
    event = normalize(load("s3b_put_bucket_policy.json"))

    assert event.actor == "ahmed"
    assert event.event_name == "PutBucketPolicy"
    assert event.resource_type == "s3_bucket"
    assert event.resource_id == "customer-data"




def test_normalize_eventbridge_wrapped_s1():
    event = normalize(load("s1_eventbridge_wrapped.json"))

    assert event.event_name == "AuthorizeSecurityGroupIngress"
    assert event.resource_type == "security_group"
    assert event.resource_id == "sg-0web"
    assert event.actor == "LabAdmin"



def test_normalize_reads_error_code():
    raw = load("s3b_put_bucket_policy.json")
    raw["errorCode"] = "AccessDenied"

    assert normalize(raw).error_code == "AccessDenied"
    assert normalize(load("s3b_put_bucket_policy.json")).error_code is None