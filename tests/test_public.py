"""Public acceptance tests for the admission webhook review."""

from __future__ import annotations

import base64
import json

import pytest

from webhook import (
    STAGES,
    compile_webhook,
    decode_review,
    profile,
    run_review,
    select_request,
    validate_object,
)

UID = "0f8fad5b-d9cb-469f-a165-70867728950e"
TIER = {"op": "eq", "left": {"op": "field", "path": "object.metadata.labels.tier"}, "right": {"op": "lit", "value": "prod"}}
PASS = {"op": "eq", "left": {"op": "field", "path": "request.name"}, "right": {"op": "lit", "value": "web"}}


def validation(ident="v1", expression=None, message="not allowed", reason="Invalid", annotations=None):
    return {
        "id": ident,
        "expression": TIER if expression is None else expression,
        "message": message,
        "reason": reason,
        "annotations": {} if annotations is None else annotations,
    }


def webhook(
    name="guard.example.com",
    rules=None,
    validations=None,
    patches=None,
    failure="Fail",
    match="Exact",
    side="None",
    versions=None,
    namespace_labels=None,
    object_labels=None,
    **extra
):
    document = {
        "webhook": {
            "name": name,
            "clientConfig": {"service": {"namespace": "kube-system", "name": "guard", "path": "/admit", "port": 8443}},
            "rules": rules
            or [{"apiGroups": ["apps"], "apiVersions": ["v1"], "resources": ["deployments"], "scope": "Namespaced", "operations": ["CREATE", "UPDATE"]}],
            "namespaceSelector": {"matchLabels": {"tier": "prod"} if namespace_labels is None else namespace_labels},
            "objectSelector": {"matchLabels": {} if object_labels is None else object_labels},
            "failurePolicy": failure,
            "matchPolicy": match,
            "sideEffects": side,
            "admissionReviewVersions": ["v1"] if versions is None else versions,
            "validations": [validation()] if validations is None else validations,
            "patches": [] if patches is None else patches,
        }
    }
    document["webhook"].update(extra)
    return document


def review(
    uid=UID,
    operation="CREATE",
    version="v1",
    resource="deployments",
    sub="",
    namespace="prod",
    name="web",
    dry_run=False,
    labels=None,
    replicas=1,
    tier="prod",
):
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": uid,
            "operation": operation,
            "kind": {"group": "apps", "version": "v1", "kind": "Deployment"},
            "resource": {"group": "apps", "version": version, "resource": resource},
            "subResource": sub,
            "namespace": namespace,
            "name": name,
            "object": {"metadata": {"labels": {"tier": tier}}, "spec": {"replicas": replicas}},
            "oldObject": None,
            "dryRun": dry_run,
            "userInfo": {"username": "alice", "groups": ["dev"]},
            "namespaceLabels": {"tier": "prod"} if labels is None else labels,
        },
    }


def prepared(document=None, request=None):
    decoded = decode_review(compile_webhook(document or webhook()), request or review())
    return select_request(decoded)


def test_webhook_configuration_boundaries():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["scopes"] == ["Namespaced", "Cluster", "*"]
    assert front["match_policies"] == ["Exact", "Equivalent"]
    assert front["max_rules"] == 8 and front["timeout"] == [1, 30]
    compiled = compile_webhook(webhook())
    assert compiled["state"] == "compiled" and compiled["stages"] == ["parse"]
    assert compiled["timeout"] == 10
    assert compile_webhook(webhook(timeoutSeconds=30))["timeout"] == 30

    with pytest.raises(ValueError):
        compile_webhook(webhook(name="Guard.example.com"))
    with pytest.raises(ValueError):
        compile_webhook(webhook(validations=[]))
    with pytest.raises(ValueError):
        compile_webhook(webhook(timeoutSeconds=0))
    with pytest.raises(ValueError):
        compile_webhook(webhook(timeoutSeconds=31))
    with pytest.raises(ValueError):
        compile_webhook(webhook(versions=["v1beta1"]))


def test_review_decoding_is_strict():
    decoded = decode_review(compile_webhook(webhook()), review())
    assert decoded["state"] == "decoded" and decoded["stages"] == ["parse", "decode"]
    assert decoded["request"]["uid"] == UID
    assert decoded["request"]["operation"] == "CREATE"

    with pytest.raises(ValueError):
        decode_review(compile_webhook(webhook()), review(uid=UID.upper()))
    with pytest.raises(ValueError):
        decode_review(compile_webhook(webhook()), review(operation="create"))
    with pytest.raises(ValueError):
        decode_review(compile_webhook(webhook()), review(version="V1"))
    with pytest.raises(ValueError):
        decode_review(compile_webhook(webhook()), dict(review(), apiVersion="admission.k8s.io/v1beta1"))


def test_selection_order_selectors_and_equivalence():
    one = {"apiGroups": ["apps"], "apiVersions": ["v1"], "resources": ["deployments"], "scope": "Namespaced", "operations": ["CREATE"]}
    two = {"apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*"], "scope": "*", "operations": ["CREATE"]}
    ordered = prepared(webhook(rules=[one, two]))
    assert ordered["state"] == "bound" and ordered["rule"] == 0

    guarded = prepared(webhook(namespace_labels={"tier": "prod", "env": "blue"}))
    assert guarded["state"] == "skipped" and guarded["reason"] == "no_rule"

    equivalent = prepared(webhook(match="Equivalent"), review(version="v2"))
    assert equivalent["state"] == "bound"

    exact = prepared(webhook(match="Exact"), review(version="v2"))
    assert exact["state"] == "skipped"


def test_validation_types_and_failure_policy():
    denied = validate_object(prepared(request=review(tier="dev")))
    assert [item["id"] for item in denied["violations"]] == ["v1"]

    strict = {"op": "eq", "left": {"op": "field", "path": "object.spec.replicas"}, "right": {"op": "lit", "value": True}}
    out = validate_object(prepared(webhook(validations=[validation(expression=strict)]), review(replicas=1)))
    assert [item["id"] for item in out["violations"]] == ["v1"]

    broken = {"op": "lt", "left": {"op": "field", "path": "object.metadata.labels.tier"}, "right": {"op": "lit", "value": 3}}
    with pytest.raises(ValueError):
        validate_object(prepared(webhook(validations=[validation(expression=broken)])))

    forgiving = validate_object(prepared(webhook(failure="Ignore", validations=[validation(expression=broken)])))
    assert forgiving["violations"] == [] and forgiving["warnings"] == ["v1:expression_error"]


def test_annotation_merge_patches_and_dry_run():
    pair = webhook(
        validations=[
            validation("v1", annotations={"owner": "platform"}),
            validation("v2", message="second", annotations={"wave": "1"}),
        ]
    )
    denied = run_review(pair, review(tier="dev"))
    assert denied["state"] == "denied" and denied["annotations"] == {"owner": "platform", "wave": "1"}

    clash = webhook(
        validations=[
            validation("v1", annotations={"owner": "platform"}),
            validation("v2", annotations={"owner": "security"}),
        ]
    )
    conflict = run_review(clash, review(tier="dev"))
    assert conflict["state"] == "rejected" and conflict["stage"] == "respond"

    patched = webhook(
        validations=[validation(expression=PASS)],
        patches=[{"op": "add", "path": "/metadata/labels/owner", "value": "sre"}],
    )
    out = run_review(patched, review())
    assert out["state"] == "allowed"
    assert out["patches"] == ["/metadata/labels/owner"]
    body = json.loads(base64.b64decode(out["response"]["response"]["patch"]))
    assert body == [{"op": "add", "path": "/metadata/labels/owner", "value": "sre"}]

    dry = run_review(webhook(validations=[validation(expression=PASS)], patches=[{"op": "add", "path": "/metadata/labels/owner", "value": "sre"}], side="NoneOnDryRun"), review(dry_run=True))
    assert dry["state"] == "allowed" and dry["patches"] == [] and dry["warnings"] == ["dry_run"]