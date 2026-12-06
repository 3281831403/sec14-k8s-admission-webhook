"""Admission webhook review: configuration, decoding, selection and verdict."""

from __future__ import annotations

import base64
import copy
import json
import re

ERROR = "invalid admission webhook"
STAGES = ("parse", "decode", "select", "validate", "respond")
OPERATIONS = ("CREATE", "UPDATE", "DELETE", "CONNECT")
SCOPES = ("Namespaced", "Cluster", "*")
MATCH_POLICIES = ("Exact", "Equivalent")
FAILURE_POLICIES = ("Fail", "Ignore")
SIDE_EFFECTS = ("None", "NoneOnDryRun")
REVIEW_VERSIONS = ("v1", "v1beta1")
REASONS = ("Forbidden", "Invalid", "Unauthorized")
ROOTS = ("request", "object", "oldObject")
PATCH_OPS = ("add", "replace", "remove")
MAX_RULES = 8
MAX_RULE_ITEMS = 6
MAX_VALIDATIONS = 6
MAX_PATCHES = 8
MAX_WARNINGS = 3
MAX_LABELS = 4
DEFAULT_TIMEOUT = 10
UID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DNS_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DNS_SUB = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
KIND = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,62}$")
RESOURCE = re.compile(r"^[a-z0-9]([a-z0-9/*-]{0,62}[a-z0-9])?$")
IDENT = re.compile(r"^[a-z][a-z0-9_]{0,23}$")
FIELD = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,23}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, pattern=None):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not 1 <= len(value) <= limit:
        _fail()
    if pattern is not None and pattern.match(value) is None:
        _fail()
    return value


def _dns_label(value):
    return _text(value, 63, DNS_LABEL)


def _dns_sub(value, limit=253):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not 1 <= len(value) <= limit:
        _fail()
    labels = value.split(".")
    for label in labels:
        if DNS_LABEL.match(label) is None:
            _fail()
    return value


def _ident(value):
    return _text(value, 24, IDENT)


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _labels(value, limit):
    if not isinstance(value, dict) or len(value) > limit:
        _fail()
    for key in value:
        _dns_sub(key)
        _text(value[key], 48)
    return dict(value)


def _scalar(value):
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, str):
        return value.isascii() and 1 <= len(value) <= 48
    return False


def _plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _truth(value):
    if not isinstance(value, bool):
        _fail()
    return value


def _lookup(path, env):
    node = env
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _same(left, right):
    return type(left) is type(right) and left == right


def _eval(node, env):
    op = node["op"]
    if op == "lit":
        return node["value"]
    if op == "field":
        return _lookup(node["path"], env)
    if op == "and":
        for item in node["args"]:
            if not _truth(_eval(item, env)):
                return False
        return True
    if op == "or":
        for item in node["args"]:
            if _truth(_eval(item, env)):
                return True
        return False
    if op == "not":
        return not _truth(_eval(node["arg"], env))
    if op in ("eq", "ne"):
        same = _same(_eval(node["left"], env), _eval(node["right"], env))
        return same if op == "eq" else not same
    if op in ("lt", "gt"):
        left = _eval(node["left"], env)
        right = _eval(node["right"], env)
        if not _plain_int(left) or not _plain_int(right):
            _fail()
        return left < right if op == "lt" else left > right
    if op == "in":
        left = _eval(node["left"], env)
        right = _eval(node["right"], env)
        if not isinstance(right, list):
            _fail()
        return any(_same(left, item) for item in right)
    if op == "contains":
        left = _eval(node["left"], env)
        right = _eval(node["right"], env)
        if isinstance(left, str) and isinstance(right, str):
            return right in left
        if isinstance(left, list):
            return any(_same(right, item) for item in left)
        _fail()
    _fail()


def _compile_term(node):
    if not isinstance(node, dict) or "op" not in node:
        _fail()
    op = node["op"]
    if op == "lit":
        _mapping(node, ("op", "value"))
        value = node["value"]
        if isinstance(value, list):
            if not 1 <= len(value) <= 6 or not all(_scalar(item) for item in value):
                _fail()
            return {"op": "lit", "value": list(value)}
        if not _scalar(value):
            _fail()
        return {"op": "lit", "value": value}
    if op == "field":
        _mapping(node, ("op", "path"))
        path = _text(node["path"], 96)
        parts = path.split(".")
        if not 1 <= len(parts) <= 5 or parts[0] not in ROOTS:
            _fail()
        for part in parts:
            if not FIELD.match(part):
                _fail()
        return {"op": "field", "path": path}
    _fail()


def _compile_expr(node):
    if not isinstance(node, dict) or "op" not in node:
        _fail()
    op = node["op"]
    if op in ("and", "or"):
        _mapping(node, ("op", "args"))
        return {"op": op, "args": [_compile_expr(item) for item in _items(node["args"], 1, 4)]}
    if op == "not":
        _mapping(node, ("op", "arg"))
        return {"op": "not", "arg": _compile_expr(node["arg"])}
    if op in ("eq", "ne", "lt", "gt", "in", "contains"):
        _mapping(node, ("op", "left", "right"))
        return {"op": op, "left": _compile_term(node["left"]), "right": _compile_term(node["right"])}
    if op in ("lit", "field"):
        return _compile_term(node)
    _fail()


def _compile_validations(raw):
    out = []
    seen = []
    for item in _items(raw, 1, MAX_VALIDATIONS):
        _mapping(item, ("id", "expression", "message", "reason", "annotations"))
        ident = _ident(item["id"])
        if ident in seen:
            _fail()
        seen.append(ident)
        if item["reason"] not in REASONS:
            _fail()
        message = _text(item["message"], 128)
        out.append(
            {
                "id": ident,
                "expression": _compile_expr(item["expression"]),
                "message": message,
                "reason": item["reason"],
                "annotations": _labels(item["annotations"], 3),
            }
        )
    return out


def _compile_patches(raw):
    out = []
    for item in _items(raw, 0, MAX_PATCHES):
        if not isinstance(item, dict):
            _fail()
        if item.get("op") not in PATCH_OPS:
            _fail()
        if item["op"] == "remove":
            _mapping(item, ("op", "path"))
            value = None
        else:
            _mapping(item, ("op", "path", "value"))
            value = item["value"]
            if not (_scalar(value) or (isinstance(value, list) and 1 <= len(value) <= 6 and all(_scalar(v) for v in value))):
                _fail()
        path = _text(item["path"], 128)
        if not path.startswith("/") or path == "/" or "//" in path or path.endswith("/"):
            _fail()
        out.append({"op": item["op"], "path": path, "value": value})
    return out


def _compile_rule(raw):
    _mapping(raw, ("apiGroups", "apiVersions", "resources", "scope", "operations"))
    groups = _items(raw["apiGroups"], 1, MAX_RULE_ITEMS)
    versions = _items(raw["apiVersions"], 1, MAX_RULE_ITEMS)
    resources = _items(raw["resources"], 1, MAX_RULE_ITEMS)
    operations = _items(raw["operations"], 1, 4)
    for value in groups:
        if value != "*" and value != "":
            _dns_sub(value)
    for value in versions:
        if value != "*":
            _dns_label(value)
    for value in resources:
        if value != "*" and RESOURCE.match(value) is None:
            _fail()
    if len(set(groups)) != len(groups) or len(set(versions)) != len(versions):
        _fail()
    if len(set(resources)) != len(resources) or len(set(operations)) != len(operations):
        _fail()
    for value in operations:
        if value not in OPERATIONS:
            _fail()
    if raw["scope"] not in SCOPES:
        _fail()
    return {
        "apiGroups": list(groups),
        "apiVersions": list(versions),
        "resources": list(resources),
        "scope": raw["scope"],
        "operations": list(operations),
    }


def profile():
    """Report the admission review vocabulary and webhook budgets."""
    return {
        "stages": list(STAGES),
        "operations": list(OPERATIONS),
        "scopes": list(SCOPES),
        "match_policies": list(MATCH_POLICIES),
        "failure": list(FAILURE_POLICIES),
        "side_effects": list(SIDE_EFFECTS),
        "review_versions": list(REVIEW_VERSIONS),
        "reasons": list(REASONS),
        "roots": list(ROOTS),
        "max_rules": MAX_RULES,
        "max_validations": MAX_VALIDATIONS,
        "timeout": [1, 30],
    }


def compile_webhook(document):
    """Validate one webhook configuration and compile its expressions."""
    if not isinstance(document, dict) or set(document) != {"webhook"}:
        _fail()
    raw = document["webhook"]
    required = {
        "name",
        "clientConfig",
        "rules",
        "namespaceSelector",
        "objectSelector",
        "failurePolicy",
        "matchPolicy",
        "sideEffects",
        "admissionReviewVersions",
        "validations",
        "patches",
    }
    if not isinstance(raw, dict) or not required <= set(raw) <= required | {"timeoutSeconds"}:
        _fail()
    name = _dns_sub(raw["name"])
    service = _mapping(raw["clientConfig"], ("service",))["service"]
    _mapping(service, ("namespace", "name", "path", "port"))
    _dns_label(service["namespace"])
    _dns_label(service["name"])
    path = _text(service["path"], 128)
    if not path.startswith("/") or "//" in path or path.endswith("/"):
        _fail()
    port = service["port"]
    if not _plain_int(port) or not 1 <= port <= 65535:
        _fail()
    if raw["failurePolicy"] not in FAILURE_POLICIES or raw["matchPolicy"] not in MATCH_POLICIES:
        _fail()
    if raw["sideEffects"] not in SIDE_EFFECTS:
        _fail()
    versions = _items(raw["admissionReviewVersions"], 1, 2)
    if any(value not in REVIEW_VERSIONS for value in versions) or "v1" not in versions:
        _fail()
    timeout = raw.get("timeoutSeconds", DEFAULT_TIMEOUT)
    if not _plain_int(timeout) or not 1 <= timeout <= 30:
        _fail()
    namespace = _mapping(raw["namespaceSelector"], ("matchLabels",))
    objects = _mapping(raw["objectSelector"], ("matchLabels",))
    rules = [_compile_rule(item) for item in _items(raw["rules"], 1, MAX_RULES)]
    return {
        "state": "compiled",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": name,
        "failurePolicy": raw["failurePolicy"],
        "matchPolicy": raw["matchPolicy"],
        "sideEffects": raw["sideEffects"],
        "timeout": timeout,
        "namespaceLabels": _labels(namespace["matchLabels"], MAX_LABELS),
        "objectLabels": _labels(objects["matchLabels"], MAX_LABELS),
        "rules": rules,
        "validations": _compile_validations(raw["validations"]),
        "patches": _compile_patches(raw["patches"]),
    }


def _compile_kind(raw):
    _mapping(raw, ("group", "version", "kind"))
    group = raw["group"]
    if group != "":
        _dns_sub(group)
    return {"group": group, "version": _dns_label(raw["version"]), "kind": _text(raw["kind"], 63, KIND)}


def _compile_resource(raw):
    _mapping(raw, ("group", "version", "resource"))
    group = raw["group"]
    if group != "":
        _dns_sub(group)
    return {
        "group": group,
        "version": _dns_label(raw["version"]),
        "resource": _text(raw["resource"], 63, RESOURCE),
    }


def decode_review(compiled, review):
    """Decode an AdmissionReview envelope into a normalized request."""
    if compiled.get("state") != "compiled":
        return compiled
    _mapping(review, ("apiVersion", "kind", "request"))
    if review["apiVersion"] != "admission.k8s.io/v1" or review["kind"] != "AdmissionReview":
        _fail()
    raw = _mapping(
        review["request"],
        (
            "uid",
            "operation",
            "kind",
            "resource",
            "subResource",
            "namespace",
            "name",
            "object",
            "oldObject",
            "dryRun",
            "userInfo",
            "namespaceLabels",
        ),
    )
    uid = raw["uid"]
    if not isinstance(uid, str) or UID.match(uid) is None:
        _fail()
    if raw["operation"] not in OPERATIONS:
        _fail()
    if not isinstance(raw["dryRun"], bool):
        _fail()
    namespace = raw["namespace"]
    if namespace != "":
        _dns_label(namespace)
    sub = raw["subResource"]
    if sub != "" and RESOURCE.match(sub) is None:
        _fail()
    name = _dns_sub(raw["name"])
    if not isinstance(raw["object"], dict):
        _fail()
    if raw["oldObject"] is not None and not isinstance(raw["oldObject"], dict):
        _fail()
    user = _mapping(raw["userInfo"], ("username", "groups"))
    _text(user["username"], 64)
    for group in _items(user["groups"], 0, 8):
        _text(group, 64)
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": list(STAGES[:2]),
        "name": compiled["name"],
        "failurePolicy": compiled["failurePolicy"],
        "matchPolicy": compiled["matchPolicy"],
        "sideEffects": compiled["sideEffects"],
        "timeout": compiled["timeout"],
        "namespaceLabels": compiled["namespaceLabels"],
        "objectLabels": compiled["objectLabels"],
        "rules": compiled["rules"],
        "validations": compiled["validations"],
        "patches": compiled["patches"],
        "request": {
            "uid": uid,
            "operation": raw["operation"],
            "kind": _compile_kind(raw["kind"]),
            "resource": _compile_resource(raw["resource"]),
            "subResource": sub,
            "namespace": namespace,
            "name": name,
            "object": raw["object"],
            "oldObject": raw["oldObject"],
            "dryRun": raw["dryRun"],
            "userInfo": {"username": user["username"], "groups": list(user["groups"])},
            "namespaceLabels": _labels(raw["namespaceLabels"], MAX_LABELS),
        },
    }


def _rule_matches(rule, request, match_policy):
    if request["operation"] not in rule["operations"]:
        return False
    if rule["scope"] == "Namespaced" and not request["namespace"]:
        return False
    if rule["scope"] == "Cluster" and request["namespace"]:
        return False
    if "*" not in rule["apiGroups"] and request["resource"]["group"] not in rule["apiGroups"]:
        return False
    if match_policy == "Exact":
        if "*" not in rule["apiVersions"] and request["resource"]["version"] not in rule["apiVersions"]:
            return False
    resource = request["resource"]["resource"]
    target = resource + ("/" + request["subResource"] if request["subResource"] else "")
    if "*" not in rule["resources"] and target not in rule["resources"] and resource not in rule["resources"]:
        return False
    return True


def _labels_match(selector, actual):
    return all(actual.get(key) == value for key, value in selector.items())


def select_request(decoded):
    """Select the first matching rule and bind its selectors."""
    if decoded.get("state") != "decoded":
        return decoded
    request = decoded["request"]
    metadata = request["object"].get("metadata")
    labels = metadata.get("labels", {}) if isinstance(metadata, dict) else None
    if not isinstance(labels, dict):
        _fail()
    if not _labels_match(decoded["namespaceLabels"], request["namespaceLabels"]):
        return _skipped(request, "no_rule")
    if not _labels_match(decoded["objectLabels"], labels):
        return _skipped(request, "no_rule")
    for index, rule in enumerate(decoded["rules"]):
        if _rule_matches(rule, request, decoded["matchPolicy"]):
            state = dict(decoded)
            state["state"] = "bound"
            state["stage"] = "select"
            state["stages"] = list(STAGES[:3])
            state["rule"] = index
            return state
    return _skipped(request, "no_rule")


def _skipped(request, reason):
    return {
        "state": "skipped",
        "stage": "select",
        "stages": list(STAGES[:3]),
        "allowed": True,
        "uid": request["uid"],
        "reason": reason,
        "message": "",
        "annotations": {},
        "violations": [],
        "warnings": [],
        "patches": [],
        "status": None,
        "response": None,
    }


def _env(bound):
    request = bound["request"]
    return {"request": request, "object": request["object"], "oldObject": request["oldObject"]}


def validate_object(bound):
    """Evaluate every validation expression in declaration order."""
    if bound.get("state") != "bound":
        return bound
    env = _env(bound)
    violations = []
    warnings = []
    for item in bound["validations"]:
        try:
            passed = _truth(_eval(item["expression"], env))
        except ValueError:
            if bound.get("failurePolicy") == "Ignore":
                warnings.append(f"{item['id']}:expression_error")
                continue
            _fail()
        if not passed:
            violations.append(
                {
                    "id": item["id"],
                    "reason": item["reason"],
                    "message": item["message"],
                    "annotations": dict(item["annotations"]),
                }
            )
    state = dict(bound)
    state["state"] = "evaluated"
    state["stage"] = "validate"
    state["stages"] = list(STAGES[:4])
    state["violations"] = violations
    state["warnings"] = warnings
    return state


def _token(path):
    return path.split("/")[1:]


def _patch_apply(target, patch):
    tokens = _token(patch["path"])
    node = target
    for token in tokens[:-1]:
        if not isinstance(node, dict) or token not in node or not isinstance(node[token], dict):
            _fail()
        node = node[token]
    last = tokens[-1]
    exists = isinstance(node, dict) and last in node
    if patch["op"] == "add":
        if exists:
            _fail()
        node[last] = copy.deepcopy(patch["value"])
    elif patch["op"] == "replace":
        if not exists:
            _fail()
        node[last] = copy.deepcopy(patch["value"])
    else:
        if not exists:
            _fail()
        del node[last]


def build_response(evaluated):
    """Aggregate annotations, apply patches and build the AdmissionResponse."""
    if evaluated.get("state") != "evaluated":
        return evaluated
    request = evaluated["request"]
    annotations = {}
    for violation in evaluated["violations"]:
        for key, value in violation["annotations"].items():
            if key in annotations and annotations[key] != value:
                _fail()
            annotations[key] = value
    warnings = list(evaluated["warnings"])
    allowed = not evaluated["violations"]
    patches = []
    if allowed and evaluated["patches"]:
        if request["dryRun"] and evaluated["sideEffects"] == "NoneOnDryRun":
            warnings.append("dry_run")
        else:
            target = copy.deepcopy(request["object"])
            for patch in evaluated["patches"]:
                _patch_apply(target, patch)
                patches.append({"op": patch["op"], "path": patch["path"]})
    seen = []
    for warning in warnings:
        if warning not in seen:
            seen.append(warning)
    warnings = seen[:MAX_WARNINGS]
    status = None
    reason = ""
    message = ""
    if not allowed:
        first = evaluated["violations"][0]
        reason = first["reason"]
        message = first["message"]
        status = {"code": 403, "reason": reason, "message": message}
    patch = None
    patch_type = None
    if patches:
        wire_patches = []
        for patch_item in evaluated["patches"]:
            wire_item = {"op": patch_item["op"], "path": patch_item["path"]}
            if patch_item["op"] != "remove":
                wire_item["value"] = patch_item["value"]
            wire_patches.append(wire_item)
        raw = json.dumps(wire_patches, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        patch = base64.b64encode(raw).decode("ascii")
        patch_type = "JSONPatch"
    response = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {
            "uid": request["uid"],
            "allowed": allowed,
            "status": status,
            "patch": patch,
            "patchType": patch_type,
            "warnings": list(warnings),
            "auditAnnotations": dict(annotations),
        },
    }
    state = dict(evaluated)
    state["state"] = "decided"
    state["stage"] = "respond"
    state["stages"] = list(STAGES)
    state["allowed"] = allowed
    state["annotations"] = dict(annotations)
    state["warnings"] = list(warnings)
    state["patches"] = patches
    state["status"] = status
    state["reason"] = reason
    state["message"] = message
    state["response"] = response
    return state


def _rejected(stage, reason, uid):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "uid": uid or "",
        "reason": reason,
        "message": "",
        "annotations": {},
        "violations": [],
        "warnings": [],
        "patches": [],
        "status": None,
        "response": None,
    }


def run_review(document, review):
    """Drive parse, decode, select, validate and respond for one review."""
    try:
        compiled = compile_webhook(document)
    except ValueError:
        return _rejected("parse", "malformed_webhook", None)
    try:
        decoded = decode_review(compiled, review)
    except ValueError:
        return _rejected("decode", "malformed_review", None)
    try:
        bound = select_request(decoded)
    except ValueError:
        return _rejected("select", "malformed_object", decoded["request"]["uid"])
    if bound["state"] == "skipped":
        return bound
    try:
        evaluated = validate_object(bound)
    except ValueError:
        return _rejected("validate", "expression_error", bound["request"]["uid"])
    try:
        decided = build_response(evaluated)
    except ValueError:
        return _rejected("respond", "response_error", bound["request"]["uid"])
    return {
        "state": "allowed" if decided["allowed"] else "denied",
        "stage": "respond",
        "stages": list(STAGES),
        "allowed": decided["allowed"],
        "uid": decided["request"]["uid"],
        "reason": decided["reason"],
        "message": decided["message"],
        "annotations": dict(decided["annotations"]),
        "violations": [item["id"] for item in decided["violations"]],
        "warnings": list(decided["warnings"]),
        "patches": [item["path"] for item in decided["patches"]],
        "status": decided["status"],
        "response": decided["response"],
    }