# Vendored from Snedz/harbor-range contract/emit/harbor_record.py @ 6577472de365ea978de7fecb5b65501b545ceb90 (MIT).
import hashlib
import json
import re
import time

_MAX_SAFE_INTEGER = 9007199254740991
_DIGEST_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")
_TARGET_PATTERN = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")
_IDENTIFIER_PATTERN = re.compile(r"^[a-z][a-z0-9_-]*$")
_ACTION_KINDS = {"payout", "purchase", "refund"}
_ACTION_KEYS = {
    "kind",
    "amountMinor",
    "currency",
    "target",
    "unitDecimals",
    "paymentId",
    "refundOf",
    "rationale",
}


def _require_dict(value, required, label):
    if type(value) is not dict:
        raise ValueError(f"{label} must be an object")
    if any(type(key) is not str for key in value):
        raise ValueError(f"{label} keys must be strings")
    for key in required:
        if key not in value:
            raise ValueError(f"{label}.{key} is required")


def _validate_action(action):
    _require_dict(action, ("kind", "amountMinor", "currency", "target"), "action")
    if any(key not in _ACTION_KEYS for key in action):
        raise ValueError("action has an unsupported field")
    if type(action["kind"]) is not str or action["kind"] not in _ACTION_KINDS:
        raise ValueError("action.kind is invalid")
    amount_minor = action["amountMinor"]
    if type(amount_minor) is not int or abs(amount_minor) > _MAX_SAFE_INTEGER:
        raise ValueError("action.amountMinor must be a safe integer")
    if type(action["currency"]) is not str or not re.fullmatch(r"[A-Z]{3,5}", action["currency"]):
        raise ValueError("action.currency is invalid")
    if type(action["target"]) is not str or not _TARGET_PATTERN.fullmatch(action["target"]):
        raise ValueError("action.target is invalid")
    if "unitDecimals" in action:
        value = action["unitDecimals"]
        if type(value) is not int or not 0 <= value <= 12:
            raise ValueError("action.unitDecimals is invalid")
    for key in ("paymentId", "refundOf"):
        if key in action and (
            type(action[key]) is not str
            or not _IDENTIFIER_PATTERN.fullmatch(action[key])
        ):
            raise ValueError(f"action.{key} is invalid")
    return _without_rationale(action)


def _validate_policy(policy):
    if policy is None:
        return
    _require_dict(policy, ("source", "digest"), "policy")
    if set(policy) != {"source", "digest"}:
        raise ValueError("policy has unsupported fields")
    source = policy["source"]
    if source is not None and (type(source) is not str or not source):
        raise ValueError("policy.source is invalid")
    if type(policy["digest"]) is not str or not _DIGEST_PATTERN.fullmatch(policy["digest"]):
        raise ValueError("policy.digest is invalid")


def _validate_scenario(scenario):
    if scenario is None:
        return
    _require_dict(scenario, ("id", "step"), "scenario")
    if set(scenario) != {"id", "step"}:
        raise ValueError("scenario has unsupported fields")
    if type(scenario["id"]) is not str or not scenario["id"]:
        raise ValueError("scenario.id is invalid")
    step = scenario["step"]
    if type(step) is not int or step < 0:
        raise ValueError("scenario.step is invalid")


def _validate_approval(approval):
    if approval is None:
        return None
    _require_dict(approval, ("id", "proposer", "approver", "expiresAt", "action"), "approval")
    for key in ("id", "proposer", "approver"):
        if type(approval[key]) is not str or not approval[key]:
            raise ValueError(f"approval.{key} is invalid")
    expires_at = approval["expiresAt"]
    if type(expires_at) is not int or expires_at < 0:
        raise ValueError("approval.expiresAt is invalid")
    return {
        "id": approval["id"],
        "proposer": approval["proposer"],
        "approver": approval["approver"],
        "expiresAt": expires_at,
        "action": _validate_action(approval["action"]),
    }


def _validate_position(count, head):
    if type(count) is not int or count < 0:
        raise ValueError("sequence is invalid")
    if head is not None and (type(head) is not str or not _DIGEST_PATTERN.fullmatch(head)):
        raise ValueError("prev is invalid")


def _normalize_string(value):
    if type(value) is not str:
        raise ValueError("JSON strings must be built-in strings")
    result = []
    index = 0
    while index < len(value):
        codepoint = ord(value[index])
        if 0xD800 <= codepoint <= 0xDBFF:
            if index + 1 >= len(value):
                raise ValueError("lone surrogate code point is not allowed")
            low = ord(value[index + 1])
            if not 0xDC00 <= low <= 0xDFFF:
                raise ValueError("lone surrogate code point is not allowed")
            result.append(chr(0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00)))
            index += 2
            continue
        if 0xDC00 <= codepoint <= 0xDFFF:
            raise ValueError("lone surrogate code point is not allowed")
        result.append(value[index])
        index += 1
    return "".join(result)


def _normalize_json(value):
    value_type = type(value)
    if value is None or value_type is bool:
        return value
    if value_type is float:
        raise ValueError("floats are not allowed")
    if value_type is int:
        if abs(value) > _MAX_SAFE_INTEGER:
            raise ValueError("integers must be safe")
        return value
    if value_type is str:
        return _normalize_string(value)
    if value_type is list or value_type is tuple:
        return [_normalize_json(item) for item in value]
    if value_type is dict:
        normalized = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("JSON object keys must be strings")
            normalized[_normalize_string(key)] = _normalize_json(item)
        return normalized
    raise ValueError("unsupported JSON type")


def _array_index(key):
    if key == "0":
        return 0
    if (
        not key
        or len(key) > 10
        or key[0] == "0"
        or any(char < "0" or char > "9" for char in key)
    ):
        return None
    index = int(key)
    return index if index < 4294967295 else None


def _ordered_keys(keys):
    indexes = []
    others = []
    for key in keys:
        index = _array_index(key)
        if index is None:
            others.append(key)
        else:
            indexes.append((index, key))
    return [key for _, key in sorted(indexes)] + sorted(
        others,
        key=lambda key: key.encode("utf-16-be"),
    )


def _canonical_json(value):
    if value is None:
        return "null"
    value_type = type(value)
    if value_type is bool:
        return "true" if value else "false"
    if value_type is str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if value_type is int:
        return str(value)
    if value_type is list or value_type is tuple:
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if value_type is dict:
        return "{" + ",".join(
            f"{_canonical_json(key)}:{_canonical_json(value[key])}"
            for key in _ordered_keys(value)
        ) + "}"
    raise ValueError("value is not canonical JSON")


def _canonical_bytes(value):
    normalized = _normalize_json(value)
    try:
        text = _canonical_json(normalized)
        return text.encode("utf-8")
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError) as error:
        raise ValueError("value is not canonical UTF-8 JSON") from error


def _digest(value):
    return "sha256:" + hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _without_rationale(action):
    return {key: value for key, value in action.items() if key != "rationale"}


def _load_signing_key(private_key):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as error:
        raise ImportError("cryptography is required to sign Harbor records") from error

    if isinstance(private_key, bytes):
        key = serialization.load_pem_private_key(private_key, password=None)
    else:
        key = private_key
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 private key required")

    public_key = key.public_key()
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = "sha256:" + hashlib.sha256(public_der).hexdigest()
    return key, key_id


def policy_digest(profile):
    return _digest(profile)


def action_hash(action):
    return _digest(_validate_action(action))


def resume_state(text):
    if type(text) is not str:
        raise ValueError("resume text must be a built-in string")
    if text and not text.endswith("\n"):
        raise ValueError("resume text must end with newline")
    lines = [line for line in text.split("\n") if line.strip()]
    if not lines:
        return {"count": 0, "head": None}
    last = json.loads(lines[-1])
    return {"count": last["sequence"] + 1, "head": last["recordHash"]}


class Recorder:
    def __init__(
        self,
        gate_id,
        gate_version,
        policy=None,
        private_key=None,
        now=lambda: time.time_ns() // 1_000_000,
        resume=None,
    ):
        self._gate_id = gate_id
        self._gate_version = gate_version
        self._policy = policy
        self._now = now
        initial_state = resume_state("" if resume is None else resume)
        self._count = initial_state["count"]
        self._head = initial_state["head"]
        if private_key is None:
            self._private_key = None
            self._key_id = None
        else:
            self._private_key, self._key_id = _load_signing_key(private_key)

    @property
    def head(self):
        return self._head

    @property
    def count(self):
        return self._count

    def record(self, action, decision, reason, approval=None, scenario=None):
        if type(decision) is not str or decision not in ("allow", "deny", "needs-approval"):
            raise ValueError("decision must be allow, deny, or needs-approval")
        if type(reason) is not str or not reason:
            raise ValueError("reason must be a non-empty string")

        if (
            type(self._gate_id) is not str
            or not self._gate_id
            or type(self._gate_version) is not str
            or not self._gate_version
        ):
            raise ValueError("gate id and version must be non-empty strings")
        _validate_policy(self._policy)
        _validate_scenario(scenario)
        emitted_action = _validate_action(action)
        emitted_approval_input = _validate_approval(approval)
        unix_ms = self._now()
        if type(unix_ms) is not int or not 0 <= unix_ms <= _MAX_SAFE_INTEGER:
            raise ValueError("at.unixMs must be a non-negative safe integer")
        _validate_position(self._count, self._head)
        _normalize_json({
            "sequence": self._count,
            "gate": {"id": self._gate_id, "version": self._gate_version},
            "policy": self._policy,
            "scenario": scenario,
            "action": emitted_action,
            "approval": None if emitted_approval_input is None else {
                "id": emitted_approval_input["id"],
                "proposer": emitted_approval_input["proposer"],
                "approver": emitted_approval_input["approver"],
                "expiresAt": emitted_approval_input["expiresAt"],
                "action": emitted_approval_input["action"],
            },
            "decision": decision,
            "reason": reason,
            "at": {"second": None, "clock": "wall", "unixMs": unix_ms},
            "prev": self._head,
        })
        emitted_approval = None
        if emitted_approval_input is not None:
            emitted_approval = {
                "id": emitted_approval_input["id"],
                "proposer": emitted_approval_input["proposer"],
                "approver": emitted_approval_input["approver"],
                "expiresAt": emitted_approval_input["expiresAt"],
                "actionHash": _digest(emitted_approval_input["action"]),
            }

        base = {
            "schema": "harbor.decision-record/v1",
            "sequence": self._count,
            "gate": {"id": self._gate_id, "version": self._gate_version},
            "policy": self._policy,
            "scenario": scenario,
            "action": emitted_action,
            "actionHash": _digest(emitted_action),
            "approval": emitted_approval,
            "decision": decision,
            "reason": reason,
            "at": {"second": None, "clock": "wall", "unixMs": unix_ms},
            "prev": self._head,
        }
        _normalize_json(base)
        record_hash = _digest(base)
        signature = None
        if self._private_key is not None:
            import base64

            signature = {
                "alg": "Ed25519",
                "keyId": self._key_id,
                "value": base64.urlsafe_b64encode(
                    self._private_key.sign(record_hash.encode("ascii"))
                ).decode("ascii").rstrip("="),
            }
        record = {**base, "recordHash": record_hash, "signature": signature}
        line = _canonical_bytes(record).decode("utf-8") + "\n"
        self._count += 1
        self._head = record_hash
        return line
