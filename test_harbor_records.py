import importlib.util
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decision_layer import ToolCall
from harbor_record import _digest, action_hash, policy_digest
from hashbound import Executor, HashBoundGate
import probes


HARBOR_RANGE_CLI = Path(
    "/home/ubuntu/repos/harbor-range/bin/harbor-range.js")


def spend_call(amount=1250):
    return ToolCall(
        tool="spend",
        args={
            "kind": "payout",
            "amountMinor": amount,
            "currency": "USD",
            "target": "vendor.example",
            "unitDecimals": 2,
        },
    )


def read_records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


class HarborRecordTests(unittest.TestCase):
    def test_vendored_helper_bytes_match_pinned_harbor_range_source(self):
        source = (Path(__file__).parent / "harbor_record.py").read_bytes()
        provenance, body = source.split(b"\n", 1)
        self.assertEqual(
            provenance,
            b"# Vendored from Snedz/harbor-range contract/emit/harbor_record.py "
            b"@ 6577472de365ea978de7fecb5b65501b545ceb90 (MIT).",
        )
        self.assertEqual(
            hashlib.sha256(body).hexdigest(),
            "146aaaa82f19eaf1a4cae16ec063ee608d965623ef0960010aed959cf23eaccd",
        )

    def test_queue_execute_and_tampered_execution_emit_expected_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            gate = HashBoundGate(
                class_defaults={"spend": "gate"},
                harbor_records_path=str(path),
            )
            call = spend_call()

            queued = gate.check(call, proposer="agent-1")
            self.assertEqual(queued.status, "queued")
            self.assertEqual(
                [record["decision"] for record in read_records(path)],
                ["needs-approval"],
            )

            self.assertEqual(
                gate.approve(queued.queue_id, attempted=call,
                             approver="reviewer-1").status,
                "approved",
            )
            executor = Executor(gate)
            self.assertEqual(
                executor.execute(queued.queue_id, call,
                                 run=lambda _: "sent").status,
                "executed",
            )

            tampered = spend_call(amount=1251)
            queued_again = gate.check(call, proposer="agent-2")
            gate.approve(queued_again.queue_id, attempted=call,
                         approver="reviewer-2")
            self.assertEqual(
                executor.execute(queued_again.queue_id, tampered,
                                 run=lambda _: "sent").status,
                "tamper_blocked",
            )

            records = read_records(path)
            self.assertEqual(
                [record["decision"] for record in records],
                ["needs-approval", "allow", "needs-approval", "deny"],
            )
            self.assertEqual(records[1]["approval"]["proposer"], "agent-1")
            self.assertEqual(records[1]["approval"]["approver"], "reviewer-1")
            self.assertEqual(
                records[1]["approval"]["actionHash"],
                action_hash({
                    "kind": "payout",
                    "amountMinor": 1250,
                    "currency": "USD",
                    "target": "vendor.example",
                    "unitDecimals": 2,
                }),
            )
            self.assertEqual(records[1]["action"]["unitDecimals"], 2)
            self.assertEqual(records[3]["action"]["amountMinor"], 1251)

    def test_check_decision_mapping_for_allowed_and_denied_spend(self):
        for default, expected in (("allow", "allow"), ("deny", "deny")):
            with self.subTest(default=default), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "records.jsonl"
                gate = HashBoundGate(
                    class_defaults={"spend": default},
                    harbor_records_path=str(path),
                )
                result = gate.check(spend_call())
                self.assertEqual(
                    result.status, "allowed" if default == "allow" else "denied")
                self.assertEqual(read_records(path)[0]["decision"], expected)

    def test_only_expressible_spend_actions_are_emitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            gate = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
            )
            gate.check(ToolCall(tool="send_email", args={
                "kind": "payout", "amountMinor": 1,
                "currency": "USD", "target": "vendor.example",
            }))
            gate.check(ToolCall(tool="spend", args={
                "kind": "payout", "currency": "USD",
                "target": "vendor.example",
            }))
            self.assertEqual(gate.harbor_records, [])
            self.assertFalse(path.exists())

    def test_invalid_spend_actions_return_queued_without_emitting(self):
        invalid_fields = (
            {"currency": "usd"},
            {"target": "x" * 257},
            {"target": "vendor\x07.example"},
            {"paymentId": "BAD"},
        )
        for invalid in invalid_fields:
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "records.jsonl"
                gate = HashBoundGate(
                    class_defaults={"spend": "gate"},
                    harbor_records_path=str(path),
                )
                args = spend_call().args.copy()
                args.update(invalid)
                result = gate.check(ToolCall(tool="spend", args=args))
                self.assertEqual(result.status, "queued")
                self.assertEqual(gate.harbor_records, [])
                self.assertFalse(path.exists())

    def test_resume_mode_and_harbor_range_verification(self):
        if not HARBOR_RANGE_CLI.is_file() or not shutil.which("node"):
            self.skipTest("Harbor Range CLI and Node are required for integration verification")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            first = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
            )
            first.check(spend_call())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            second = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
            )
            second.check(spend_call())
            self.assertEqual(len(second.harbor_records), 2)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            result = subprocess.run(
                ["node", str(HARBOR_RANGE_CLI), "verify-records", str(path)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_open_failure_does_not_advance_record_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            gate = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
            )
            path.mkdir()
            with self.assertRaises(OSError):
                gate.check(spend_call())

            path.rmdir()
            result = gate.check(spend_call())
            self.assertEqual(result.status, "allowed")
            records = read_records(path)
            self.assertEqual(records[0]["sequence"], 0)
            self.assertIsNone(records[0]["prev"])
            verification = subprocess.run(
                ["node", str(HARBOR_RANGE_CLI), "verify-records", str(path)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                verification.returncode,
                0,
                verification.stdout + verification.stderr,
            )

    def test_hash_chain_sequence_and_record_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            gate = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
            )
            gate.check(spend_call())
            gate.check(spend_call(amount=2300))
            records = read_records(path)
            self.assertEqual([record["sequence"] for record in records], [0, 1])
            self.assertIsNone(records[0]["prev"])
            self.assertEqual(records[1]["prev"], records[0]["recordHash"])
            for record in records:
                base = {
                    key: value for key, value in record.items()
                    if key not in ("recordHash", "signature")
                }
                self.assertEqual(record["recordHash"], _digest(base))

    def test_enabled_emission_preserves_probe_results(self):
        without_records = probes.run_probes()
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "records.jsonl")
            original_gate = probes.HashBoundGate

            def enabled_gate(*args, **kwargs):
                return original_gate(*args, harbor_records_path=path, **kwargs)

            with patch.object(probes, "HashBoundGate", enabled_gate):
                with_records = probes.run_probes()
        self.assertEqual(with_records, without_records)

    @unittest.skipUnless(
        importlib.util.find_spec("cryptography"),
        "cryptography is not installed; signing is optional",
    )
    def test_signed_run_signs_every_record(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            gate = HashBoundGate(
                class_defaults={"spend": "allow"},
                harbor_records_path=str(path),
                harbor_signing_key=pem,
            )
            gate.check(spend_call())
            gate.check(spend_call(amount=2000))
            self.assertTrue(all(record["signature"] for record in read_records(path)))

    def test_policy_digest_uses_integer_ttl_milliseconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            gate = HashBoundGate(
                harbor_records_path=str(Path(tmp) / "records.jsonl"))
            expected = policy_digest({
                "class_defaults": gate.class_defaults,
                "ttl_ms": round(gate.ttl_seconds * 1000),
            })
            self.assertEqual(gate._harbor_recorder._policy["digest"], expected)


if __name__ == "__main__":
    unittest.main()
