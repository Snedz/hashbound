#!/usr/bin/env python3
import json
import sys

from harbor_record import Recorder, action_hash, policy_digest


def emit(output):
    sys.stdout.buffer.write(output.encode("utf-8"))
    sys.stdout.buffer.flush()


def main():
    input_value = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    operation = input_value.get("op")

    if operation == "policyDigest":
        try:
            emit(policy_digest(input_value["profile"]) + "\n")
        except (TypeError, ValueError):
            emit("ERROR\n")
        return

    if operation == "actionHash":
        try:
            emit(action_hash(input_value["action"]) + "\n")
        except (TypeError, ValueError):
            emit("ERROR\n")
        return

    if operation != "record":
        emit("ERROR\n")
        return

    current_unix_ms = 0

    def now():
        return current_unix_ms

    private_key_pem = input_value.get("privateKeyPem")
    recorder = Recorder(
        input_value["gate"]["id"],
        input_value["gate"]["version"],
        policy=input_value.get("policy"),
        private_key=private_key_pem.encode("utf-8") if private_key_pem else None,
        now=now,
        resume=input_value.get("resume", ""),
    )
    for call in input_value["calls"]:
        current_unix_ms = call["unixMs"]
        try:
            emit(recorder.record(
                call["action"],
                call["decision"],
                call["reason"],
                approval=call.get("approval"),
                scenario=call.get("scenario"),
            ))
        except (TypeError, ValueError):
            emit("ERROR\n")


if __name__ == "__main__":
    main()
