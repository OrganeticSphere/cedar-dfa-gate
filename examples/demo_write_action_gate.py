"""Decode one proposal and authorize a write under an operator-supplied policy."""
import json
import os
from cedar_dfa_gate import CedarSubprocessGate, TupleDfaGate

gate = TupleDfaGate({i: bytes([i]) for i in range(128)}, [(0, 15), (1, 15), (0, 1023)])
payload = b"[12,1,2]"
state = gate.start(allowed_targets=[2, 18])
for token in [*payload, 128]:
    state = gate.step(state, token, 128)
if not gate.finished(state):
    raise ValueError("incomplete action")
q, m, r = json.loads(payload)
policy = dict(q4_min=10, blast_mask=3, resource_id=2)
with CedarSubprocessGate(os.environ.get("CEDAR_GATE_BIN", "cedar-dfa-gate")) as client:
    if not client.check("replace", epoch=1, rules=[policy]):
        raise RuntimeError("installation denied")
    allowed = client.check("check", epoch=1, packed=(q << 14) | (m << 10) | r)
    print("ALLOW" if allowed else "DENY")
