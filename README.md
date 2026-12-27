# cedar-dfa-gate

A small two-step gate for proposed write actions. **MIT OR Apache-2.0**.
[Project home](https://github.com/OrganeticSphere/cedar-dfa-gate)

1. Decode a canonical integer tuple or `null` with an explicit end token.
2. Check the resulting action against a trusted operator policy at a specific epoch.
   Treat `null`, incomplete output and any error as a refusal. Keep the policy
   installation channel separate from model output.

## Quick start

From the extracted source directory, use Rust stable and Python 3.10 or newer.

```sh
cargo test --release --locked
cargo build --release --locked
cargo run --release --locked -- parity-bench
python -m pip install .
export CEDAR_GATE_BIN="$PWD/target/release/cedar-dfa-gate"
python tests/test_standalone.py -v
python examples/demo_write_action_gate.py
```

On Windows set `$env:CEDAR_GATE_BIN="$PWD\target\release\cedar-dfa-gate.exe"`.
The wheel installs the Python decoder and client. Build the Rust executable
separately. PyTorch users can install `'.[torch]'`.

```python
from cedar_dfa_gate import TupleDfaGate

gate = TupleDfaGate({i: bytes([i]) for i in range(128)}, [(0, 15), (1, 15), (0, 1023)])
state = gate.start(allowed_targets=[2, 18])
for token in [*b"[12,1,2]", 128]:
    scores = gate.mask_logits(state, [0.0] * 129, eos_token_id=128)
    state = gate.step(state, token, 128)
assert gate.finished(state)
```

Ranges are inclusive. The final slot can be restricted per sequence. An empty
subset leaves only `null`. No spaces, leading zeros, negative zero or suffixes
are allowed. The decoder prunes token paths without a possible completion.
Scores must form a floating vector (list, NumPy array or PyTorch tensor).
The result is a fresh vector. Invalid scores are masked. With no finite
continuation the decoder raises an error. Use a vocabulary that fits the vector.
For context-independent tokenizer pieces, pass a Hugging Face tokenizer in place
of the byte dictionary. For context-sensitive decoders supply exact bytes and
verify the final concatenation. For Transformers pass
`TorchTupleLogitsProcessor(gate, prompt_length, eos_token_id, allowed_targets)`
as a logits processor. Use a common padded prompt width and check EOS before
accepting any generated sequence.

## Authorization

```rust
use cedar_dfa_gate::{EpochCedarTable, Decision, Limits, Permit, pack};
let policy = Permit { q4_min: 10, blast_mask: 3, resource_id: 2 };
let mut table = EpochCedarTable::new(0, Limits::default(), &[]).unwrap();
table.replace(1, &[policy]).unwrap();
assert_eq!(table.check(1, pack(12, 1, 2).unwrap()), Decision::Allow);
assert_eq!(table.verify_exhaustive_parity(), 0);
```

The packed key is `(q << 14) | (mask << 10) | resource_id` with widths
4, 4 and 10. Always validate widths **before** packing. The 32 KiB decision
bitmap denies high bits and stale epochs. Cedar 4.15.0 has a fixed forbid
policy and generated permit clauses. Default limits require confidence at
least 10, nonzero mask at most 3 and resource below 18. A permit matches one
resource, a minimum confidence and nonempty subsets of its mask. The initial
administrative layer is bounded by forbid. Replacement requires a strictly
newer epoch and safe permits. The benchmark compares JSON context parsing,
native context construction and bitmap lookup for every key.

`cedar-dfa-gate worker` reads one trusted JSON request per line. It starts
at epoch zero without permits. The following sequence installs and checks a policy.

```json
{"op":"ping","request_id":0}
{"op":"admission","request_id":1,"rule":{"q4_min":10,"blast_mask":3,"resource_id":2}}
{"op":"reduction","request_id":2,"before":[],"after":[]}
{"op":"replace","request_id":3,"epoch":1,"rules":[{"q4_min":10,"blast_mask":3,"resource_id":2}]}
{"op":"check","request_id":4,"epoch":1,"packed":197634}
```

The reply echoes the ID with a boolean `ready` for ping or `allow` otherwise.
Admission and reduction only certify proposals. Only replace installs a policy.
Use `PersistentGatePool::open(path, deadline_ms)` and `check(serde_json::Value)`
in Rust or `CedarSubprocessGate` in Python. Use one owner per client.
On timeout the client denies, kills and waits for the child, then starts a
fresh session. Restore the trusted policy before resuming. The deadline covers
the exchange. Synchronous restart time is additional.

## Independent checks

An admission query searches for an unsafe grant. A reduction query also
searches for a newly permitted action. Every nonempty grant contains its
minimum-confidence, full-mask corner. A prior grant covering that corner
covers the entire new grant. This gives the native decision procedure.
The emitted formulas quantify over the entire finite action space by searching
for a counterexample. `unsat` means certified. The export includes negative
controls with expected `sat` and prints a JSON manifest with SHA-256 hashes.

```sh
cargo run --release --locked -- emit-smt2 certs
for f in certs/*.smt2; do
  bitwuzla "$f"
  cvc5 --lang=smt2 "$f"
  z3 -smt2 "$f"
done
cargo kani --lib --default-unwind 18
```

The five bounded harnesses cover a reference three-slot byte grammar, epoch
key validity, admission, reduction and timeout reply ordering. They model
control logic. Native tests separately exercise real processes and Python.

## Scope & Limitations

The policy fragment has one write action, fixed identity context and quantized
Q4 inputs. It cannot evaluate arbitrary Cedar programs. Physical truth,
provenance and freshness require a separate evidence log. The caller owns
epoch persistence, the trusted worker executable and resource limits.
Restrict policy sizes and input line lengths at the host boundary.
Only x86-64 Linux and Windows are targeted. Use this repository as the Cargo
root with its lockfile. Five local compatibility crates provide portable SHA
dispatch, a build lock, unknown stack reserve for shallow generated policies,
an identifier adapter and an unsupported Android guard. These narrow adapters
are specific to this locked dependency graph.
