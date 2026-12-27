import json
import math
import os
import random
import shutil
import unittest
from pathlib import Path

from cedar_dfa_gate import CedarSubprocessGate, TupleDfaGate, TorchTupleLogitsProcessor

CLI = os.environ.get("CEDAR_GATE_BIN") or shutil.which("cedar-dfa-gate")
CACHE = os.environ.get("GATE_TOKENIZER")
RANGES = [(0, 15), (1, 15), (0, 21)]
EOS = 256
VOCAB = {i: bytes([i]) for i in range(256)}


def feed(gate, tokens, targets=None, eos=EOS):
    state = gate.start(targets)
    for i in tokens:
        state = gate.step(state, i, eos)
    return state


class Grammar(unittest.TestCase):
    def setUp(self):
        self.g = TupleDfaGate(VOCAB, RANGES)

    def test_completion(self):
        for word in (b"null", b"[0,1,0]", b"[15,15,21]"):
            s = feed(self.g, word)
            self.assertEqual(self.g.allowed_tokens(s, EOS), (EOS,))
            end = self.g.step(s, EOS, EOS)
            self.assertTrue(self.g.finished(end))
            self.assertEqual(self.g.allowed_tokens(end, EOS), ())
            with self.assertRaises(ValueError):
                self.g.step(s, 91, EOS)

    def test_zero(self):
        for bad in (b"[00,1,2]", b"[01,1,2]", b"[1,1,01]"):
            with self.assertRaises(ValueError):
                feed(self.g, bad)

    def test_invalid(self):
        for bad in (b"[1, 2,3]", b"[1,0,1]", b"[1,1,22]", b"[16,1,2]", b"[1,1,3]}{",
                    b"source_id", b"null ", b"{}",b"[\xef\xbc\x91,1,0]"):
            with self.assertRaises(ValueError):
                feed(self.g, bad)
        with self.assertRaises(ValueError):
            self.g.step(self.g.start(), EOS, EOS)

    def test_targets(self):
        s = feed(self.g, b"[1,1,", [12, 19])
        self.assertEqual(self.g.allowed_tokens(s, EOS), (49,))
        self.assertEqual(self.g.allowed_tokens(self.g.start([]), EOS), (110,))
        with self.assertRaises(ValueError):
            feed(self.g, b"[1,1,1]", [12])
        feed(self.g, b"[1,1,1]", [1])

    def test_signed(self):
        g = TupleDfaGate(VOCAB, [(-14, -10), (-1, 1)])
        for w in (b"[-10,0]", b"[-14,-1]"):
            feed(g, w)
        for w in (b"[-1,1]", b"[-10,-0]", b"[-014,1]"):
            with self.assertRaises(ValueError):
                feed(g, w)

    def test_fragments(self):
        g = TupleDfaGate(dict(enumerate([b"[1", b"2,1", b"5,21]", b"n", b"ull", b"source_id",
                                          b"}{", b"nullx", b"[12,15,21] ", b"null]", b""])), RANGES)
        self.assertEqual(g.allowed_tokens(g.start(), EOS), (0, 3))
        self.assertTrue(g.finished(feed(g, [0, 1, 2, EOS], [21])))
        self.assertEqual(g.allowed_tokens(g.start([2]), EOS), (3,))

    def test_no_completion(self):
        g = TupleDfaGate({0: b"[", 1: b"12"}, RANGES)
        with self.assertRaises(ValueError):
            g.mask_logits(g.start(), [1.0] * 3, 2)

    def test_nonfinite(self):
        v = [float("inf")] * 257
        v[91] = math.nan
        with self.assertRaises(ValueError):
            self.g.mask_logits(self.g.start(), v, EOS)
        v[110] = 0
        self.assertEqual(self.g.mask_logits(self.g.start(), v, EOS)[91], -math.inf)

    def test_1000_vectors(self):
        rng = random.Random(1627)
        # Independent language enumeration, including an empty target set.
        for targets in ([], [2, 12, 19]):
            words = [b"null"] + [f"[{a},{b},{c}]".encode() for a in range(16)
                                 for b in range(1, 16) for c in targets]
            prefixes = {}
            for w in words:
                for k, symbol in enumerate([*w, EOS]):
                    prefixes.setdefault(w[:k], set()).add(symbol)
            for _ in range(500):
                prefix = rng.choice(list(prefixes))
                scores = [rng.uniform(-100, 100) for _ in range(257)]
                scores[rng.randrange(257)] = 1e30
                masked = self.g.mask_logits(feed(self.g, prefix, targets), scores, EOS)
                self.assertEqual(masked, [x if i in prefixes[prefix] else -math.inf
                                          for i, x in enumerate(scores)])

    @unittest.skipUnless(CACHE, "optional tokenizer JSON")
    def test_tokenizer(self):
        raw = json.loads(Path(CACHE).read_bytes())
        vocab = raw["model"]["vocab"]
        eos = next(t["id"] for t in raw["added_tokens"] if t["content"] == "<|im_end|>")
        # Byte-level BPE leaves ASCII grammar symbols unchanged.
        g = TupleDfaGate({i: s.encode() for s, i in vocab.items()}, RANGES)
        self.assertGreater(len(vocab), 100000)
        self.assertEqual(set(g.allowed_tokens(g.start(), eos)),
                         {i for i, p in g._pieces.items() if p in (b"[", b"n", b"nu", b"nul", b"null") or
                          (p.startswith(b"[") and any(w.startswith(p) for w in self.examples()))})
        for word in ("null", "[10,1,21]"):
            state = feed(g, [vocab[ch] for ch in word], [21], eos)
            self.assertEqual(g.allowed_tokens(state, eos), (eos,))

    @staticmethod
    def examples():
        return (f"[{a},{b},{c}]".encode() for a in range(16) for b in range(1,16) for c in range(22))

    def test_numpy(self):
        try:
            import numpy as np
        except ImportError:
            self.skipTest("optional numpy")
        a = np.zeros(257)
        self.assertEqual(np.flatnonzero(np.isfinite(self.g.mask_logits(self.g.start(), a, EOS))).tolist(), [91,110])

    def test_torch(self):
        try:
            import torch
        except ImportError:
            self.skipTest("optional torch")
        p = TorchTupleLogitsProcessor(self.g, 1, EOS, [1])
        z = p(torch.tensor([[1, 110], [1, 91]]), torch.zeros((2, 257)))
        self.assertEqual(torch.isfinite(z[0]).nonzero().flatten().tolist(), [117])
        self.assertEqual(int(torch.isfinite(z[1]).sum()), 10)


@unittest.skipUnless(CLI, "set CEDAR_GATE_BIN to test the Rust process")
class Rust(unittest.TestCase):
    def test_cli(self):
        with CedarSubprocessGate(CLI) as client:
            rule = dict(q4_min=10, blast_mask=3, resource_id=17)
            for q in range(16):
                for m in (0,1,3,4):
                    for r in (0,17,18):
                        feed(TupleDfaGate(VOCAB, [(0,15),(0,15),(0,21)]), f"[{q},{m},{r}]".encode())
                        self.assertEqual(client.check("admission", rule=dict(q4_min=q,blast_mask=m,resource_id=r)),
                                         q >= 10 and 0 < m <= 3 and r < 18)
            self.assertTrue(client.check("reduction", before=[rule], after=[]))
            self.assertFalse(client.check("reduction", before=[], after=[rule]))
            self.assertTrue(client.check("replace", epoch=1, rules=[rule]))
            self.assertTrue(client.check("check", epoch=1, packed=(10 << 14) + 1041))
            self.assertFalse(client.check("check", epoch=0, packed=(10 << 14) + 1041))

    def test_restart(self):
        with CedarSubprocessGate(CLI, 0) as client:
            pid = client.proc.pid
            self.assertFalse(client.check("reduction", before=[], after=[]))
            self.assertNotEqual(pid, client.proc.pid)
            client.deadline_ms = 2000
            self.assertTrue(client.check("reduction", before=[], after=[]))


if __name__ == "__main__":
    unittest.main()
