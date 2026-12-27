"""Canonical integer tuples with a required EOS and a separate write gate."""
from __future__ import annotations

from functools import lru_cache
from math import inf, isfinite
from collections.abc import Mapping

from .client import CedarSubprocessGate

__version__ = "0.1.0"
__all__ = ["TupleDfaGate", "TorchTupleLogitsProcessor", "CedarSubprocessGate"]

_START, _COMPLETE, _END = (-1, b""), (-2, b""), (-3, b"")
_ALPHABET = frozenset(b"null[],0123456789-")


def _tokens(vocab):
    if isinstance(vocab, Mapping):
        return vocab.items()
    special = set(vocab.all_special_ids)
    return ((i, vocab.decode([i], clean_up_tokenization_spaces=False).encode("utf8"))
            for i in set(vocab.get_vocab().values()) - special)


def _possible(prefix, low, high):
    """Intersect a decimal prefix cylinder with a closed integer interval."""
    if prefix == b"-":
        return low < 0
    negative = prefix.startswith(b"-")
    digits = prefix.lstrip(b"-")
    if digits.startswith(b"0") and (negative or len(digits) > 1):
        return False
    if negative:
        low, high = -high, -low
    value = int(digits)
    if value == 0:
        return low <= 0 <= high
    scale = 1
    while value * scale <= high:
        if (value + 1) * scale > low:
            return True
        scale *= 10
    return False


class TupleDfaGate:
    """Compile byte transitions once, caching only reachable token states.

    The last slot accepts an optional per-sequence subset. States are opaque.
    Use start(), allowed_tokens(), step() and finished() for incremental decoding.
    """

    def __init__(self, vocab, ranges):
        self.ranges = tuple(tuple(r) for r in ranges)
        if not self.ranges or any(type(a) is not int or type(b) is not int or a > b
                                  for a, b in self.ranges):
            raise ValueError("invalid integer interval")
        self._pieces = {}
        for i, piece in _tokens(vocab):
            if type(i) is not int or i < 0 or not isinstance(piece, bytes):
                raise TypeError("expected nonnegative integer IDs and bytes")
            if piece and _ALPHABET.issuperset(piece):
                self._pieces[i] = piece
        self._edges = lru_cache(maxsize=8192)(self._compile)

    def start(self, allowed_targets=None):
        allowed = None
        if allowed_targets is not None:
            lo, hi = self.ranges[-1]
            values = tuple(allowed_targets)
            if any(type(i) is not int or not lo <= i <= hi for i in values):
                raise ValueError("invalid target")
            allowed = frozenset(str(i).encode("ascii") for i in values)
        return _START, allowed

    def _byte(self, node, b, allowed):
        slot, prefix = node
        if slot == -1:
            if not prefix and b == 91:
                return 0, b""
            word = prefix + bytes([b])
            if b"null".startswith(word):
                return _COMPLETE if word == b"null" else (-1, word)
            return None
        if slot < 0:
            return None
        last = slot == len(self.ranges) - 1
        lo, hi = self.ranges[slot]
        if b == (93 if last else 44):
            if not prefix or prefix == b"-" or not lo <= int(prefix) <= hi:
                return None
            if last and allowed is not None and prefix not in allowed:
                return None
            return _COMPLETE if last else (slot + 1, b"")
        if not (48 <= b <= 57 or (b == 45 and not prefix)):
            return None
        value = prefix + bytes([b])
        if last and allowed is not None and not any(s.startswith(value) for s in allowed):
            return None
        if _possible(value, lo, hi):
            return slot, value
        return None

    def _compile(self, node, allowed, eos):
        if node == _COMPLETE:
            return {eos: _END}
        if node == _END:
            return {}
        edges = {}
        for i, piece in self._pieces.items():
            if i == eos:
                continue
            dst = node
            for b in piece:
                dst = self._byte(dst, b, allowed)
                if dst is None:
                    break
            # A syntactically valid prefix may be impossible to finish with
            # a fragmented vocabulary. Prune such edges before sampling.
            if dst is not None and self._edges(dst, allowed, eos):
                edges[i] = dst
        return edges

    def allowed_tokens(self, state, eos_token_id):
        if type(eos_token_id) is not int or eos_token_id < 0:
            raise ValueError("bad EOS")
        return tuple(self._edges(*state, eos_token_id))

    def step(self, state, token_id, eos_token_id):
        node, allowed = state
        try:
            return self._edges(node, allowed, eos_token_id)[token_id], allowed
        except KeyError:
            raise ValueError("token outside grammar") from None

    @staticmethod
    def finished(state):
        return state[0] == _END

    def mask_logits(self, state, logits, eos_token_id):
        """Return a fresh one-dimensional vector. Fail if no legal score is finite."""
        ids = list(self.allowed_tokens(state, eos_token_id))
        if not ids or max(ids + [eos_token_id]) >= len(logits) or getattr(logits, "ndim", 1) != 1:
            raise ValueError("unusable vocabulary or state")
        if isinstance(logits, list):
            out = [-inf] * len(logits)
            for i in ids:
                if isfinite(logits[i]):
                    out[i] = logits[i]
            if max(out) == -inf:
                raise ValueError("no finite candidate")
            return out
        if hasattr(logits, "new_full"):
            import torch
            out = logits.new_full(logits.shape, -inf)
            out[ids] = logits[ids]
            finite = torch.isfinite(out)
            if not finite.any():
                raise ValueError("no finite candidate")
            return out.masked_fill(~finite, -inf)
        import numpy as np
        if not np.issubdtype(logits.dtype, np.floating):
            raise TypeError("expected floating logits")
        out = np.full_like(logits, -inf)
        out[ids] = logits[ids]
        valid = np.isfinite(out)
        if not valid.any():
            raise ValueError("no finite candidate")
        out[~valid] = -inf
        return out


class TorchTupleLogitsProcessor:
    """Stateless prefix replay supports reordered beams with a shared prompt width."""

    def __init__(self, gate, prompt_length, eos_token_id, allowed_targets=None):
        self.gate, self.width, self.eos = gate, prompt_length, eos_token_id
        self.initial = gate.start(allowed_targets)

    def __call__(self, input_ids, scores):
        import torch
        rows = []
        for ids, logits in zip(input_ids, scores, strict=True):
            state = self.initial
            for token in ids[self.width:].tolist():
                if self.gate.finished(state):  # padding of a completed batch row
                    break
                state = self.gate.step(state, token, self.eos)
            if self.gate.finished(state):
                out = logits.new_full(logits.shape, -inf)
                out[self.eos] = 0
            else:
                out = self.gate.mask_logits(state, logits, self.eos)
            rows.append(out)
        return torch.stack(rows)
