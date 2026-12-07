"""Night-shift evidence sealed before the training tablet powers off.

This script runs *only* against the pre-extension engine (the code at the
baseline commit) and uses only invented input strings.  It captures, in one
JSON manifest:

* the engine state's sealed model hash at each training state;
* the exact next-word list observed at each state (exit vs. local disable are
  deliberately shown to change the next word through different mechanisms);
* a device-sealed snapshot of the state, so the next shift can prove what
  prompts were actually reachable before the outage instead of re-deriving them
  from a personal word table that may have changed overnight.

Run:  PYTHONPATH=. python3 evidence/night_shift_seal.py
"""

from __future__ import annotations

import hashlib
import json
import os

from synth_ime import seal as seal_mod
from synth_ime.engine import Device, MemoryStore

# Deterministic device key (32 bytes) so the manifest is reproducible in the
# worktree; a real deployment would keep this key off the tablet.
KEY = bytes(range(32))

# The production seal draws a random nonce per message; evidence capture wants
# a byte-reproducible manifest, so pin the nonce to a counter for this script
# only (the sealing library itself keeps random nonces).
_NONCE_COUNTER = [0]


def _fixed_nonce(size: int) -> bytes:
    _NONCE_COUNTER[0] += 1
    return _NONCE_COUNTER[0].to_bytes(4, "big").rjust(size, b"\0")


seal_mod.os.urandom = _fixed_nonce  # type: ignore[attr-defined]

A = "a" * 64   # candidate who may leave
B = "b" * 64   # candidate who stays
# Every input string is made of invented words.
S_SHARED = "bra ka lo"      # both teach bra -> ka
S_A_ONLY = "bra mi po"      # A-only continuation
S_B_OTHER = "bra nu zu"     # B-only continuation
PREFIX = "bra "


def model_commit(dev: Device) -> str:
    """Stable SHA-256 commitment to the live count model."""
    canon = json.dumps(dev._model, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()


def sealed_commit(dev: Device) -> str:
    """Commitment to the on-disk sealed representation of the state."""
    return hashlib.sha256(json.dumps(dev.state, sort_keys=True).encode()).hexdigest()


def main() -> None:
    store = MemoryStore()
    dev = Device(store, master_key=KEY)
    dev.learn(A, [S_SHARED, S_A_ONLY])
    dev.learn(B, [S_SHARED, S_B_OTHER])

    before = {
        "state": "both-present",
        "model_commit": model_commit(dev),
        "sealed_state_commit": sealed_commit(dev),
        "counts": dev.counts_for(PREFIX),
        "next_words": dev.suggest(PREFIX),
    }

    # Mechanism 1: withdrawal subtracts counts (model changes).
    dev.exit(A)
    after_exit = {
        "state": "A-withdrawn",
        "model_commit": model_commit(dev),
        "sealed_state_commit": sealed_commit(dev),
        "counts": dev.counts_for(PREFIX),
        "next_words": dev.suggest(PREFIX),
        "mi_still_present": "mi" in dev.suggest(PREFIX),
        "ka_survives_via_B": "ka" in dev.suggest(PREFIX),
    }

    # Mechanism 2: local disable is a post-filter (model byte-identical).
    counts_before_disable = dict(dev.counts_for(PREFIX))
    dev.set_current_user("candidate-b")
    dev.local_disable("ka")
    after_disable = {
        "state": "A-withdrawn+B-local-disables-ka",
        "model_commit": model_commit(dev),
        "sealed_state_commit": sealed_commit(dev),
        "counts": dev.counts_for(PREFIX),
        "next_words": dev.suggest(PREFIX),
        "model_unchanged_by_disable": dev.counts_for(PREFIX) == counts_before_disable,
    }

    manifest = {
        "schema": "night-shift-baseline-v1",
        "key_fingerprint": hashlib.sha256(b"night-shift:" + KEY).hexdigest(),
        "invented_inputs": [S_SHARED, S_A_ONLY, S_B_OTHER],
        "prefix": PREFIX,
        "observations": [before, after_exit, after_disable],
        "sealed_state": dev.state,
        "assertions": {
            "exit_changes_model": before["model_commit"] != after_exit["model_commit"],
            "disable_keeps_model": after_exit["model_commit"] == after_disable["model_commit"],
            "exit_and_disable_both_rewrite_next_word":
                before["next_words"] != after_exit["next_words"]
                and after_exit["next_words"] != after_disable["next_words"],
        },
    }
    out = os.path.join(os.path.dirname(__file__), "night_shift_manifest.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, sort_keys=True, indent=2)
    print("wrote", out)
    print(json.dumps(manifest["assertions"], sort_keys=True))
    for obs in manifest["observations"]:
        print(obs["state"], obs["next_words"], obs["model_commit"][:12])


if __name__ == "__main__":
    main()
