# synth_ime

A shareable local input method whose members' learning can be withdrawn exactly.

The tablet learns "after this word, what word follows" (and which words start a
sentence) from synthetic corpus sentences.  Several members may teach the same
word pair.  When a member leaves, their contribution is removed **to the count**,
so the tablet behaves exactly like one that never contained their teaching —
while words other members also taught still appear.  New sentence starts keep
completing from the remaining members and the public base.

All sentences in tests and examples are built from invented words.

## Architecture

One merged count model on the device, plus a device-sealed **compensating
receipt** per member holding the exact sentences they taught.  Leaving applies
the exact inverse of what they added, which is count-for-count the never-had
baseline.  Ordinary users cannot read the receipts (they are sealed); the
current user's disabled-word list is a post-filter that never changes the model.

See [DESIGN.md](DESIGN.md) for the argument, the rejected per-owner alternative,
and the security/replay analysis.

## Layout

```
synth_ime/
  seal.py      HMAC-SHA256 encrypt-then-MAC seal (stdlib only)
  engine.py    Device: learn / exit / restore / suggest / chain / local words
  exam.py      Station: hash-chained exam records, delegations, retake seats
  corpus.py    synthetic-word corpora
  cli.py       command-line driver
tests/         unittest suite (no third-party deps)
examples/      end-to-end night-to-day continuity demo
```

## Night-shift exam continuity

When the shared tablet powers off mid-assessment, the next shift cannot rebuild
what a candidate saw from a personal word table that changed overnight.
`synth_ime.exam.Station` records every actually-seen prompt in a hash-chained
entry together with a reconstructable **training-state snapshot** (live counts,
base corpus, revocation epochs, the candidate's local disabled list). The
private payload is sealed under the station key; only an invigilator holding a
real, in-scope delegation can open it, and every opening is audited.

```python
from synth_ime.engine import Device, MemoryStore
from synth_ime.exam import Station

dev = Device(MemoryStore())
dev.learn(TOK_C1, ["bra ka lo", "bra mi po"])
st = Station(device=dev, master_key=station_key)
st.register_candidate("E001", TOK_C1, required_steps=3)
st.record_prompt("E001", TOK_C1, "night-1", "bra ")   # sealed, hash-chained
st.delegate("DG-1", TOK_INV, "E001", "night-1", ["read_private"])
st.read_private_prompt("E001", 0, TOK_INV)            # delegated + audited
st.verify_report()                                    # rebuild state, re-derive
st.recognise_shift("night-1", TOK_INV)
st.progress("E001")   # recognised / outstanding, traceable by exam number
```

Evidence can be reassigned to another candidate (custody events, chain never
rewritten) and the retake seat pool can be resized; both mutations are covered
by tests. See [EXAM_DESIGN.md](EXAM_DESIGN.md) for the data model, the
authorization rules, and the chosen power-off recovery route versus the
reconstruct-only alternative. A sealed baseline of the pre-extension engine
lives in the `night-shift-baseline` git worktree under
`.worktrees/night-baseline/evidence/`.

```bash
PYTHONPATH=. python3 examples/night_to_day_demo.py
```

## Quick start (Python API)

```python
from synth_ime.engine import Device, MemoryStore

A, B = "a"*64, "b"*64          # each member's private token
d = Device(MemoryStore())
d.set_base(["bra ka lo"])      # public base words
d.learn(A, ["bra ka mi", "bra zu po"])
d.learn(B, ["bra ka zu"])      # B also teaches bra -> ka

print(d.suggest("bra "))       # ['ka', 'zu']  (ka count 3, zu count 1)
d.exit(A)                      # A leaves
print(d.suggest("bra "))       # ['ka']  still there: B + base taught it
```

After `A` exits, `zu` (A-only) disappears and `ka` remains because both the base
corpus and `B` taught it.

## Quick start (CLI)

```bash
export PYTHONPATH=.
TOK_A=$(python3 -c "import secrets;print(secrets.token_hex(32))")
TOK_B=$(python3 -c "import secrets;print(secrets.token_hex(32))")
PY="python3 -m synth_ime.cli --db dev.json"

$PY init
$PY learn alice --token "$TOK_A" "bra ka lo"
$PY learn bob   --token "$TOK_B" "bra ka zu"
$PY suggest "bra "                 # ["ka"]
$PY exit alice --token "$TOK_A"    # revoke by token
$PY suggest "bra "                 # ["ka"]  (bob still taught it)
$PY exit --member-id uXXXXXXXXXXXX # or revoke by id, no token needed
$PY disable ka --as-user alice     # local filter only
$PY suggest "bra " --as-user alice # reroutes past disabled words
```

Use `--key-file dev.key` to keep the sealing key outside the state file.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The suite covers: exact baseline equivalence (randomised brute force),
shared-word survival, multi-member retention, reteach disappearance, order
independence, reboot non-resurrection, idempotent/repeated exit, backup replay
refusal, per-user local filtering, seal tamper detection, and the exam-office
layer (verifiable hash-chained records, delegated private access, recognition,
custody transfer and retake-seat quota mutations).
