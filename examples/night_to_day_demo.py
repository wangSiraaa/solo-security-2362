"""End-to-end night-to-day exam continuity demo (invented input strings only).

Walks the whole story from the prompt:

1. night shift: candidates' actual prompts are recorded on the shared tablet,
   each bound to a reconstructable training-state snapshot;
2. power-off / overnight: the tablet's personal table changes (a member exits);
3. next day: a delegated invigilator verifies the sealed chain, recognises
   progress by the original exam number, and posts the public score segment;
4. the two mutation experiments:
   - reassign the owner of one original piece of evidence;
   - change the next-shift retake seat pool;
5. the single-session decision and its practical consequences.

Run:  PYTHONPATH=. python3 examples/night_to_day_demo.py
"""

from __future__ import annotations

import json

from synth_ime.engine import Device, MemoryStore
from synth_ime.exam import DelegationError, Station

TOK_E1 = "1" * 64
TOK_E2 = "2" * 64
TOK_INV = "p" * 64
TOK_OUTSIDER = "x" * 64
NIGHT, DAY = "night-1", "day-2"


def heading(title: str) -> None:
    print("\n=== %s ===" % title)


def main() -> None:
    # --- night shift: shared tablet, only invented sentences ----------------
    dev = Device(MemoryStore())
    dev.learn(TOK_E1, ["bra ka lo", "bra mi po"])
    dev.learn(TOK_E2, ["bra ka zu", "bra nu zu"])
    st = Station(device=dev, master_key=bytes(range(32)),
                 clock=iter(range(1, 10_000)).__next__)
    st.register_candidate("E001", TOK_E1, required_steps=3)
    st.register_candidate("E002", TOK_E2, required_steps=3)

    r1 = st.record_prompt("E001", TOK_E1, NIGHT, "bra ")
    r2 = st.record_prompt("E002", TOK_E2, NIGHT, "bra ")
    r3 = st.record_prompt("E002", TOK_E2, NIGHT, "bra k")
    heading("night-shift visible prompts (sealed into the chain)")
    for r in (r1, r2, r3):
        print("seq", r["seq"], r["next_words"], "state", r["snapshot_commit"][:10])

    st.delegate("DG-N1", TOK_INV, "E001", NIGHT, ["read_private", "issue_seat"])
    st.delegate("DG-N2", TOK_INV, "E002", NIGHT, ["read_private", "issue_seat"])

    heading("private prompts need a real, in-scope delegation")
    try:
        st.read_private_prompt("E001", 0, TOK_OUTSIDER)
    except DelegationError as exc:
        print("outsider refused:", exc)
    opened = st.read_private_prompt("E001", 0, TOK_INV)
    print("delegated invigilator sees counts:", opened["counts"])
    print("access-log entries:", len(st.access_log(TOK_INV)))

    # --- power off; overnight the personal table changes --------------------
    heading("power off, then overnight model change")
    dev.exit(TOK_E1)
    print("live tablet now suggests:", dev.suggest("bra "),
          "(mi gone — but the night evidence is sealed)")
    print("chain still verifies:", st.verify_report())

    # --- next day: recognise and publish ------------------------------------
    st.delegate("DG-D1", TOK_INV, "E001", DAY, ["issue_seat"])
    st.delegate("DG-D2", TOK_INV, "E002", DAY, ["issue_seat"])
    record = st.recognise_shift(NIGHT, TOK_INV)
    heading("recognition from the original exam numbers")
    print("night counts:", record["counts"])
    for no in ("E001", "E002"):
        print(no, st.progress(no)["shifts"][NIGHT])
    bulletin = st.post_bulletin(NIGHT, TOK_INV)
    print("public bulletin:", json.dumps(bulletin["scores"]))

    # --- mutation 1: reassign the owner of original evidence ----------------
    heading("mutation 1: move E001's only entry to E002")
    st.transfer_evidence(0, "E001", "E002", TOK_INV)
    st.recognise_shift(NIGHT, TOK_INV)
    for no in ("E001", "E002"):
        print(no, st.progress(no)["shifts"][NIGHT])
    # Move it back so the seat experiment starts from the original allocation.
    st.transfer_evidence(0, "E002", "E001", TOK_INV)
    st.recognise_shift(NIGHT, TOK_INV)

    # --- mutation 2: one retake seat, then a two-seat pool ------------------
    heading("mutation 2: resize the day-2 retake pool")
    st.set_retake_quota(DAY, 1)
    seat = st.issue_seat("E001", DAY, TOK_INV)
    print("pool=1 ->", seat["seat_id"], "to E001; remaining:", st.seats_remaining(DAY))
    try:
        st.issue_seat("E002", DAY, TOK_INV)
    except Exception as exc:
        print("E002 refused:", exc)
    st.revoke_seat(seat["seat_id"], TOK_INV)
    st.set_retake_quota(DAY, 2)
    print("pool=2 -> E002 seated:", st.issue_seat("E002", DAY, TOK_INV)["seat_id"],
          "remaining:", st.seats_remaining(DAY))

    heading("final ledger")
    print(json.dumps(st.seats(DAY), sort_keys=True))
    print("verification:", st.verify_report())


if __name__ == "__main__":
    main()
