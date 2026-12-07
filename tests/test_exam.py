"""Tests for the exam-office layer.

Everything runs on invented input strings.  The suite covers:

* hash-chained, sealed process records whose prompts can be re-derived from the
  embedded training-state snapshot;
* delegated-only access to a candidate's private prompts, with an access log;
* shift recognition, exam-number traceability and the limited retake seats;
* the two mutation experiments from the brief: reassigning which candidate owns
  an original piece of visible evidence, and changing the next-shift seat pool;
* power-off continuity: a station rebuilt from persisted state picks up the
  already-sealed visible experience without any personal word table.
"""

from __future__ import annotations

import base64
import json
import unittest

from synth_ime import seal
from synth_ime.engine import Device, JsonStore, MemoryStore, Store
from synth_ime.exam import (
    ChainError,
    DelegationError,
    ExamError,
    Station,
)

TOK_C1 = "1" * 64
TOK_C2 = "2" * 64
TOK_C3 = "3" * 64
TOK_PROCTOR = "p" * 64
TOK_OTHER_PROCTOR = "q" * 64
STATION_KEY = bytes((i * 7 + 3) % 256 for i in range(32))

NIGHT = "night-1"
DAY = "day-2"


class Clock:
    def __init__(self):
        self.t = 0

    def __call__(self) -> int:
        self.t += 1
        return self.t


def make_device() -> Device:
    """Shared tablet taught only with invented sentences."""
    dev = Device(MemoryStore())
    dev.learn(TOK_C1, ["bra ka lo", "bra mi po"])
    dev.learn(TOK_C2, ["bra ka zu", "bra nu zu"])
    return dev


def make_station(device: Device = None, store: Store = None) -> Station:
    return Station(store=store or MemoryStore(), device=device or make_device(),
                   master_key=STATION_KEY, clock=Clock())


class ProcessRecordTests(unittest.TestCase):
    def test_prompt_records_rederivable_from_embedded_snapshot(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=3)
        rec1 = st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        rec2 = st.record_prompt("E001", TOK_C1, NIGHT, "bra k")
        # Public header carries the observed words and a state commitment.
        self.assertEqual(rec1["next_words"], ["ka", "mi", "nu"])
        self.assertEqual(rec2["next_words"], ["ka"])
        report = st.verify_report()
        self.assertTrue(report["ok"])
        self.assertEqual(report["entries"], 2)
        # Chain is genuinely sequential.
        self.assertEqual(st.state["log"][1]["prev_hash"], st.state["log"][0]["entry_hash"])

    def test_private_payload_is_sealed_and_not_on_plaintext_state(self):
        dev = make_device()
        dev.set_current_user("E001")
        dev.local_disable("ka")  # distinctive private local-state fact
        st = make_station(device=dev)
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        blob = json.dumps(st.state)
        # The sealed payload is the only place holding the snapshot and the
        # candidate's local disabled list.
        self.assertNotIn("local_disabled", blob)
        self.assertNotIn('"snapshot"', blob)
        # The public header still exposes only the observed next-word summary.
        self.assertEqual(st.state["log"][0]["header"]["extra"]["next_words"],
                         ["mi", "nu"])

    def test_tampered_chain_entry_fails_verification(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.record_prompt("E001", TOK_C1, NIGHT, "bra k")
        # Flip a bit inside the sealed private blob.
        entry = st.state["log"][0]
        raw = bytearray(base64.b64decode(entry["header"]["sealed"]))
        raw[12] ^= 0x01
        entry["header"]["sealed"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(ChainError):
            st.verify_log()

    def test_rederivation_uses_sealed_snapshot_not_todays_table(self):
        dev = make_device()
        st = make_station(device=dev)
        st.register_candidate("E001", TOK_C1, required_steps=3)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        # Overnight the shared tablet changes: candidate 1 withdraws.
        dev.exit(TOK_C1)
        self.assertNotIn("mi", dev.suggest("bra "))
        # Verification still passes because the sealed snapshot rebuilds the
        # night state, independent of the now-different live model.
        self.assertTrue(st.verify_report()["ok"])


class DelegationTests(unittest.TestCase):
    def _station_with_delegation(self, scopes=("read_private",)):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.delegate("D1", TOK_PROCTOR, "E001", NIGHT, list(scopes))
        return st

    def test_only_delegated_invigilator_can_read_private_prompts(self):
        st = self._station_with_delegation()
        with self.assertRaises(DelegationError):
            st.read_private_prompt("E001", 0, TOK_OTHER_PROCTOR)
        payload = st.read_private_prompt("E001", 0, TOK_PROCTOR)
        self.assertEqual(payload["next_words"], ["ka", "mi", "nu"])
        self.assertIn("snapshot", payload)

    def test_wrong_shift_delegation_does_not_open(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.delegate("D1", TOK_PROCTOR, "E001", DAY, ["read_private"])
        with self.assertRaises(DelegationError):
            st.read_private_prompt("E001", 0, TOK_PROCTOR)

    def test_revoked_delegation_loses_access(self):
        st = self._station_with_delegation()
        st.revoke_delegation("D1")
        with self.assertRaises(DelegationError):
            st.read_private_prompt("E001", 0, TOK_PROCTOR)

    def test_every_private_opening_is_audited(self):
        st = self._station_with_delegation()
        st.read_private_prompt("E001", 0, TOK_PROCTOR)
        st.read_private_prompt("E001", 0, TOK_PROCTOR)
        log = st.access_log(TOK_PROCTOR)
        self.assertEqual(len(log), 2)
        self.assertEqual({e["seq"] for e in log}, {0})
        self.assertEqual({e["delegation_id"] for e in log}, {"D1"})
        with self.assertRaises(DelegationError):
            st.access_log(TOK_OTHER_PROCTOR)

    def test_candidate_token_is_required_to_record(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        with self.assertRaises(DelegationError):
            st.record_prompt("E001", TOK_C2, NIGHT, "bra ")


class RecognitionAndSeatTests(unittest.TestCase):
    def _night_station(self):
        dev = make_device()
        st = make_station(device=dev)
        st.register_candidate("E001", TOK_C1, required_steps=3)
        st.register_candidate("E002", TOK_C2, required_steps=3)
        # E001 finishes one step; E002 finishes two before power-off.
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.record_prompt("E002", TOK_C2, NIGHT, "bra ")
        st.record_prompt("E002", TOK_C2, NIGHT, "bra k")
        st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT,
                    ["read_private", "issue_seat"])
        st.delegate("D-N2", TOK_PROCTOR, "E002", NIGHT,
                    ["read_private", "issue_seat"])
        return st, dev

    def test_recognition_counts_verified_steps_and_progress_is_traceable(self):
        st, _ = self._night_station()
        record = st.recognise_shift(NIGHT, TOK_PROCTOR)
        self.assertEqual(record["counts"], {"E001": 1, "E002": 2})
        p1 = st.progress("E001")
        self.assertEqual(p1["shifts"][NIGHT],
                         {"seen": 1, "recognised": 1, "outstanding": 2,
                          "tip_hash": record["tip_hash"]})
        p2 = st.progress("E002")
        self.assertEqual(p2["shifts"][NIGHT]["outstanding"], 1)

    def test_recognition_requires_at_least_one_entry(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT, ["read_private"])
        with self.assertRaises(ExamError):
            st.recognise_shift(NIGHT, TOK_PROCTOR)

    def test_seat_requires_outstanding_steps_and_consumes_quota(self):
        st, _ = self._night_station()
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        st.set_retake_quota(DAY, 1)
        # Night delegation is shift-scoped: a day-2 mandate is needed.
        st.delegate("D-D2", TOK_PROCTOR, "E002", DAY, ["issue_seat"])
        seat = st.issue_seat("E002", DAY, TOK_PROCTOR)
        self.assertTrue(seat["seat_id"].startswith("seat-%s-" % DAY))
        self.assertEqual(st.seats_remaining(DAY), 0)
        # The last seat cannot be double-issued.
        st.delegate("D-D1", TOK_PROCTOR, "E001", DAY, ["issue_seat"])
        with self.assertRaises(ExamError):
            st.issue_seat("E001", DAY, TOK_PROCTOR)

    def test_candidate_without_outstanding_steps_cannot_take_a_seat(self):
        st, _ = self._night_station()
        st.register_candidate("E003", TOK_C3, required_steps=1)
        st.record_prompt("E003", TOK_C3, NIGHT, "bra ")
        st.delegate("D-N3", TOK_PROCTOR, "E003", NIGHT, ["read_private"])
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        st.set_retake_quota(DAY, 2)
        st.delegate("D-D3", TOK_PROCTOR, "E003", DAY, ["issue_seat"])
        with self.assertRaises(ExamError):
            st.issue_seat("E003", DAY, TOK_PROCTOR)

    def test_revoked_seat_returns_to_pool(self):
        st, _ = self._night_station()
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        st.set_retake_quota(DAY, 1)
        st.delegate("D-D2", TOK_PROCTOR, "E002", DAY, ["issue_seat"])
        seat = st.issue_seat("E002", DAY, TOK_PROCTOR)
        st.revoke_seat(seat["seat_id"], TOK_PROCTOR)
        self.assertEqual(st.seats_remaining(DAY), 1)


class MutationExperiments(unittest.TestCase):
    def _station(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=3)
        st.register_candidate("E002", TOK_C2, required_steps=3)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.record_prompt("E002", TOK_C2, NIGHT, "bra ")
        st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT, ["read_private"])
        st.delegate("D-N2", TOK_PROCTOR, "E002", NIGHT, ["read_private"])
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        return st

    def test_reassigning_evidence_owner_moves_recognised_progress(self):
        st = self._station()
        self.assertEqual(st.progress("E001")["shifts"][NIGHT]["recognised"], 1)
        self.assertEqual(st.progress("E002")["shifts"][NIGHT]["recognised"], 1)
        # Move E001's only visible entry to E002: hash chain stays intact, the
        # original owner remains visible in the custody trail.
        moved = st.transfer_evidence(0, "E001", "E002", TOK_PROCTOR)
        self.assertEqual(moved["owner"], "E002")
        self.assertEqual(st.state["log"][0]["header"]["candidate"], "E001")  # origin kept
        self.assertTrue(st.verify_report()["ok"])
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        self.assertEqual(st.progress("E001")["shifts"][NIGHT]["recognised"], 0)
        self.assertEqual(st.progress("E001")["shifts"][NIGHT]["outstanding"], 3)
        self.assertEqual(st.progress("E002")["shifts"][NIGHT]["recognised"], 2)
        self.assertEqual(st.progress("E002")["shifts"][NIGHT]["outstanding"], 1)

    def test_transfer_without_mandate_is_refused(self):
        st = self._station()
        with self.assertRaises(DelegationError):
            st.transfer_evidence(0, "E001", "E002", TOK_OTHER_PROCTOR)

    def test_evidence_can_be_transferred_again_along_custody_chain(self):
        st = self._station()
        st.register_candidate("E003", TOK_C3, required_steps=3)
        st.transfer_evidence(0, "E001", "E002", TOK_PROCTOR)
        # A second move must follow the current owner, not the origin.
        st.transfer_evidence(0, "E002", "E003", TOK_PROCTOR)
        self.assertEqual(st.owner_of(0), "E003")
        self.assertEqual(len(st.state["log"][0]["custody"]), 2)
        with self.assertRaises(ExamError):
            st.transfer_evidence(0, "E001", "E003", TOK_PROCTOR)
        self.assertTrue(st.verify_report()["ok"])

    def test_changing_seat_pool_changes_who_gets_the_last_seat(self):
        st = self._station()
        st.delegate("D-D1", TOK_PROCTOR, "E001", DAY, ["issue_seat"])
        st.delegate("D-D2", TOK_PROCTOR, "E002", DAY, ["issue_seat"])
        # Pool of one: E001 (registered first) takes it.
        st.set_retake_quota(DAY, 1)
        st.issue_seat("E001", DAY, TOK_PROCTOR)
        with self.assertRaises(ExamError):
            st.issue_seat("E002", DAY, TOK_PROCTOR)
        # Mutate the pool: shrink to zero (revoke the issued seat first), then
        # widen to two; the same person's arrangement flips with the pool.
        st.revoke_seat(st.seats(DAY)["issued"][0]["seat_id"], TOK_PROCTOR)
        st.set_retake_quota(DAY, 2)
        seat2 = st.issue_seat("E002", DAY, TOK_PROCTOR)
        self.assertEqual(seat2["exam_no"], "E002")
        self.assertEqual(st.seats_remaining(DAY), 1)
        # E001 can now also be seated.
        st.issue_seat("E001", DAY, TOK_PROCTOR)
        self.assertEqual(st.seats_remaining(DAY), 0)


class PowerOffContinuityTests(unittest.TestCase):
    def test_station_rebuilds_from_persisted_sealed_experience(self):
        import tempfile
        import os

        path = tempfile.mktemp(prefix="exam-", suffix=".json")
        try:
            dev = Device(JsonStore(path + ".device"))
            dev.learn(TOK_C1, ["bra ka lo", "bra mi po"])
            night_store = JsonStore(path)
            st = Station(store=night_store, device=dev,
                         master_key=STATION_KEY, clock=Clock())
            st.register_candidate("E001", TOK_C1, required_steps=3)
            st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
            st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT,
                        ["read_private", "issue_seat"])
            # ... power off ... next shift loads the same ledger and tablet.
            day_dev = Device(JsonStore(path + ".device"), master_key=dev._kdev)
            day_dev.exit(TOK_C1)  # overnight personal table changed
            st2 = Station(store=JsonStore(path), device=day_dev,
                          master_key=STATION_KEY, clock=Clock())
            self.assertTrue(st2.verify_report()["ok"])
            st2.recognise_shift(NIGHT, TOK_PROCTOR)
            self.assertEqual(
                st2.progress("E001")["shifts"][NIGHT]["recognised"], 1)
            st2.set_retake_quota(DAY, 1)
            st2.delegate("D-D1", TOK_PROCTOR, "E001", DAY, ["issue_seat"])
            seat = st2.issue_seat("E001", DAY, TOK_PROCTOR)
            self.assertIn("seat", seat["seat_id"])
        finally:
            for p in (path, path + ".device"):
                if os.path.exists(p):
                    os.unlink(p)

    def test_bulletin_exposes_only_recognised_numbers(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=3)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT, ["read_private"])
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        segment = st.post_bulletin(NIGHT, TOK_PROCTOR)
        self.assertEqual(segment["scores"], [{"exam_no": "E001", "recognised": 1}])
        # No private prompt material leaks through the public bulletin.
        self.assertNotIn("snapshot", str(segment))
        with self.assertRaises(DelegationError):
            st.post_bulletin(NIGHT, TOK_OTHER_PROCTOR)

    def test_reopened_station_keeps_verification_and_private_secrets(self):
        import os
        import tempfile

        path = tempfile.mktemp(prefix="exam-persist-", suffix=".json")
        try:
            store = JsonStore(path)
            st = Station(store=store, device=make_device(),
                         master_key=STATION_KEY, clock=Clock())
            st.register_candidate("E001", TOK_C1, required_steps=2)
            st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
            st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT, ["read_private"])
            with open(path, encoding="utf-8") as fh:
                on_disk = fh.read()
            self.assertNotIn("local_disabled", on_disk)

            reopened = Station(store=JsonStore(path), device=make_device(),
                               master_key=STATION_KEY, clock=Clock())
            self.assertTrue(reopened.verify_report()["ok"])
            payload = reopened.read_private_prompt("E001", 0, TOK_PROCTOR)
            self.assertEqual(payload["next_words"], ["ka", "mi", "nu"])
            with self.assertRaises(DelegationError):
                reopened.read_private_prompt("E001", 0, TOK_OTHER_PROCTOR)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_tampered_recognition_seal_is_detected(self):
        st = make_station()
        st.register_candidate("E001", TOK_C1, required_steps=2)
        st.record_prompt("E001", TOK_C1, NIGHT, "bra ")
        st.delegate("D-N1", TOK_PROCTOR, "E001", NIGHT, ["read_private"])
        st.recognise_shift(NIGHT, TOK_PROCTOR)
        blob = bytearray(base64.b64decode(st.state["recognitions"][NIGHT][0]))
        blob[-1] ^= 0x01
        st.state["recognitions"][NIGHT][0] = base64.b64encode(bytes(blob)).decode()
        with self.assertRaises(seal.SealError):
            st.progress("E001")


if __name__ == "__main__":
    unittest.main()
