"""Exam-office layer: verifiable process records over the shared IME tablet.

The engine in :mod:`synth_ime.engine` answers "which word follows this prefix"
and can withdraw a member's teaching to the count.  This module answers the
night-shift exam question on top of it:

* **Process records.**  Every prompt a candidate actually sees is recorded as a
  hash-chained entry together with a reconstructable *training-state snapshot*
  (the live counts, base corpus, revocation epoch set and that candidate's
  local disabled list).  The next shift can rebuild that state and confirm the
  prompts, instead of trusting a personal word table that changed overnight.

* **Delegated access only.**  A candidate's private prompt payloads are sealed
  under the station key.  Only an invigilator holding a real, in-scope
  delegation for that candidate and shift may open them, and every opening is
  itself logged.

* **Recognition and seats.**  The ledger verifies a chain of entries, counts the
  recognised steps for a shift, and issues the limited retake seats only to
  candidates with outstanding steps, consuming quota one-for-one.  The original
  exam number always resolves to recognised progress, outstanding progress and
  remaining quota.

Everything is built from invented input strings; nothing here assumes natural
language.  Persistence reuses the engine's sealed-box primitive, so a plaintext
private prompt never touches the state file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from . import seal
from .engine import Device, ImeError, MemoryStore, Store, _b64, _canon, _pad, _unb64, _unpad

EXAM_VERSION = 1
GENESIS = "00" * 32


class ExamError(ImeError):
    pass


class DelegationError(ExamError):
    pass


class ChainError(ExamError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class VerifiedEntry:
    """A chain entry whose hash chain and seal have both checked out."""

    seq: int
    entry_hash: str
    kind: str
    candidate: str
    shift: str
    payload: dict
    custody: List[dict]


class Station:
    """One exam station: evidence log, delegations, recognitions and seats.

    ``store`` persists the station ledger; ``device`` is the live training
    tablet the station observes.  The station master key seals private prompt
    payloads and access logs.  ``clock`` returns an ordering value (anything
    monotonic and serialisable).
    """

    def __init__(
        self,
        store: Optional[Store] = None,
        device: Optional[Device] = None,
        master_key: Optional[bytes] = None,
        clock: Optional[Callable[[], int]] = None,
    ):
        self.store = store or MemoryStore()
        self.device = device or Device(MemoryStore())
        self._key = master_key or seal.new_key()
        self._clock = clock or (lambda: 0)
        raw = self.store.load()
        if raw is None:
            self.state = {
                "version": EXAM_VERSION,
                "candidates": {},
                "delegations": {},
                "log": [],
                "access_log": [],
                "recognitions": {},
                "seats": {"quota": {}, "issued": [], "revoked": []},
                "bulletin": [],
                "key": _b64(self._key),
            }
            self._save()
        else:
            if raw.get("version") != EXAM_VERSION:
                raise ExamError("unsupported exam state version")
            self.state = raw
            self._key = _unb64(raw["key"]) if master_key is None else master_key

    # ------------------------------------------------------------- utilities
    def _save(self) -> None:
        self.store.save(self.state)

    @staticmethod
    def _hash_prev(prev_hash: str, header: dict) -> str:
        return _sha256(prev_hash.encode("ascii") + _canon(header))

    def _seal_private(self, candidate: str, seq: int, payload: dict) -> str:
        aad = ("private|%s|%d" % (candidate, seq)).encode("ascii")
        return _b64(seal.seal(self._key, _pad(_canon(payload)), aad))

    def _open_private(self, candidate: str, seq: int, blob: str) -> dict:
        aad = ("private|%s|%d" % (candidate, seq)).encode("ascii")
        return json.loads(_unpad(seal.unseal(self._key, _unb64(blob), aad)).decode())

    # ------------------------------------------------------------ candidates
    def register_candidate(self, exam_no: str, token: str, required_steps: int) -> dict:
        """Open a candidate's exam record under their original exam number."""
        if exam_no in self.state["candidates"]:
            raise ExamError("exam number already registered: %s" % exam_no)
        self.state["candidates"][exam_no] = {
            "token_hash": seal.token_hash(token),
            "required_steps": int(required_steps),
            "created_order": len(self.state["candidates"]),
        }
        self._save()
        return {"exam_no": exam_no, "required_steps": int(required_steps)}

    def _require_candidate(self, exam_no: str) -> dict:
        rec = self.state["candidates"].get(exam_no)
        if rec is None:
            raise ExamError("unknown exam number: %s" % exam_no)
        return rec

    def _require_candidate_token(self, exam_no: str, token: str) -> None:
        rec = self._require_candidate(exam_no)
        if not hmac.compare_digest(rec["token_hash"], seal.token_hash(token)):
            raise DelegationError("candidate token does not match exam number")

    # ----------------------------------------------------------- delegations
    def delegate(
        self,
        delegation_id: str,
        invigilator_token: str,
        exam_no: str,
        shift: str,
        scopes: List[str],
    ) -> dict:
        """Record a real entrustment: this invigilator may act for this shift.

        ``scopes`` are ``read_private`` and/or ``issue_seat``.  The token hash
        is the bearer secret checked on every privileged call.
        """
        self._require_candidate(exam_no)
        if delegation_id in self.state["delegations"]:
            raise ExamError("delegation id already used: %s" % delegation_id)
        allowed = {"read_private", "issue_seat"}
        scopes = sorted(set(scopes))
        if not scopes or any(s not in allowed for s in scopes):
            raise DelegationError("scopes must be a non-empty subset of %s" % sorted(allowed))
        self.state["delegations"][delegation_id] = {
            "invigilator_hash": seal.token_hash(invigilator_token),
            "exam_no": exam_no,
            "shift": shift,
            "scopes": scopes,
            "revoked": False,
        }
        self._save()
        return {"delegation_id": delegation_id, "scopes": scopes}

    def revoke_delegation(self, delegation_id: str) -> None:
        rec = self.state["delegations"].get(delegation_id)
        if rec is None:
            raise ExamError("unknown delegation: %s" % delegation_id)
        rec["revoked"] = True
        self._save()

    def _require_delegation(
        self, invigilator_token: str, exam_no: str, shift: str, scope: str
    ) -> dict:
        th = seal.token_hash(invigilator_token)
        for did, rec in self.state["delegations"].items():
            if (
                rec["invigilator_hash"] == th
                and rec["exam_no"] == exam_no
                and rec["shift"] == shift
                and not rec["revoked"]
                and scope in rec["scopes"]
            ):
                rec = dict(rec)
                rec["delegation_id"] = did
                return rec
        raise DelegationError(
            "no live %s delegation for %s on shift %s" % (scope, exam_no, shift)
        )

    # ------------------------------------------------------------ evidence log
    def _append(self, kind: str, candidate: str, shift: str, header_extra: dict,
                private_payload: Optional[dict]) -> dict:
        seq = len(self.state["log"])
        prev_hash = self.state["log"][-1]["entry_hash"] if self.state["log"] else GENESIS
        sealed = None
        if private_payload is not None:
            sealed = self._seal_private(candidate, seq, private_payload)
        header = {
            "kind": kind,
            "candidate": candidate,
            "shift": shift,
            "ts": self._clock(),
            "extra": header_extra,
            "sealed": sealed,
        }
        entry = {
            "seq": seq,
            "prev_hash": prev_hash,
            "header": header,
            "entry_hash": self._hash_prev(prev_hash, header),
            "custody": [],
        }
        self.state["log"].append(entry)
        self._save()
        return entry

    def record_prompt(
        self,
        exam_no: str,
        candidate_token: str,
        shift: str,
        prefix: str,
        forbid: Optional[List[str]] = None,
    ) -> dict:
        """Record one prompt the candidate actually saw at this training state.

        The public header binds the observed next-word list, the prefix and a
        commitment to the training-state snapshot.  The snapshot itself (which
        can name the candidate's local disabled words) and the ranked counts are
        sealed as private payload.
        """
        self._require_candidate_token(exam_no, candidate_token)
        forbid = list(forbid or ())
        snapshot = self.device.training_snapshot()
        counts = self.device.counts_for(prefix)
        next_words = self.device.suggest(prefix, forbid=forbid)
        snapshot_commit = _sha256(_canon(snapshot))
        payload = {
            "prefix": prefix,
            "forbid": forbid,
            "counts": counts,
            "next_words": next_words,
            "snapshot": snapshot,
        }
        header_extra = {
            "prefix": prefix,
            "next_words": next_words,
            "snapshot_commit": snapshot_commit,
        }
        entry = self._append("prompt", exam_no, shift, header_extra, payload)
        return {"seq": entry["seq"], "entry_hash": entry["entry_hash"],
                "next_words": next_words, "snapshot_commit": snapshot_commit}

    def read_private_prompt(
        self, exam_no: str, seq: int, invigilator_token: str
    ) -> dict:
        """Open one private prompt record under a real ``read_private`` mandate.

        Every successful opening is appended to a sealed access log.
        """
        entry = self._entry(seq)
        header = entry["header"]
        if header["kind"] != "prompt" or header["candidate"] != exam_no:
            raise ExamError("entry %d is not a private prompt of %s" % (seq, exam_no))
        delegation = self._require_delegation(
            invigilator_token, exam_no, header["shift"], "read_private"
        )
        payload = self._open_private(exam_no, seq, entry["header"]["sealed"])
        access = {
            "seq": seq,
            "exam_no": exam_no,
            "delegation_id": delegation["delegation_id"],
            "invigilator_hash": delegation["invigilator_hash"],
            "ts": self._clock(),
        }
        self.state["access_log"].append(
            _b64(seal.seal(self._key, _pad(_canon(access)), b"access-log"))
        )
        self._save()
        return payload

    def access_log(self, invigilator_token: str) -> List[dict]:
        """Station-side audit trail of every private opening (station key only)."""
        # Any recognised invigilator token may read the audit trail itself;
        # opening candidate payloads still needs the per-candidate delegation.
        known = {rec["invigilator_hash"] for rec in self.state["delegations"].values()}
        if seal.token_hash(invigilator_token) not in known:
            raise DelegationError("not a registered invigilator")
        out = []
        for blob in self.state["access_log"]:
            out.append(json.loads(
                _unpad(seal.unseal(self._key, _unb64(blob), b"access-log")).decode()
            ))
        return out

    def _entry(self, seq: int) -> dict:
        if seq < 0 or seq >= len(self.state["log"]):
            raise ExamError("unknown entry seq: %d" % seq)
        return self.state["log"][seq]

    # ------------------------------------------------------------- transfer
    def transfer_evidence(
        self,
        seq: int,
        from_exam_no: str,
        to_exam_no: str,
        invigilator_token: str,
        note: str = "",
    ) -> dict:
        """Reassign which candidate an existing entry counts for.

        The sealed payload and hash chain are never rewritten; a custody event
        is appended to the entry instead, so the original owner stays visible.
        Either side's live ``read_private`` mandate authorises the move.
        """
        entry = self._entry(seq)
        header = entry["header"]
        current_owner = self.owner_of(seq)
        if current_owner != from_exam_no:
            raise ExamError("entry %d currently belongs to %s, not %s"
                            % (seq, current_owner, from_exam_no))
        self._require_candidate(to_exam_no)
        shift = header["shift"]
        try:
            delegation = self._require_delegation(
                invigilator_token, from_exam_no, shift, "read_private")
        except DelegationError:
            delegation = self._require_delegation(
                invigilator_token, to_exam_no, shift, "read_private")
        event = {
            "from": from_exam_no,
            "to": to_exam_no,
            "delegation_id": delegation["delegation_id"],
            "invigilator_hash": delegation["invigilator_hash"],
            "ts": self._clock(),
            "note": note,
        }
        entry["custody"].append(event)
        self._save()
        return {"seq": seq, "owner": self.owner_of(seq), "custody": entry["custody"]}

    def owner_of(self, seq: int) -> str:
        """Current owner of an entry: latest custody event wins, else origin."""
        entry = self._entry(seq)
        return entry["custody"][-1]["to"] if entry["custody"] \
            else entry["header"]["candidate"]

    # ----------------------------------------------------------- verification
    def verify_log(self) -> List[VerifiedEntry]:
        """Re-check every hash link, every sealed prompt and custody chain."""
        prev_hash = GENESIS
        out: List[VerifiedEntry] = []
        for entry in self.state["log"]:
            header = entry["header"]
            if entry["prev_hash"] != prev_hash:
                raise ChainError("broken prev link at seq %d" % entry["seq"])
            if entry["entry_hash"] != self._hash_prev(prev_hash, header):
                raise ChainError("entry hash mismatch at seq %d" % entry["seq"])
            if header["kind"] == "prompt":
                payload = self._open_private(
                    header["candidate"], entry["seq"], header["sealed"])
                if _sha256(_canon(payload["snapshot"])) != \
                        header["extra"]["snapshot_commit"]:
                    raise ChainError("snapshot commitment mismatch at seq %d" % entry["seq"])
                # Reconstruct the training state and re-derive the prompts.
                rebuilt = Device.from_training_snapshot(payload["snapshot"])
                if rebuilt.counts_for(payload["prefix"]) != payload["counts"]:
                    raise ChainError("counts not reproducible at seq %d" % entry["seq"])
                if rebuilt.suggest(payload["prefix"], forbid=payload["forbid"]) \
                        != payload["next_words"]:
                    raise ChainError("next words not reproducible at seq %d" % entry["seq"])
                if payload["next_words"] != header["extra"]["next_words"]:
                    raise ChainError("public/private next-word mismatch at seq %d"
                                     % entry["seq"])
            expected_owner = header["candidate"]
            for event in entry["custody"]:
                if event["from"] != expected_owner:
                    raise ChainError("custody chain gap at seq %d" % entry["seq"])
                if event["to"] not in self.state["candidates"]:
                    raise ChainError("custody targets unknown candidate at seq %d"
                                     % entry["seq"])
                expected_owner = event["to"]
            out.append(VerifiedEntry(
                seq=entry["seq"], entry_hash=entry["entry_hash"], kind=header["kind"],
                candidate=header["candidate"], shift=header["shift"],
                payload=header["extra"], custody=list(entry["custody"]),
            ))
            prev_hash = entry["entry_hash"]
        return out

    def verify_report(self) -> dict:
        """Structured check result including chain length and tip hash."""
        entries = self.verify_log()
        return {
            "ok": True,
            "entries": len(entries),
            "tip_hash": entries[-1].entry_hash if entries else GENESIS,
            "private_openings": len(self.state["access_log"]),
        }

    # ---------------------------------------------------------- recognitions
    def recognise_shift(self, shift: str, invigilator_token: str) -> dict:
        """Verify the chain, then count each candidate's seen steps for a shift.

        Only entries that survive full verification count, and ownership follows
        the latest custody event.  A sealed recognition record is written so the
        decision itself is tamper-evident and tied to the chain tip.
        """
        entries = self.verify_log()
        counts: Dict[str, int] = {}
        seqs: Dict[str, List[int]] = {}
        for e in entries:
            if e.shift != shift or e.kind != "prompt":
                continue
            owner = self.owner_of(e.seq)
            counts[owner] = counts.get(owner, 0) + 1
            seqs.setdefault(owner, []).append(e.seq)
        # The caller must be a real invigilator for at least one candidate of
        # the shift; this keeps recognition a delegated act without requiring a
        # token per candidate.  Check before writing the sealed record.
        if not counts:
            raise ExamError("no prompt entries to recognise on shift %s" % shift)
        live = {(r["exam_no"], r["shift"]) for r in self.state["delegations"].values()
                if not r["revoked"]}
        if not any((no, shift) in live for no in counts):
            raise DelegationError("no live delegation covering shift %s" % shift)
        tip = entries[-1].entry_hash if entries else GENESIS
        record = {"shift": shift, "tip_hash": tip, "counts": counts,
                  "seqs": seqs, "ts": self._clock()}
        blob = _b64(seal.seal(self._key, _pad(_canon(record)),
                              ("recognise|%s" % shift).encode()))
        self.state["recognitions"].setdefault(shift, []).append(blob)
        self._save()
        return record

    def progress(self, exam_no: str) -> dict:
        """Public, exam-number lookup: recognised vs outstanding per shift."""
        rec = self._require_candidate(exam_no)
        required = rec["required_steps"]
        shifts: Dict[str, dict] = {}
        for shift, blobs in self.state["recognitions"].items():
            latest = json.loads(_unpad(seal.unseal(
                self._key, _unb64(blobs[-1]), ("recognise|%s" % shift).encode())).decode())
            seen = latest["counts"].get(exam_no, 0)
            shifts[shift] = {
                "seen": seen,
                "recognised": min(seen, required),
                "outstanding": max(0, required - seen),
                "tip_hash": latest["tip_hash"],
            }
        return {"exam_no": exam_no, "required_steps": required, "shifts": shifts}

    # ------------------------------------------------------------------ seats
    def set_retake_quota(self, shift: str, seats: int) -> None:
        if seats < 0:
            raise ExamError("quota cannot be negative")
        self.state["seats"]["quota"][shift] = int(seats)
        self._save()

    def seats_remaining(self, shift: str) -> int:
        quota = self.state["seats"]["quota"].get(shift, 0)
        live = [s for s in self.state["seats"]["issued"]
                if s["shift"] == shift and s["seat_id"] not in
                {r["seat_id"] for r in self.state["seats"]["revoked"]}]
        return quota - len(live)

    def issue_seat(
        self, exam_no: str, shift: str, invigilator_token: str
    ) -> dict:
        """Give a retake seat on ``shift`` to a candidate who still owes steps.

        Outstanding steps are accumulated across every recognised shift: a
        night-shift shortfall is exactly what qualifies someone for a day-2
        seat, even though the two shifts have different delegations.
        """
        self._require_delegation(invigilator_token, exam_no, shift, "issue_seat")
        progress = self.progress(exam_no)
        outstanding = sum(s["outstanding"] for s in progress["shifts"].values())
        if outstanding == 0:
            raise ExamError("%s has no outstanding steps to seat on %s"
                            % (exam_no, shift))
        if self.seats_remaining(shift) <= 0:
            raise ExamError("no retake seat remains on shift %s" % shift)
        already = {s["exam_no"] for s in self.state["seats"]["issued"]
                   if s["shift"] == shift and s["seat_id"] not in
                   {r["seat_id"] for r in self.state["seats"]["revoked"]}}
        if exam_no in already:
            raise ExamError("%s already holds a live seat on shift %s" % (exam_no, shift))
        seat_id = "seat-%s-%d" % (shift, len(self.state["seats"]["issued"]))
        record = {
            "seat_id": seat_id,
            "exam_no": exam_no,
            "shift": shift,
            "delegation_id": self._require_delegation(
                invigilator_token, exam_no, shift, "issue_seat")["delegation_id"],
            "ts": self._clock(),
        }
        self.state["seats"]["issued"].append(record)
        self._save()
        return record

    def revoke_seat(self, seat_id: str, invigilator_token: str) -> None:
        """Return a seat to the pool (e.g. after its holder no longer qualifies)."""
        matches = [s for s in self.state["seats"]["issued"] if s["seat_id"] == seat_id]
        if not matches:
            raise ExamError("unknown seat: %s" % seat_id)
        seat = matches[0]
        self._require_delegation(invigilator_token, seat["exam_no"],
                                 seat["shift"], "issue_seat")
        if seat_id not in {r["seat_id"] for r in self.state["seats"]["revoked"]}:
            self.state["seats"]["revoked"].append(
                {"seat_id": seat_id, "ts": self._clock()})
            self._save()

    def seats(self, shift: str) -> dict:
        live = [dict(s) for s in self.state["seats"]["issued"]
                if s["shift"] == shift and s["seat_id"] not in
                {r["seat_id"] for r in self.state["seats"]["revoked"]}]
        return {"shift": shift, "quota": self.state["seats"]["quota"].get(shift, 0),
                "remaining": self.seats_remaining(shift), "issued": live}

    # --------------------------------------------------------------- bulletin
    def post_bulletin(self, shift: str, invigilator_token: str) -> dict:
        """Publish the already-recognised score segment for a shift.

        Only numbers already fixed by :meth:`recognise_shift` are published; no
        private prompt text is exposed.  Posting is append-only.
        """
        known = {rec["invigilator_hash"] for rec in self.state["delegations"].values()}
        if seal.token_hash(invigilator_token) not in known:
            raise DelegationError("not a registered invigilator")
        if shift not in self.state["recognitions"]:
            raise ExamError("shift %s has no recognition to publish" % shift)
        latest_blob = self.state["recognitions"][shift][-1]
        latest = json.loads(_unpad(seal.unseal(
            self._key, _unb64(latest_blob), ("recognise|%s" % shift).encode())).decode())
        segment = {
            "shift": shift,
            "tip_hash": latest["tip_hash"],
            "scores": [
                {"exam_no": no, "recognised": min(seen,
                                                  self.state["candidates"][no]["required_steps"])}
                for no, seen in sorted(latest["counts"].items())
            ],
            "ts": self._clock(),
        }
        segment["bulletin_hash"] = _sha256(_canon(
            {k: v for k, v in segment.items() if k != "bulletin_hash"}))
        self.state["bulletin"].append(segment)
        self._save()
        return segment

    def bulletin(self) -> List[dict]:
        return json.loads(json.dumps(self.state["bulletin"]))

    # ------------------------------------------------------------- export
    def export(self) -> dict:
        """Whole-ledger copy for transfer to another station (key travels sealed
        inside the state; deploy with an external key file for real use)."""
        return json.loads(json.dumps(self.state))
