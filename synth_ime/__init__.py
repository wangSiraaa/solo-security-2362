"""synth_ime - a shareable local input method with revocable personal learning.

The device learns "what follows the previous word" from synthetic corpus
sentences.  A member's contribution can be withdrawn to the count via a sealed
compensating receipt, after which the device behaves exactly like one that
never contained that member's teaching.

``synth_ime.exam.Station`` adds the exam-office layer on top: hash-chained,
sealed records of the prompts a candidate actually saw at a reconstructable
training state, delegated-only access to private prompts, shift recognition
and a finite pool of retake seats.  See DESIGN.md and EXAM_DESIGN.md.
"""

from .engine import (  # noqa: F401
    AuthError,
    Device,
    ImeError,
    JsonStore,
    MemoryStore,
    ReplayError,
    Store,
)
from .exam import (  # noqa: F401
    ChainError,
    DelegationError,
    ExamError,
    Station,
)

__all__ = [
    "AuthError",
    "ChainError",
    "DelegationError",
    "Device",
    "ExamError",
    "ImeError",
    "JsonStore",
    "MemoryStore",
    "ReplayError",
    "Station",
    "Store",
]
