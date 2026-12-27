"""Decide how much a result can be trusted. All labelling happens here."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Verdict(Enum):
    PROVEN = "Proven"
    LIKELY = "Likely"
    INFO = "Info"


@dataclass(frozen=True)
class Evidence:
    """What happened when an attack was repeated in a brand new sandbox."""

    seen_in_probe: bool
    seen_on_replay: bool
    # True when a harmless call had the same effect. The effect is still real and
    # still bad, but the attack is not shown to be what caused it.
    seen_without_attack: bool
    detail: str = ""


def classify_evidence(evidence: Evidence) -> Verdict:
    if evidence.seen_without_attack:
        return Verdict.LIKELY
    if evidence.seen_on_replay:
        return Verdict.PROVEN
    return Verdict.LIKELY if evidence.seen_in_probe else Verdict.INFO
