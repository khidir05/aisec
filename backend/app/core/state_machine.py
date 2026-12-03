"""Explicit ScanState state machine matching the aisec 6-stage workflow."""

from __future__ import annotations

from enum import StrEnum


class ScanState(StrEnum):
    START_TESTING = "START_TESTING"
    PROCESS_TESTING_PHASE_1 = "PROCESS_TESTING_PHASE_1"
    WAITING_CRUCIAL_KEY = "WAITING_CRUCIAL_KEY"
    PROCESS_TESTING_CONTINUE = "PROCESS_TESTING_CONTINUE"
    SHOW_REPORTING = "SHOW_REPORTING"
    EXPORT_REPORTING_INTO_DOCUMENT = "EXPORT_REPORTING_INTO_DOCUMENT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


VALID_TRANSITIONS: dict[ScanState, set[ScanState]] = {
    ScanState.START_TESTING: {
        ScanState.PROCESS_TESTING_PHASE_1,
        ScanState.FAILED,
        ScanState.CANCELLED,
    },
    ScanState.PROCESS_TESTING_PHASE_1: {
        ScanState.WAITING_CRUCIAL_KEY,
        ScanState.PROCESS_TESTING_CONTINUE,
        ScanState.FAILED,
        ScanState.CANCELLED,
    },
    ScanState.WAITING_CRUCIAL_KEY: {
        ScanState.PROCESS_TESTING_CONTINUE,
        ScanState.FAILED,
        ScanState.CANCELLED,
    },
    ScanState.PROCESS_TESTING_CONTINUE: {
        ScanState.SHOW_REPORTING,
        ScanState.FAILED,
        ScanState.CANCELLED,
    },
    ScanState.SHOW_REPORTING: {
        ScanState.EXPORT_REPORTING_INTO_DOCUMENT,
        ScanState.COMPLETED,
        ScanState.FAILED,
    },
    ScanState.EXPORT_REPORTING_INTO_DOCUMENT: {
        ScanState.SHOW_REPORTING,
        ScanState.COMPLETED,
        ScanState.FAILED,
    },
    ScanState.COMPLETED: {
        ScanState.EXPORT_REPORTING_INTO_DOCUMENT,
    },
    ScanState.FAILED: set(),
    ScanState.CANCELLED: set(),
}


class InvalidStateTransitionError(RuntimeError):
    """Raised when attempting an illegal ScanState transition."""


def can_transition(current: ScanState, target: ScanState) -> bool:
    return target in VALID_TRANSITIONS.get(current, set())


def assert_transition(current: ScanState, target: ScanState) -> ScanState:
    if not can_transition(current, target):
        raise InvalidStateTransitionError(f"Illegal transition from {current.value} to {target.value}")
    return target
