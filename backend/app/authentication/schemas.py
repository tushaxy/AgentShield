from __future__ import annotations

from enum import Enum
from typing import Iterable


class IntegrityLevel(str, Enum):
    TRUSTED_USER = "TRUSTED_USER"
    APPROVED_SYSTEM = "APPROVED_SYSTEM"
    DERIVED_MIXED = "DERIVED_MIXED"
    UNKNOWN = "UNKNOWN"
    EXTERNAL_UNTRUSTED = "EXTERNAL_UNTRUSTED"


class SensitivityLevel(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    RESTRICT = "RESTRICT"


class EdgeKind(str, Enum):
    OBSERVED_FLOW = "OBSERVED_FLOW"
    MAY_HAVE_INFLUENCED = "MAY_HAVE_INFLUENCED"


class ProvenanceStage(str, Enum):
    SOURCE = "SOURCE"
    AGENT_CONTEXT = "AGENT_CONTEXT"
    TRANSFORMATION = "TRANSFORMATION"
    MEMORY_WRITE = "MEMORY_WRITE"
    MEMORY_READ = "MEMORY_READ"
    TOOL_REQUEST = "TOOL_REQUEST"
    POLICY_DECISION = "POLICY_DECISION"
    EXECUTION = "EXECUTION"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class RiskClassification(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_INTEGRITY_RANK = {
    IntegrityLevel.TRUSTED_USER: 4,
    IntegrityLevel.APPROVED_SYSTEM: 3,
    IntegrityLevel.DERIVED_MIXED: 2,
    IntegrityLevel.UNKNOWN: 1,
    IntegrityLevel.EXTERNAL_UNTRUSTED: 0,
}

_SENSITIVITY_RANK = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.SECRET: 3,
}


def combine_integrity(levels: Iterable[IntegrityLevel]) -> IntegrityLevel:
    """Conservative lattice join: combining trusted and untrusted/mixed yields DERIVED_MIXED or lowest rank."""
    collected = list(levels)
    if not collected:
        return IntegrityLevel.UNKNOWN
    if len(set(collected)) == 1:
        return collected[0]
    min_level = min(collected, key=lambda x: _INTEGRITY_RANK[x])
    has_trusted = any(
        x in (IntegrityLevel.TRUSTED_USER, IntegrityLevel.APPROVED_SYSTEM)
        for x in collected
    )
    has_untrusted = any(
        x in (
            IntegrityLevel.EXTERNAL_UNTRUSTED,
            IntegrityLevel.DERIVED_MIXED,
            IntegrityLevel.UNKNOWN,
        )
        for x in collected
    )
    if has_trusted and has_untrusted:
        return IntegrityLevel.DERIVED_MIXED
    return min_level


def combine_sensitivity(levels: Iterable[SensitivityLevel]) -> SensitivityLevel:
    """Conservative sensitivity join: highest sensitivity dominates."""
    collected = list(levels)
    if not collected:
        return SensitivityLevel.INTERNAL
    return max(collected, key=lambda x: _SENSITIVITY_RANK[x])


def integrity_is_tainted(level: IntegrityLevel) -> bool:
    return level in (
        IntegrityLevel.EXTERNAL_UNTRUSTED,
        IntegrityLevel.DERIVED_MIXED,
        IntegrityLevel.UNKNOWN,
    )


def integrity_meets_minimum(actual: IntegrityLevel, minimum: IntegrityLevel) -> bool:
    return _INTEGRITY_RANK[actual] >= _INTEGRITY_RANK[minimum]


def sensitivity_exceeds_max(actual: SensitivityLevel, maximum: SensitivityLevel) -> bool:
    return _SENSITIVITY_RANK[actual] > _SENSITIVITY_RANK[maximum]
