"""Generic rule engine — common interfaces for all protocol analysers.

Key types
---------
Severity    — ordered enum: INFO < WARNING < ERROR < CRITICAL
Issue       — single diagnostic item produced by a rule (replaces Finding)
RuleContext — typed container of parsed data passed to every rule's evaluate()
Rule        — abstract base class; each rule is one class, one rule_id
RuleEngine  — collects Rule instances, runs them against a context
RuleResult  — outcome of running one Rule (rule metadata + its issues)

Backward compatibility
----------------------
Issue accepts the same positional arguments as the old Finding dataclass:

    Issue("WARNING", "message text")
    Issue("WARNING", "message text", "optional detail")
    Issue(Severity.ERROR, "message text", rule_id="MY_RULE")

Severity inherits str, so comparisons like ``issue.severity == "WARNING"``
continue to work without modification.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Ordered diagnostic severity levels.

    Inheriting ``str`` means every Severity value compares equal to its string
    equivalent, preserving backward compatibility with code that checks
    ``finding.severity == "WARNING"``.
    """

    INFO     = "INFO"
    WARNING  = "WARNING"
    ERROR    = "ERROR"
    CRITICAL = "CRITICAL"

    def _rank(self) -> int:
        return {"INFO": 0, "WARNING": 1, "ERROR": 2, "CRITICAL": 3}[self.value]

    def __lt__(self, other: "Severity") -> bool:          # type: ignore[override]
        return self._rank() < other._rank()

    def __le__(self, other: "Severity") -> bool:          # type: ignore[override]
        return self._rank() <= other._rank()

    def __gt__(self, other: "Severity") -> bool:          # type: ignore[override]
        return self._rank() > other._rank()

    def __ge__(self, other: "Severity") -> bool:          # type: ignore[override]
        return self._rank() >= other._rank()


# ---------------------------------------------------------------------------
# Issue  (replaces Finding across the codebase)
# ---------------------------------------------------------------------------


@dataclass
class Issue:
    """A single diagnostic item produced by a Rule.

    Positional signature is backward-compatible with the old Finding class:

        Issue("WARNING", "Something went wrong")
        Issue("WARNING", "Something went wrong", "More detail here")

    When constructing from a Rule class, use keyword args for richness:

        Issue(Severity.ERROR, "message", rule_id="IEC104_NO_PACKETS",
              packet_ref=42, protocol="IEC104", title="Short title",
              recommendation="Check X", conversation="1.1.1.1→2.2.2.2",
              timestamp="00:00:01.000")
    """

    # --- core fields (positional-compatible with old Finding) ---
    severity: Severity
    message: str
    detail: Optional[str] = None
    rule_id: str = ""
    packet_ref: Optional[int] = None    # packet/frame number the issue relates to

    # --- enriched fields (all keyword-only, all optional) ---
    protocol: Optional[str] = None      # e.g. "IEC104", "DNP3", "ICCP"
    title: Optional[str] = None         # short title (falls back to message if absent)
    timestamp: Optional[str] = None     # HH:MM:SS.mmm of the related packet
    conversation: Optional[str] = None  # e.g. "10.0.0.1:2404 → 10.0.0.2:2404"
    recommendation: Optional[str] = None  # operator action hint

    def __post_init__(self) -> None:
        # Accept bare strings for severity so old code keeps working
        if not isinstance(self.severity, Severity):
            self.severity = Severity(str(self.severity))

    # --- convenience aliases for new field names ---

    @property
    def frame_number(self) -> Optional[int]:
        """Alias for packet_ref (new preferred name)."""
        return self.packet_ref

    @property
    def description(self) -> Optional[str]:
        """Alias for detail (new preferred name)."""
        return self.detail

    @property
    def effective_title(self) -> str:
        """Return title if set, otherwise fall back to message."""
        return self.title if self.title else self.message

    @property
    def is_actionable(self) -> bool:
        """True for severities that require operator attention (WARNING and above)."""
        return self.severity >= Severity.WARNING


# Alias so existing imports of ``Finding`` from protocol modules still resolve
Finding = Issue


# ---------------------------------------------------------------------------
# Rule context  (data container passed to every rule)
# ---------------------------------------------------------------------------


@dataclass
class RuleContext:
    """Base class for protocol-specific rule contexts.

    Sub-classes add the typed packet, event, and timing collections that rules
    inspect.  The base class carries only the shared threshold configuration.
    """

    delay_threshold_ms: int = 3000

    def extra(self) -> dict[str, Any]:
        """Return arbitrary extra configuration a rule might consult."""
        return {}


# ---------------------------------------------------------------------------
# Rule ABC
# ---------------------------------------------------------------------------


class Rule(ABC):
    """Abstract base for a single analysis rule.

    Subclass this and implement ``rule_id``, ``name``, and ``evaluate()``.
    Rules are stateless — all state must come from the context argument.
    """

    @property
    @abstractmethod
    def rule_id(self) -> str:
        """Machine-readable identifier, e.g. 'IEC104_NO_PACKETS'."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short human-readable rule name, e.g. 'No IEC 104 Packets'."""

    @property
    def description(self) -> str:
        """Optional longer explanation of what this rule checks."""
        return ""

    @abstractmethod
    def evaluate(self, ctx: RuleContext) -> list[Issue]:
        """Evaluate the rule against *ctx* and return a (possibly empty) issue list."""


# ---------------------------------------------------------------------------
# RuleResult
# ---------------------------------------------------------------------------


@dataclass
class RuleResult:
    """Outcome of running one Rule."""

    rule_id: str
    rule_name: str
    issues: list[Issue] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.issues

    @property
    def highest_severity(self) -> Optional[Severity]:
        if not self.issues:
            return None
        return max(i.severity for i in self.issues)


# ---------------------------------------------------------------------------
# RuleEngine
# ---------------------------------------------------------------------------


class RuleEngine:
    """Collects Rule instances, runs them against a context, and aggregates results.

    Usage::

        engine = RuleEngine()
        engine.register(MyRule())
        engine.register(AnotherRule())
        results = engine.run(ctx)
        all_issues = engine.all_issues(ctx)
    """

    def __init__(self) -> None:
        self._rules: list[Rule] = []

    def register(self, rule: Rule) -> "RuleEngine":
        """Register *rule* and return ``self`` for fluent chaining."""
        self._rules.append(rule)
        return self

    def register_all(self, rules: list[Rule]) -> "RuleEngine":
        for r in rules:
            self.register(r)
        return self

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules)

    def run(self, ctx: RuleContext) -> list[RuleResult]:
        """Run every registered rule and return one RuleResult per rule."""
        return [
            RuleResult(r.rule_id, r.name, r.evaluate(ctx))
            for r in self._rules
        ]

    def all_issues(self, ctx: RuleContext) -> list[Issue]:
        """Run all rules and return a flat list of every Issue raised."""
        issues: list[Issue] = []
        for r in self._rules:
            issues.extend(r.evaluate(ctx))
        return issues

    def issues_at_or_above(self, ctx: RuleContext, minimum: Severity) -> list[Issue]:
        """Return only issues whose severity is >= *minimum*."""
        return [i for i in self.all_issues(ctx) if i.severity >= minimum]
