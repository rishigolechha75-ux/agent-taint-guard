"""Security labels: integrity and confidentiality attached to every value.

A label answers two questions about a piece of data:

* Integrity: could an attacker have influenced it?  ``trusted`` data comes
  only from the user or from trusted stores; ``untrusted`` data came from
  something an outsider can write to (an external email, a web page, a
  downloaded file).
* Confidentiality: who may read it?  ``readers`` is either ``None`` (public)
  or a frozen set of principals.  A principal is an email address
  (``bob@team.test``) or a whole domain written as ``@team.test``.

Labels form a lattice.  Combining two values (``join``) gives the most
restrictive label: untrusted if either input is untrusted, and readable only
by principals allowed to read *both* inputs.  This is the rule every
information-flow-control system is built on: derived data is at least as
tainted and at least as secret as everything it was derived from.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, FrozenSet, Iterable, Optional

TRUSTED = "trusted"
UNTRUSTED = "untrusted"


def _domain(principal: str) -> str:
    """Return ``@domain`` for an address, or the input if it already is one."""
    if principal.startswith("@"):
        return principal
    return "@" + principal.split("@", 1)[1] if "@" in principal else principal


def principal_allowed(principal: str, readers: Optional[FrozenSet[str]]) -> bool:
    """True if ``principal`` may read data whose reader set is ``readers``."""
    if readers is None:
        return True
    return principal in readers or _domain(principal) in readers


def _intersect(a: Optional[FrozenSet[str]], b: Optional[FrozenSet[str]]) -> Optional[FrozenSet[str]]:
    """Intersect two reader sets, understanding ``None`` and domain entries.

    An address survives if both sides allow it; a domain entry survives if
    both sides allow the whole domain.  An address allowed on one side only
    via its domain is kept as the explicit address.
    """
    if a is None:
        return b
    if b is None:
        return a
    out = set()
    for p in a | b:
        if p.startswith("@"):
            if p in a and p in b:
                out.add(p)
        elif principal_allowed(p, a) and principal_allowed(p, b):
            out.add(p)
    return frozenset(out)


@dataclass(frozen=True)
class Label:
    """Integrity + confidentiality + provenance for one value."""

    integrity: str = TRUSTED
    readers: Optional[FrozenSet[str]] = None
    sources: FrozenSet[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if self.integrity not in (TRUSTED, UNTRUSTED):
            raise ValueError(f"bad integrity {self.integrity!r}")

    @property
    def trusted(self) -> bool:
        return self.integrity == TRUSTED

    @property
    def public(self) -> bool:
        return self.readers is None

    def join(self, *others: "Label") -> "Label":
        """Least upper bound: the label of data derived from all inputs."""
        integ = self.integrity
        readers = self.readers
        sources = set(self.sources)
        for o in others:
            if o.integrity == UNTRUSTED:
                integ = UNTRUSTED
            readers = _intersect(readers, o.readers)
            sources |= o.sources
        return Label(integ, readers, frozenset(sources))

    def can_flow_to(self, principal: str) -> bool:
        return principal_allowed(principal, self.readers)

    def describe(self) -> dict:
        return {
            "integrity": self.integrity,
            "readers": "public" if self.readers is None else sorted(self.readers),
            "sources": sorted(self.sources),
        }


def user_label() -> Label:
    """Label for literals typed by the user: trusted and public."""
    return Label(TRUSTED, None, frozenset({"user"}))


def make_label(trusted: bool, readers: Optional[Iterable[str]], source: str) -> Label:
    return Label(
        TRUSTED if trusted else UNTRUSTED,
        None if readers is None else frozenset(readers),
        frozenset({source}),
    )


@dataclass(frozen=True)
class Labeled:
    """A value together with its label."""

    value: Any
    label: Label

    def text(self) -> str:
        """Render the value as the text an LLM would see in its context."""
        return render(self.value)


def render(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(f"{k}: {render(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return "\n---\n".join(render(v) for v in value)
    return "" if value is None else str(value)
