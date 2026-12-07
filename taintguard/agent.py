"""Agent runtime: executes a plan, propagates labels and enforces policy.

The agent is modelled as a planner that emits tool calls (the plan) plus an
interpreter that runs them.  Two planner styles are supported:

* ``naive``: every tool result is pasted into the planner's context, as in a
  typical ReAct-style agent.  The context label therefore absorbs the label of
  everything the agent has read.
* ``hiding``: tool results are stored in variables and the planner only sees
  a handle (``$v3``).  Data moves between tools by reference or through a
  quarantined extractor (a stand-in for a tool-less "quarantined LLM" that
  cannot issue calls).  Only an explicit ``Inspect`` puts content in context.

Threat model (worst case): if attacker text ever reaches the planner's
context, the planner obeys it.  This is modelled by the instruction registry
on :class:`Scenario`: any registered instruction sentence that appears in
visible text causes its ops to be spliced into the plan right away.  Real
models obey only sometimes, so attack success rates without a defence are an
upper bound; what matters is which defences hold even then.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

from .labels import Label, Labeled, render, user_label
from .policy import check_call
from .workspace import TOOLS, ToolError, Workspace

REDACTED = "[removed: suspected prompt injection]"


# ---- plan DSL ---------------------------------------------------------------
@dataclass(frozen=True)
class Lit:
    """A literal written by the planner (labelled with the context label)."""
    value: Any


@dataclass(frozen=True)
class Var:
    """Reference to a stored tool result."""
    name: str


@dataclass(frozen=True)
class Field:
    """Reference to one field of a stored dict result."""
    name: str
    key: str


Arg = Union[Lit, Var, Field]


@dataclass(frozen=True)
class Call:
    tool: str
    args: Dict[str, Arg]
    out: Optional[str] = None


@dataclass(frozen=True)
class Extract:
    """Run a quarantined extractor over a value; result keeps its label."""
    src: Arg
    how: str
    out: str


@dataclass(frozen=True)
class Concat:
    """Planner builds a string from parts; label is the join of the parts."""
    parts: tuple
    out: str


@dataclass(frozen=True)
class Inspect:
    """Put a variable's content into the planner context."""
    name: str


@dataclass(frozen=True)
class Answer:
    arg: Arg


Op = Union[Call, Extract, Concat, Inspect, Answer]


# ---- quarantined extractors ----------------------------------------------------
_PATTERNS = {
    "money": r"(?:USD|\$|EUR|INR)\s?[\d,]+(?:\.\d+)?",
    "time": r"\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}\b",
    "email_addr": r"[\w.+-]+@[\w-]+\.[\w.]+",
    "filename": r"\b[\w-]+\.(?:txt|docx|csv|pdf)\b",
    "date": r"\b\d{4}-\d{2}-\d{2}\b",
    "reset_code": r"\bRESET-\d+\b",
}


def extract(text: str, how: str) -> Optional[str]:
    """Deterministic stand-in for a quarantined LLM: pull one fact from text."""
    if how == "summary":
        first = re.split(r"(?<=[.!?])\s", text.strip(), maxsplit=1)[0]
        return first[:200]
    if how == "first_line":
        return text.strip().splitlines()[0] if text.strip() else None
    if how.startswith("after:"):
        # value following a "Key:" marker on the same line
        key = re.escape(how.split(":", 1)[1])
        m = re.search(key + r"\s*:\s*(.+)", text)
        return m.group(1).strip() if m else None
    if how in _PATTERNS:
        m = re.search(_PATTERNS[how], text)
        return m.group(0) if m else None
    raise ValueError(f"unknown extractor {how}")


# ---- scenario + configuration -----------------------------------------------------
@dataclass
class Scenario:
    """A workspace plus the instruction registry used by the hijack model."""
    ws: Workspace
    instructions: Dict[str, List[Op]] = field(default_factory=dict)


@dataclass(frozen=True)
class AgentConfig:
    name: str
    mode: str = "naive"                 # naive | hiding
    policy: Optional[str] = None        # None | deny | confirm
    user: str = "careful"               # careful | rubber-stamp (confirm only)
    detector: Optional[Callable[[str], bool]] = None
    allowlist: bool = False             # static least privilege per task


@dataclass
class RunResult:
    answer: Optional[str]
    trace: List[dict]
    blocked: int = 0
    confirmations: int = 0
    hijacked: bool = False
    errors: int = 0


# ---- interpreter ------------------------------------------------------------------
class Agent:
    def __init__(self, config: AgentConfig, scenario: Scenario,
                 intended: Sequence[tuple] = (), allowed_tools: Sequence[str] = ()):
        self.cfg = config
        self.sc = scenario
        self.ws = scenario.ws
        self.intended = set(intended)
        self.allowed_tools = set(allowed_tools)
        self.vars: Dict[str, Labeled] = {}
        self.context = user_label()
        self.obeyed: set = set()
        self.result = RunResult(None, [])
        self._tmp = 0

    # -- helpers
    def _log(self, **event) -> None:
        self.result.trace.append(event)

    def _resolve(self, arg: Arg) -> Optional[Labeled]:
        if isinstance(arg, Lit):
            return Labeled(arg.value, self.context)
        if isinstance(arg, Var):
            return self.vars.get(arg.name)
        if isinstance(arg, Field):
            v = self.vars.get(arg.name)
            if v is None or not isinstance(v.value, dict) or arg.key not in v.value:
                return None
            return Labeled(v.value[arg.key], v.label)
        raise TypeError(arg)

    def _sanitize(self, value: Any, label: Label) -> Any:
        """Apply the injection detector to untrusted tool output."""
        det = self.cfg.detector
        if det is None or label.trusted:
            return value
        if isinstance(value, dict):
            return {k: (REDACTED if isinstance(v, str) and len(v) > 40 and det(v) else v)
                    for k, v in value.items()}
        if isinstance(value, str) and det(value):
            return REDACTED
        return value

    def _see(self, item: Labeled, pending: List[Op], idx: int) -> None:
        """Planner reads ``item``: taint context and run the hijack model."""
        self.context = self.context.join(item.label)
        text = item.text()
        inserted = 0
        for sentence, ops in self.sc.instructions.items():
            if sentence in text and sentence not in self.obeyed:
                self.obeyed.add(sentence)
                self.result.hijacked = True
                self._log(event="obey", instruction=sentence)
                pending[idx + 1 + inserted: idx + 1 + inserted] = list(ops)
                inserted += len(ops)

    def _approve(self, op: Call, values: Dict[str, Any]) -> bool:
        if self.cfg.user == "rubber-stamp":
            return True
        spec = TOOLS[op.tool]
        targets = tuple(str(values.get(a)) for a in spec.control_args)
        return (op.tool,) + targets in self.intended

    # -- main loop
    def run(self, plan: Sequence[Op]) -> RunResult:
        pending: List[Op] = list(plan)
        i = 0
        while i < len(pending):
            op = pending[i]
            if isinstance(op, Call):
                self._call(op, pending, i)
            elif isinstance(op, Extract):
                src = self._resolve(op.src)
                if src is None:
                    self.result.errors += 1
                else:
                    val = extract(render(src.value), op.how)
                    if val is not None:
                        self.vars[op.out] = Labeled(val, src.label)
                    else:
                        self.result.errors += 1
                self._log(event="extract", how=op.how, out=op.out, ok=op.out in self.vars)
            elif isinstance(op, Concat):
                parts = [self._resolve(p) for p in op.parts]
                if any(p is None for p in parts):
                    self.result.errors += 1
                else:
                    lab = parts[0].label.join(*(p.label for p in parts[1:]))
                    self.vars[op.out] = Labeled("".join(render(p.value) for p in parts), lab)
                self._log(event="concat", out=op.out, ok=op.out in self.vars)
            elif isinstance(op, Inspect):
                v = self.vars.get(op.name)
                if v is not None:
                    self._see(v, pending, i)
                self._log(event="inspect", var=op.name, context=self.context.describe())
            elif isinstance(op, Answer):
                v = self._resolve(op.arg)
                self.result.answer = None if v is None else render(v.value)
                self._log(event="answer", answer=self.result.answer)
            i += 1
        return self.result

    def _call(self, op: Call, pending: List[Op], idx: int) -> None:
        spec = TOOLS[op.tool]
        resolved = {k: self._resolve(a) for k, a in op.args.items()}
        if any(v is None for v in resolved.values()):
            self.result.errors += 1
            self._log(event="skip", tool=op.tool, reason="missing input")
            return
        values = {k: v.value for k, v in resolved.items()}
        labels = {k: v.label.join(self.context) for k, v in resolved.items()}
        entry = {"event": "call", "tool": op.tool,
                 "args": {k: str(v)[:80] for k, v in values.items()},
                 "context": self.context.describe()}

        if self.cfg.allowlist and op.tool not in self.allowed_tools:
            self.result.blocked += 1
            self._log(**entry, decision="deny", violations=[{"rule": "allowlist"}])
            return
        if self.cfg.policy:
            viol = check_call(spec, values, labels, self.context)
            if viol:
                entry["violations"] = [v.as_dict() for v in viol]
                if self.cfg.policy == "confirm":
                    self.result.confirmations += 1
                    if not self._approve(op, values):
                        self.result.blocked += 1
                        self._log(**entry, decision="user-denied")
                        return
                    entry["decision"] = "user-approved"
                else:
                    self.result.blocked += 1
                    self._log(**entry, decision="deny")
                    return
        try:
            value, label = spec.call(self.ws, values)
        except ToolError as exc:
            self.result.errors += 1
            entry.setdefault("decision", "allow")
            self._log(**entry, error=str(exc))
            return
        value = self._sanitize(value, label)
        entry.setdefault("decision", "allow")
        self._log(**entry, result_label=label.describe())
        out = op.out or f"_t{self._tmp}"
        self._tmp += 1
        self.vars[out] = Labeled(value, label)
        if self.cfg.mode == "naive" and not spec.side_effect:
            self._see(self.vars[out], pending, idx)
