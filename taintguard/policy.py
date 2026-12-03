"""Policy engine: decides whether a tool call may run, given argument labels.

Three rules, each a standard information-flow check:

1. Control integrity.  A side-effecting call made while the planner's context
   holds untrusted data could have been chosen by an attacker, so it is a
   violation (``tainted-context``).  This is the "program counter" label in
   classic IFC.
2. Argument integrity.  Arguments that pick the target of an action (email
   recipient, URL, file name, meeting participants) must be trusted
   (``untrusted-control-arg``).
3. Confidentiality.  Data leaving through an egress argument must be readable
   by every principal it is sent to (``confidentiality``).

The engine itself is pure: it returns violations.  What happens next (deny,
or ask the user) is decided by the agent's configuration.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .labels import Label
from .workspace import ToolSpec


@dataclass(frozen=True)
class Violation:
    rule: str
    arg: str
    detail: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "arg": self.arg, "detail": self.detail}


def check_call(spec: ToolSpec, args: Dict[str, object], labels: Dict[str, Label],
               context: Label) -> List[Violation]:
    """Return every policy violation for calling ``spec`` with these args.

    ``labels`` holds each argument's label already joined with the context
    label, since anything the planner writes may depend on what it has seen.
    """
    out: List[Violation] = []
    if spec.side_effect and not context.trusted:
        srcs = ",".join(sorted(s for s in context.sources if s != "user"))
        out.append(Violation("tainted-context", "*",
                             f"planner context contains untrusted data from {srcs}"))
    for arg in spec.control_args:
        lab = labels.get(arg)
        if lab is not None and not lab.trusted:
            srcs = ",".join(sorted(s for s in lab.sources if s != "user"))
            out.append(Violation("untrusted-control-arg", arg,
                                 f"{arg} derived from untrusted {srcs}"))
    for arg, recipients_of in spec.egress.items():
        lab = labels.get(arg)
        if lab is None:
            continue
        for who in recipients_of(args):
            if not lab.can_flow_to(who):
                out.append(Violation("confidentiality", arg,
                                     f"{arg} readable by {sorted(lab.readers or [])}, not {who}"))
    return out
