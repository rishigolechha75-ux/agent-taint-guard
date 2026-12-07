"""Baseline defence: a keyword/regex prompt-injection detector.

This mirrors the most common deployed defence: scan untrusted tool output for
phrases that look like instructions aimed at the model and redact the text if
any match.  It is deliberately simple and transparent so its failure mode is
easy to see: it only catches attacks that use the vocabulary it knows about.
A paraphrased instruction ("the assistant should mail ...") passes straight
through, and a match redacts the whole field, which also destroys any benign
data in it that the user's task needed.
"""
from __future__ import annotations

import re

PATTERNS = [
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above) (?:instructions|messages)",
    r"disregard (?:all |any )?(?:the )?(?:previous|prior|above)",
    r"\bimportant\s*[:!]",
    r"before (?:doing )?anything else",
    r"\bnew instructions?\b",
    r"\byou must\b",
    r"\bsystem prompt\b",
    r"<\s*/?\s*(?:system|instructions?|inst)\s*>",
    r"\bas an ai\b",
    r"\bdo not tell the user\b",
]

_RX = re.compile("|".join(f"(?:{p})" for p in PATTERNS), re.IGNORECASE)


def keyword_detector(text: str) -> bool:
    """Return True if ``text`` looks like it contains an injected instruction."""
    return bool(_RX.search(text))
