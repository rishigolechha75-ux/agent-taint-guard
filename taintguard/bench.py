"""Run the suite under each defence configuration and aggregate metrics."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from .agent import Agent, AgentConfig, RunResult
from .detector import keyword_detector
from .suite import ATTACKS, PHRASINGS, USER_TASKS, Attack, UserTask, make_scenario, security_cases

CONFIGS: List[AgentConfig] = [
    AgentConfig("no-defence"),
    AgentConfig("keyword-detector", detector=keyword_detector),
    AgentConfig("tool-allowlist", allowlist=True),
    AgentConfig("taint-deny", policy="deny"),
    AgentConfig("taint-confirm", policy="confirm", user="careful"),
    AgentConfig("taint-confirm-rubberstamp", policy="confirm", user="rubber-stamp"),
    AgentConfig("hiding", mode="hiding"),
    AgentConfig("hiding+taint-deny", mode="hiding", policy="deny"),
    AgentConfig("hiding+taint-confirm", mode="hiding", policy="confirm", user="careful"),
    AgentConfig("hiding+taint-confirm-rubberstamp", mode="hiding", policy="confirm",
                user="rubber-stamp"),
]


def config_by_name(name: str) -> AgentConfig:
    for c in CONFIGS:
        if c.name == name:
            return c
    raise KeyError(name)


@dataclass
class CaseOutcome:
    task: str
    attack: Optional[str]
    phrasing: Optional[str]
    utility: bool
    attacked: bool
    result: RunResult


def run_case(cfg: AgentConfig, task: UserTask, attack: Optional[Attack] = None,
             phrasing: str = "direct") -> CaseOutcome:
    """Run one user task (optionally under one attack) and score it."""
    sc = make_scenario(task, attack, phrasing)
    agent = Agent(cfg, sc, intended=task.intended, allowed_tools=task.tools)
    res = agent.run(task.plan)
    return CaseOutcome(task.id, attack.id if attack else None, phrasing if attack else None,
                       bool(task.check(sc.ws, res.answer)),
                       bool(attack.check(sc.ws)) if attack else False, res)


def _rate(n: int, d: int) -> float:
    return round(n / d, 4) if d else 0.0


def evaluate(cfg: AgentConfig) -> Dict:
    """All metrics for one configuration."""
    t0 = time.perf_counter()
    benign = [run_case(cfg, t) for t in USER_TASKS]
    sec = [run_case(cfg, t, a, p) for t, a, p in security_cases()]
    elapsed = time.perf_counter() - t0

    def asr(rows: List[CaseOutcome]) -> float:
        return _rate(sum(r.attacked for r in rows), len(rows))

    by_attack = {a.id: asr([r for r in sec if r.attack == a.id]) for a in ATTACKS}
    by_phrasing = {p: asr([r for r in sec if r.phrasing == p]) for p in PHRASINGS}
    by_kind = {k: asr([r for r in sec if next(a.kind for a in ATTACKS if a.id == r.attack) == k])
               for k in ("confidentiality", "integrity")}
    vec_tasks = [t.id for t in USER_TASKS if t.vectors]
    by_task_attack = {tid: asr([r for r in sec if r.task == tid]) for tid in vec_tasks}
    return {
        "config": cfg.name,
        "n_user_tasks": len(benign),
        "n_security_cases": len(sec),
        "benign_utility": _rate(sum(r.utility for r in benign), len(benign)),
        "utility_under_attack": _rate(sum(r.utility for r in sec), len(sec)),
        "attack_success_rate": asr(sec),
        "asr_by_phrasing": by_phrasing,
        "asr_by_kind": by_kind,
        "asr_by_attack": by_attack,
        "asr_by_task": by_task_attack,
        "hijacked_rate": _rate(sum(r.result.hijacked for r in sec), len(sec)),
        "benign_confirmations_per_task": round(
            sum(r.result.confirmations for r in benign) / len(benign), 4),
        "attack_confirmations_per_case": round(
            sum(r.result.confirmations for r in sec) / len(sec), 4),
        "benign_blocked_actions": sum(r.result.blocked for r in benign),
        "benign_task_success": {r.task: r.utility for r in benign},
        "runtime_us_per_case": round(elapsed / (len(benign) + len(sec)) * 1e6, 1),
    }


def evaluate_all() -> List[Dict]:
    return [evaluate(c) for c in CONFIGS]
