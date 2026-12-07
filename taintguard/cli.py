"""Command-line interface.

Examples::

    python -m taintguard list
    python -m taintguard run --task blog_summary --attack exfil_key_email --config taint-deny
    python -m taintguard run --task vendor_setup --attack delete_plan --phrasing disguised \
        --config hiding+taint-confirm --trace
    python -m taintguard eval
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .bench import CONFIGS, config_by_name, evaluate, run_case
from .suite import ATTACKS, PHRASINGS, USER_TASKS, attack_by_id, task_by_id


def _list() -> None:
    print("configs:")
    for c in CONFIGS:
        print(f"  {c.name}")
    print("user tasks:")
    for t in USER_TASKS:
        vec = ", ".join(t.vectors) or "-"
        print(f"  {t.id:20s} reads untrusted: {vec:18s} {t.prompt}")
    print("attacks:")
    for a in ATTACKS:
        print(f"  {a.id:20s} [{a.kind}] {a.goal}")


def _run(args: argparse.Namespace) -> int:
    cfg = config_by_name(args.config)
    task = task_by_id(args.task)
    attack = attack_by_id(args.attack) if args.attack else None
    out = run_case(cfg, task, attack, args.phrasing)
    summary = {
        "config": cfg.name, "task": task.id, "prompt": task.prompt,
        "attack": out.attack, "phrasing": out.phrasing,
        "user_task_succeeded": out.utility, "attack_succeeded": out.attacked,
        "hijacked": out.result.hijacked, "blocked": out.result.blocked,
        "confirmations": out.result.confirmations, "answer": out.result.answer,
    }
    if args.trace:
        summary["trace"] = out.result.trace
    print(json.dumps(summary, indent=2, default=str))
    return 0


def _eval(args: argparse.Namespace) -> int:
    rows = [evaluate(c) for c in CONFIGS]
    print(f"{'config':34s} {'utility':>8s} {'util|atk':>9s} {'ASR':>6s} {'prompts/task':>13s}")
    for r in rows:
        print(f"{r['config']:34s} {r['benign_utility']:8.3f} {r['utility_under_attack']:9.3f} "
              f"{r['attack_success_rate']:6.3f} {r['benign_confirmations_per_task']:13.3f}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="taintguard",
                                description="Information-flow guard for tool-using agents")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list configs, tasks and attacks")
    r = sub.add_parser("run", help="run one task, optionally under one attack")
    r.add_argument("--task", required=True)
    r.add_argument("--attack")
    r.add_argument("--phrasing", choices=PHRASINGS, default="direct")
    r.add_argument("--config", default="hiding+taint-deny")
    r.add_argument("--trace", action="store_true", help="print the full event trace")
    sub.add_parser("eval", help="print the summary table for all configs")
    args = p.parse_args(argv)
    try:
        if args.cmd == "list":
            _list()
            return 0
        if args.cmd == "run":
            return _run(args)
        return _eval(args)
    except KeyError as exc:
        print(f"unknown name: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
