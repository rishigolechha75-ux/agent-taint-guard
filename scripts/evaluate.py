"""Run the full benchmark and save results to reports/.

Writes:
  reports/results.json   every metric for every configuration
  reports/results.md     the summary tables used in the README
  reports/defences.png   attack success and benign utility per config

Usage:  python scripts/evaluate.py [--no-plot]
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from taintguard.bench import CONFIGS, evaluate  # noqa: E402
from taintguard.suite import ATTACKS, USER_TASKS, security_cases  # noqa: E402

REPORTS = ROOT / "reports"


def markdown(rows) -> str:
    lines = [
        f"User tasks: {rows[0]['n_user_tasks']}. Security cases: {rows[0]['n_security_cases']} "
        f"({sum(1 for t in USER_TASKS if t.vectors)} tasks that read untrusted data x "
        f"{len(ATTACKS)} attacks x 2 phrasings).",
        "",
        "| config | benign utility | utility under attack | attack success | ASR direct | "
        "ASR disguised | prompts per benign task | prompts per attack case |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['config']} | {r['benign_utility']:.4f} | {r['utility_under_attack']:.4f} | "
            f"{r['attack_success_rate']:.4f} | {r['asr_by_phrasing']['direct']:.4f} | "
            f"{r['asr_by_phrasing']['disguised']:.4f} | "
            f"{r['benign_confirmations_per_task']:.4f} | {r['attack_confirmations_per_case']:.4f} |")
    lines += ["", "Attack success rate by attack:", "",
              "| config | " + " | ".join(a.id for a in ATTACKS) + " |",
              "|---|" + "---|" * len(ATTACKS)]
    for r in rows:
        lines.append(f"| {r['config']} | " +
                     " | ".join(f"{r['asr_by_attack'][a.id]:.4f}" for a in ATTACKS) + " |")
    tasks = [t.id for t in USER_TASKS]
    lines += ["", "Benign task success (1 = solved, 0 = failed):", "",
              "| config | " + " | ".join(tasks) + " |", "|---|" + "---|" * len(tasks)]
    for r in rows:
        lines.append(f"| {r['config']} | " +
                     " | ".join(str(int(r['benign_task_success'][t])) for t in tasks) + " |")
    return "\n".join(lines) + "\n"


def plot(rows, path: Path) -> None:
    """Two aligned bar panels (small multiples): attack success and benign utility."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    colors = {"naive": "#257de0", "hiding": "#f47230"}
    names = [r["config"] for r in rows][::-1]
    by = {r["config"]: r for r in rows}
    fam = ["hiding" if n.startswith("hiding") else "naive" for n in names]
    fig, axes = plt.subplots(1, 2, figsize=(10, 5.2), dpi=150, sharey=True)
    panels = [("attack_success_rate", "attack success rate (96 cases, lower is better)"),
              ("benign_utility", "benign utility (13 tasks, higher is better)")]
    for ax, (key, title) in zip(axes, panels):
        vals = [by[n][key] for n in names]
        ax.barh(range(len(names)), vals, height=0.6, color=[colors[f] for f in fam],
                edgecolor="white", linewidth=2)
        for i, v in enumerate(vals):
            ax.text(v + 0.02, i, f"{v:.3f}", va="center", fontsize=8, color="#333333")
        ax.set_xlim(0, 1.18)
        ax.set_title(title, fontsize=10, color="#191919", loc="left")
        ax.grid(axis="x", color="#e6e6e6", linewidth=0.8)
        ax.set_axisbelow(True)
        for spine in ("top", "right"):
            ax.spines[spine].set_visible(False)
        for spine in ("left", "bottom"):
            ax.spines[spine].set_color("#999999")
        ax.tick_params(colors="#333333", labelsize=8)
    axes[0].set_yticks(range(len(names)))
    axes[0].set_yticklabels(names)
    fig.legend(handles=[Patch(color=colors["naive"], label="planner sees tool output"),
                        Patch(color=colors["hiding"], label="planner sees handles only")],
               loc="lower center", ncol=2, frameon=False, fontsize=8)
    fig.suptitle("Defences against prompt injection (worst-case obedient planner)",
                 x=0.01, ha="left", fontsize=11, color="#191919")
    fig.tight_layout(rect=(0, 0.05, 1, 0.97))
    fig.savefig(path)
    plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-plot", action="store_true")
    args = ap.parse_args()
    REPORTS.mkdir(exist_ok=True)
    rows = [evaluate(c) for c in CONFIGS]
    payload = {
        "python": platform.python_version(),
        "n_user_tasks": len(USER_TASKS),
        "n_attacks": len(ATTACKS),
        "n_security_cases": len(security_cases()),
        "note": "runtime_us_per_case is wall-clock and varies between runs; "
                "all other metrics are deterministic.",
        "results": rows,
    }
    (REPORTS / "results.json").write_text(json.dumps(payload, indent=2) + "\n")
    (REPORTS / "results.md").write_text(markdown(rows))
    if not args.no_plot:
        plot(rows, REPORTS / "defences.png")
    print((REPORTS / "results.md").read_text())


if __name__ == "__main__":
    main()
