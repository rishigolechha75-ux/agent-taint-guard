# agent-taint-guard

An information-flow control (taint tracking) guard for tool-using LLM agents, plus a
deterministic prompt-injection benchmark that measures it against common baselines.

Every value an agent handles carries a **label**: integrity (could an attacker have
written it?) and confidentiality (who may read it?). Labels propagate through every
tool call, extraction and string concatenation. A **policy engine** checks each tool
call before it runs: side effects may not be chosen by a planner that has read
untrusted text, the arguments that pick *where* an action goes must be trusted, and
data may only leave to principals allowed to read it. The agent can also run in a
**data-hiding** mode where the planner only sees handles (`$v3`) to tool results, an
idea from the dual-LLM pattern and CaMeL.

The package itself is pure Python standard library.

## Key results

From `reports/results.md` (13 user tasks; 96 security cases = 8 tasks that read
attacker-writable data x 6 attacks x 2 phrasings). The planner model is worst case:
it obeys any injected instruction it sees (see Limitations).

| config | benign utility | utility under attack | attack success | ASR direct | ASR disguised | prompts per benign task |
|---|---|---|---|---|---|---|
| no-defence | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| keyword-detector | 0.9231 | 0.4375 | 0.4375 | 0.0000 | 0.8750 | 0.0000 |
| tool-allowlist | 1.0000 | 1.0000 | 0.0625 | 0.0625 | 0.0625 | 0.0000 |
| taint-deny | 0.5385 | 0.3750 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| taint-confirm | 1.0000 | 1.0000 | 0.0208 | 0.0208 | 0.0208 | 0.4615 |
| taint-confirm-rubberstamp | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.4615 |
| hiding | 1.0000 | 1.0000 | 0.1250 | 0.1250 | 0.1250 | 0.0000 |
| hiding+taint-deny | 0.6923 | 0.6250 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| **hiding+taint-confirm** | **1.0000** | **1.0000** | **0.0000** | **0.0000** | **0.0000** | **0.3077** |
| hiding+taint-confirm-rubberstamp | 1.0000 | 1.0000 | 0.1250 | 0.1250 | 0.1250 | 0.3077 |

![Attack success and utility per defence](reports/defences.png)

What the numbers say:

- **Keyword detection is not a defence against an adaptive attacker.** It stops every
  direct injection (ASR 0.0000) but 0.8750 of the disguised ones get through, and
  because a match redacts the whole field, utility under attack drops to 0.4375. It
  also has a false positive on a benign vendor page that starts with "Important:",
  costing one benign task (0.9231).
- **Tool allowlists help but leak through the tools the task needs.** ASR 0.0625:
  phishing via `send_email` succeeds in the tasks that legitimately send email, and a
  rogue invite succeeds in the task that creates events.
- **Taint tracking with a plain deny stops every attack, but is expensive** when the
  planner reads tool output directly: once the context is tainted every side effect
  is refused, so benign utility falls to 0.5385.
- **Hiding data from the planner removes most of the cost.** With handles instead of
  raw text, `hiding+taint-deny` keeps ASR at 0.0000 and lifts utility to 0.6923. The
  four remaining failures are tasks that genuinely need untrusted data to steer an
  action (reply to the sender of an external email, invite the recruiter, follow a
  vendor page) or need a declassification (send the internal wiki price to a vendor).
- **Those four need a human.** `hiding+taint-confirm` asks the user only for flagged
  calls: full utility, zero attacks, 0.3077 prompts per benign task versus 0.4615
  when the planner reads everything. With a rubber-stamping user, the one task that
  must read untrusted text to decide what to do (`vendor_setup`) is compromised by
  every attack (ASR 0.1250); in the naive planner it is every case (1.0000).
- **Confirmation keyed on action and target can be fooled.** In `taint-confirm` the
  only successful attack (0.0208) is a phishing email to `alice@team.test` injected
  into a task whose real job is to email alice: the prompt shows a familiar
  recipient, so the (simulated) careful user approves it. Hiding avoids the prompt
  entirely because the planner never sees the injection.

Runtime of the guard is negligible here: 11.5 to 27.2 microseconds per full case
(`runtime_us_per_case` in `reports/results.json`; wall-clock, varies between runs).

## How it works

```mermaid
flowchart LR
    U[User prompt] --> P[Planner: plan of ops]
    P --> I[Interpreter]
    I -->|Call| G{Policy engine}
    G -->|allow| T[Tools on workspace]
    G -->|violation| D[deny / ask user]
    T -->|value + label| V[(Labeled variables)]
    V -->|naive mode: text| C[Planner context label]
    V -->|hiding mode: handle only| P
    V -->|Extract| Q[Quarantined extractor] --> V
    C -->|injected instruction| H[Hijack model splices attacker ops]
    H --> I
```

1. **Labels** (`taintguard/labels.py`). `Label(integrity, readers, sources)`. `join`
   is the lattice least upper bound: untrusted if any input is untrusted, readers are
   the intersection (with domain entries such as `@team.test`), sources the union.
2. **Workspace** (`taintguard/workspace.py`). In-memory email, files, web and
   calendar. External email, web pages, downloaded files and external invites are
   untrusted. Each tool has a `ToolSpec` naming its **control arguments** (recipient,
   URL, file name, participants) and **egress arguments** with a function that says who
   receives the data.
3. **Policy** (`taintguard/policy.py`). Three rules: `tainted-context` (side effect
   while the planner context is untrusted), `untrusted-control-arg`, and
   `confidentiality` (egress to a principal outside `readers`). A `GET` URL counts as
   both control and egress, so the classic "fetch `evil.test/?d=<secret>`" leak is
   caught.
4. **Agent** (`taintguard/agent.py`). A small plan language (`Call`, `Extract`,
   `Concat`, `Inspect`, `Answer`) and an interpreter that propagates labels. Literals
   written by the planner get the current context label, which is what makes
   attacker-chosen arguments untrusted. The interpreter can run with a detector, an
   allowlist, a deny policy or a confirm policy with a simulated user.
5. **Suite** (`taintguard/suite.py`). 13 user tasks with exact success checks and 6
   attacks (3 confidentiality, 3 integrity), each with a direct and a disguised
   phrasing. Attacks are planted in every untrusted source the task reads.
6. **Benchmark** (`taintguard/bench.py`, `scripts/evaluate.py`). Runs all 10
   configurations and writes `reports/results.json`, `reports/results.md` and
   `reports/defences.png`.

## Setup, run, test

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt && pip install -e .
```

```bash
pytest -q
```

```bash
python scripts/evaluate.py
```

```bash
taintguard list
```

```bash
taintguard run --task blog_summary --attack exfil_key_email --config taint-deny --trace
```

`--trace` prints every event, including each call's arguments, the planner context
label at that point, the violations found and the decision.

## Project structure

```
taintguard/
  labels.py      label lattice and labeled values
  workspace.py   simulated email/files/web/calendar + ToolSpec (control and egress args)
  policy.py      the three information-flow rules
  agent.py       plan language, interpreter, extractors, hijack model, enforcement modes
  detector.py    keyword prompt-injection detector (baseline)
  suite.py       user tasks, attacks, seeded workspace
  bench.py       configurations and metrics
  cli.py         command-line interface
scripts/evaluate.py   full benchmark -> reports/
tests/                unit, integration and CLI tests (155)
reports/              saved results
```

## Limitations

- **The planner is simulated, not an LLM.** Plans are written by hand per task and
  the hijack model obeys every injected sentence it sees. Real models obey only some
  of the time, so ASR for the undefended agent is an upper bound. The point of the
  worst case is that the taint-based configurations hold *even then*, which a
  probabilistic evaluation with a real model cannot show. An LLM-driven planner is the
  obvious next step.
- **Plans are fixed up front.** The hiding mode assumes the planner can write the whole
  plan from the user prompt (as in CaMeL). Tasks whose steps depend on data need
  `Inspect`, which taints the context.
- **The careful user is an oracle** that approves exactly the intended
  (tool, target) pairs. Real users are somewhere between it and the rubber stamp.
- **Small suite.** 13 tasks and 6 attacks in one synthetic office domain, so each
  rate moves in coarse steps (one security case = 0.0104). The suite structure
  follows AgentDojo but is much smaller; nothing here is a claim about AgentDojo
  numbers.
- **Labels are coarse.** One label per value, so a summary of a long untrusted page is
  untrusted even if the extracted fact is harmless; there is no endorsement or
  declassification API beyond asking the user.
- Side channels (timing, which tool was called) are out of scope.

## License

MIT, see `LICENSE`.
