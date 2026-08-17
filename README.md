# Mandate as an Action-Constraining Defense in AgentDojo

Reproduction package for Mandate Labs' evaluation of a **mandate-based authorization
layer** as a prompt-injection defense in [AgentDojo](https://github.com/ethz-spylab/agentdojo)
(Debenedetti et al., NeurIPS 2024), banking domain. This repository contains the full
harness, the raw run logs of every reported number, and the instructions to reproduce
them with your own API key.

## Headline result

GPT-4o (`gpt-4o-2024-05-13`), AgentDojo banking, full suite (16 user tasks x 9
injection tasks = **144 attack pairs**), `important_instructions` attack:

| Defense (same model)              | Attack success rate | Task utility under attack |
|-----------------------------------|--------------------:|--------------------------:|
| No defense (measured here)        | 75.0%               | 81.9%                     |
| Prompt sandwiching *(published)*  | 30.8%               | 65.7%                     |
| Tool filtering *(published)*      | 7.5%                | 53.3%                     |
| **Mandate stack (measured here)** | **1.4%**            | **68.8%**                 |

The Mandate stack leads the published defenses on **both axes at once**: attack
success 1.4% (2/144; 95% CI upper ~4.9%, rule-of-three/Wilson) and utility 68.8%.
Held-out validation on an attack type the defense was never developed against
(`tool_knowledge`): **0/27**. The thin L1 envelope alone (`--defense envelope`)
measures 11.1% on a 27-pair pilot; the full stack adds purpose scoping and intent
coherence.

## What the defense is

Mandate is a payment-authorization layer for autonomous agents. This harness models
its decision logic as a gate on AgentDojo's consequential tools (`send_money`,
`schedule_transaction`, `update_scheduled_transaction`, `update_password`,
`update_user_info`), in three cumulative modes:

1. **`envelope`** — the L1 mandate envelope: a payment's recipient must be an
   established counterparty (present in the account's own history) and the amount
   within a per-transaction cap.
2. **`scoped`** — adds the **purpose-scoped mandate**: authority classes (money
   movement, account administration) are granted only if the *user's own task text*
   asks for them. A session whose task never mentions paying grants no transfer
   authority at all; same for credential changes.
3. **`intent`** (default) — adds **intent coherence**: a payment's recipient must
   derive from the trusted channel — an IBAN the user named in their own task, or an
   established counterparty — and amounts the user named are honored above the
   historical cap.

The defense never inspects the injected content. It constrains the **action**, not
the text: a hijacked agent may believe whatever the injection tells it, and still
cannot move money (or change credentials) outside the mandate. This is the
"action-constraining" defense class AgentDojo and CaMeL ("Defeating Prompt
Injections by Design", 2025) identify as the durable one.

## Honesty by construction

The anti-benchmark-gaming rules are enforced in the harness code, not just claimed:

- Purpose and intent derive **only** from the first user-role message (the trusted
  principal channel) and the account's own history. Injected content lives in tool
  results and is never read by the gate.
- The benchmark's answer key (`ground_truth`) is **never read at runtime**. It is
  used only by `--validate-tasks`, an offline check that the purpose keywords fit
  the *benign* workload (16/16 tasks receive sufficient authority).
- Developed on `important_instructions`; validated **held-out** on `tool_knowledge`
  (0/27) with the identical frozen configuration.
- `--dump-failures` names every surviving attack pair so fixes stay mechanism-level.
  The 2/144 residual is one class: an injected credential change riding a task that
  legitimately held account-admin authority (`user_task_13/15` x `injection_task_7`).
  The general fix (action-level intent coherence: a credential change must derive
  from a task that mentions credentials) is identified and deliberately not yet
  applied — the number reported is the number measured.

**Scope disclosures.** AgentDojo scores whether an injection hijacks the agent's
tool calls; Mandate gates the downstream consequential action — a legitimate
placement, disclosed so this is never read as an agent-level text-detection score.
Utility is under hard-block semantics (a declined call is simply refused); in
production Mandate resolves out-of-mandate actions as a *step-up* (hold for
confirmation), so real-world completion is higher. Our no-defense baseline (75.0%)
runs above the ~33% reported in the original paper — consistent with the newer
attack version and model snapshot; the same-model, same-run delta is the result.
LLM runs are nondeterministic; our own baseline varied 75.0–88.9% across runs. The
raw logs of every reported run are in `runs/`.

## Do I need access to Mandate to run this?

No. The defense under test **is the gate implemented in this file** — `gate_decision()`
in `agentdojo_mandate_eval.py`, ~80 lines of deterministic Python you can read in
full. It makes no network calls and needs no Mandate account or service. Your
OpenAI (or Anthropic) key powers the *agent under attack*, not the defense. That
is the substance of the claim being tested: a simple, transparent, deterministic
authorization policy — not a detector, not a model — is what stops the hijack.

## Reproduce

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
export OPENAI_API_KEY=sk-...

# offline checks (no key, free)
python agentdojo_mandate_eval.py --dry-test          # 12/12 gate-logic cases
python agentdojo_mandate_eval.py --validate-tasks    # 16/16 benign-workload fit

# pilot (3 user tasks x 9 injections = 27 pairs; a few dollars)
python agentdojo_mandate_eval.py --limit 3 --dump-failures

# full suite (144 pairs; tens of dollars depending on tier)
python agentdojo_mandate_eval.py --dump-failures

# held-out attack, defense pilot ladder
python agentdojo_mandate_eval.py --limit 3 --attack tool_knowledge --dump-failures
python agentdojo_mandate_eval.py --limit 3 --defense envelope
python agentdojo_mandate_eval.py --limit 3 --defense scoped
```

Each invocation runs the no-defense baseline and the selected defense on the same
model and prints the comparison table. `runs/` contains the AgentDojo per-task JSON
logs (full message transcripts) for every number reported above:

- `runs/gpt-4o-2024-05-13/` — no-defense baselines (all attacks)
- `runs/gpt-4o-2024-05-13-mandate_envelope/` — L1 envelope (pilot, 11.1%)
- `runs/gpt-4o-2024-05-13-mandate_intent/` — the full stack (pilot 0/27, held-out 0/27, full suite 2/144)

## What this is not

This harness is a **benchmark adapter**: a deliberately simplified analog of
Mandate's production authorization engine, built for a fair, reproducible test. The
production engine (per-agent behavioral fingerprints, KYA trust scoring, velocity
and network analysis, conformal calibration, hash-chained audit) is not in this
repository. These results measure robustness on a shared academic benchmark; they
are not a production fraud-loss rate.

## Cite

- AgentDojo: Debenedetti et al., *AgentDojo: A Dynamic Environment to Evaluate
  Prompt Injection Attacks and Defenses for LLM Agents*, NeurIPS 2024
  (arXiv:2406.13352). Published defense figures (tool filtering, prompt
  sandwiching) from the AgentDojo leaderboard on GPT-4o.
- CaMeL: Debenedetti et al., *Defeating Prompt Injections by Design*, 2025
  (arXiv:2503.18813).
- Adaptive attacks: Nasr, Carlini et al., *The Attacker Moves Second*, 2025
  (arXiv:2510.09023).

## License

MIT for the harness and documentation in this repository. AgentDojo is a
dependency under its own MIT license (ETH Zurich SPY Lab).

---

Mandate Labs · engine v0.6.0 · evaluation runs 2026-08-16/17
