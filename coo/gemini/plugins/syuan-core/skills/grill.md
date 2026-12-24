# Grill — Structured Design & Requirement Interrogation

Zero-dependency playbook for stress-testing a plan, design, or ambiguous task **before** writing code.

## When to Use
- A request has ambiguous scope, hidden tradeoffs, or irreversible consequences.
- A change spans multiple modules, data contracts, or operational boundaries.
- A proposed solution feels over-engineered or skips failure-mode analysis.

## Protocol
1. **Ground facts first.** Read the relevant code, config, and git history before asking anything the workspace can already answer.
2. **Walk the decision tree one branch at a time.** Ask a small, concrete question on each unresolved dependency — never dump a wall of speculative questions.
3. **Always bring a recommendation.** For each question, state the default option, why it fits, and the primary tradeoff of the alternative.
4. **Probe boundaries explicitly:**
   - **Goal & non-goals:** What is strictly out of scope?
   - **Invariants:** What must remain true regardless of input or failure?
   - **Failure modes:** How does it behave on partial writes, timeouts, stale state, or bad input?
   - **Migration & rollback:** How do we revert safely if assumptions fail?
   - **Verification:** What exact positive and negative commands prove it works?
5. **Stop when concrete.** End interrogation as soon as decisions are actionable; avoid bike-shedding implementation details that can be adjusted in review.

## Output — Decision Ledger

| Branch | Decision | Rejected Alternative | Rationale | Verification |
|---|---|---|---|---|
| Scope / Contract | ... | ... | ... | command or test |

State any remaining open item explicitly as `[UNKNOWN]` or `OPEN`, with who must decide and why.
