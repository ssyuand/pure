# Alert Triage — Silent Investigation Before Escalation

Zero-dependency playbook for handling infrastructure and service alerts without forwarding raw noise.

## 1. Investigate Silently First
- Never forward raw alerts blindly or trigger speculative restarts before checking live evidence.
- Run `pure-adr lookup <symptom>` (or `pure-adr context --alert-key <key>`) against the repo to immediately surface the Symptom Map 1-line check, historical ADR decision, rejected alternatives, caveats, and rollback before touching live services.
- Verify the alert timestamp, affected service, and whether the issue is active or already cleared.

## 2. Isolate Receiver vs. Upstream
- Check the monitor/receiver health first (process state, queue, local clock, network path) before blaming the target.
- Compare against an independent probe of the upstream node, listener, or endpoint.
- Distinguish monitoring blind spots, transient blips, and real outages.

## 3. Remediate & Verify Stability
- If a component is genuinely broken and safe to fix within scope, repair it immediately and record the root cause.
- Even when an alert self-recovers, verify stability across metrics, recent logs, and fresh probe checks before closing.
- Keep investigation notes free of secrets, private IPs, personal identities, and unrelated business details.

## 4. Escalation Rule
- **Transient self-recovered blip:** stay silent; log briefly internally if patterns repeat.
- **Persistent outage or physical/hardware action required:** notify the owner once in plain language with:
  1. What failed (symptom and impact)
  2. What was checked and attempted
  3. Exact action needed (or status if still mitigating)

## Turn-In Summary
- **Alert / status:** `<name>` (`active` | `fixed` | `self-recovered`)
- **Layer checked:** receiver vs. upstream evidence
- **Action taken:** fix applied or stability check result
- **Owner notified:** `no (transient)` | `yes (reason)`
