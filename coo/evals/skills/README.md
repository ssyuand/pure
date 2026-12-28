# Skill Behavioral Evals (`syuan-core`)

Zero-dependency offline fixture harness covering 5 core playbooks (`diagnose`, `review`, `deploy-gate`, `alert-triage`, `grill`).

- **Zero tokens in CI/local checks**: validates `cases.json` against `coo/gemini/plugins/syuan-core/skills/*.md`, materializes neutral disguised temp-dir fixtures (no skill/repo name leaks into prompts), and verifies positive samples pass while negative samples fail each rubric.
- **Cross-model judge (manual opt-in only)**: when modifying a skill playbook, capture a fresh response into `<response.md>` and invoke a reviewer from a **different model pool** than the author. `--dry-run` prints the exact command without calling any paid API.

```bash
python3 coo/evals/skills/run-skill-evals.py --selftest
python3 coo/evals/skills/run-skill-evals.py --check-hashes
python3 coo/evals/skills/run-skill-evals.py --record-hashes  # after re-verifying edited skill doc + eval case
python3 coo/evals/skills/run-skill-evals.py --list
python3 coo/evals/skills/run-skill-evals.py --case rev-dual-axis --score-file response.md
python3 coo/evals/skills/run-skill-evals.py --case rev-dual-axis --dry-run --judge-model cross-pool-reviewer
python3 coo/evals/skills/test_skill_evals.py
```
