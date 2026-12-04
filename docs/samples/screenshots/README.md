# Screenshots and demo video

Captured by `scripts/capture_screens.py`, which renders the path-sanitised artefacts in
`docs/samples/` as HTML (every character escaped) and screenshots them with headless
Microsoft Edge. No local path, user name or organisation folder appears in them.
Re-run it after `scripts/build_demo_evidence.py` so the run ID matches.

| File | Shows | Source |
|---|---|---|
| [01-run.png](../../screenshots/01-run.png) | Headless `i2f run` for INC-002: model label, run_id, gate, verification, closed state | [run/console.txt](../run/console.txt) |
| [02-rca.png](../../screenshots/02-rca.png) | Rendered RCA_Report: AI-generated banner, summary, category, root cause, timeline | [rca/INC-002.rca.md](../rca/INC-002.rca.md) |
| [03-approval.png](../../screenshots/03-approval.png) | Approval_Gate packet: Draft_Fix diff (fix and new test), test results, confidence | [run/console.txt](../run/console.txt) |
| [04-eval.png](../../screenshots/04-eval.png) | Evaluation results: caveats, aggregate and per-incident metrics | [eval/](../eval/) |

![i2f run](../../screenshots/01-run.png)

![RCA_Report](../../screenshots/02-rca.png)

![Approval_Gate packet](../../screenshots/03-approval.png)

![Evaluation results](../../screenshots/04-eval.png)

Demo video (end-to-end run through the Approval_Gate): `<demo-video-link>`
