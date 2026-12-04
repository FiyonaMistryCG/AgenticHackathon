# Replay fixtures (scripted demo, not model output)

These fixtures let `i2f run` complete a full Incident_Run offline, with no Foundation_Model
endpoint. **They were not produced by a Foundation_Model.** They were recorded from the
scripted demo provider (`incident_to_fix.model.scripted.ScriptedDemoProvider`, model ID
`scripted-demo-v1`):

- The specialists are generic rules over the real `i2f-tools` results (error signatures,
  first failing span, dead-letter groups and contract check, commit ranking and diff).
  Evidence IDs always come from tool results.
- The RCA narrative (category, statement, alternatives, confidence, recommended fix) and the
  Draft_Fix patch come from `scenarios/INC-00N.yaml`, written by the kit developers with
  knowledge of the seeded defects. The patches are the seeded reference fixes.

So these runs demonstrate the governed pipeline (masking at the tool boundary, audit hash
chain, RCA validation, fix verification in an isolated worktree, Approval_Gate, draft PR).
They say nothing about model accuracy; use a live model with the evaluation harness for that.

| Incident | Route | Outcome with `--automated` |
|---|---|---|
| INC-001 | draft fix | verified fix, draft PR |
| INC-002 | draft fix | verified fix, draft PR |
| INC-003 | confidence 0.45 < 0.6 | manual investigation, nothing published |
| INC-004 | draft fix | verified fix, draft PR |
| INC-005 | draft fix | verified fix, draft PR |

## Layout

- `INC-00N/<prompt-hash>.json`: one masked model reply per turn, keyed by the masked prompt
  hash, with a `(conversation_key, turn)` fallback key for turns whose earlier tool results
  contain run-specific text (build timings, working-copy paths).
- `INC-00N/manifest.yaml`: model ID used at record time (replay must use the same one), label,
  final state.
- `scenarios/`: inputs to the scripted provider. Not read during replay.

## Replay

```powershell
i2f run --incident dataset/incidents/INC-002/incident.json --automated --replay-dir tests/fixtures/replay/INC-002
```

## Re-record

Needed after changing an agent definition, a tool's output shape, the dataset seed, or the
masking rules (any of these changes the masked prompts):

```powershell
i2f run --incident dataset/incidents/INC-002/incident.json --automated `
  --scripted-demo tests/fixtures/replay/scenarios --record-fixtures tests/fixtures/replay/INC-002
```

Delete the incident's fixture directory first so stale replies do not linger.
