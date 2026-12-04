# Audit trail summary

Run `run_20261204T084628Z_fe23c985`: 76 hash-chained entries. Model prompts and replies (`model_input` / `model_output`) are recorded masked in the full trail and omitted from the excerpt for size, as are entries over 3000 characters. `audit-trail-excerpt.jsonl` holds the remaining 43 entries in full. Local paths in the excerpt are sanitised for publication, so a sanitised entry no longer matches its `entry_hash`; the verification report was computed on the original trail.

| seq | ts (UTC) | kind | actor | detail | entry_hash |
|---|---|---|---|---|---|
| 0 | 2026-12-04T08:46:28.557936+00:00 | run_started | run-controller |  | `1cd86a7469f6...` |
| 1 | 2026-12-04T08:46:28.567451+00:00 | tool_call | i2f-tools | tool=start_run, agent=i2f-orchestrator, result=ok | `1e6ffa9d5c8e...` |
| 2 | 2026-12-04T08:46:28.573424+00:00 | tool_call | run-controller | tool=determine_scope | `2e5ddda653b6...` |
| 3 | 2026-12-04T08:46:28.580015+00:00 | tool_call | i2f-tools | tool=determine_scope, agent=i2f-orchestrator, result=ok | `8b103242a1d3...` |
| 4 | 2026-12-04T08:46:28.600700+00:00 | model_input | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `7d379944cdca...` |
| 5 | 2026-12-04T08:46:28.606688+00:00 | model_output | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `5b089d456dda...` |
| 6 | 2026-12-04T08:46:28.649987+00:00 | adapter_call | i2f-tools | result=ok | `e7b4f49ff4d8...` |
| 7 | 2026-12-04T08:46:28.713207+00:00 | adapter_call | i2f-tools | result=ok | `94f757fd565f...` |
| 8 | 2026-12-04T08:46:28.720707+00:00 | tool_call | i2f-tools | tool=group_error_signatures, agent=i2f-log-trace-analyst, result=ok | `2d2dd571385b...` |
| 9 | 2026-12-04T08:46:28.739138+00:00 | model_input | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `e482103c34f8...` |
| 10 | 2026-12-04T08:46:28.745137+00:00 | model_output | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `c0e1426d4655...` |
| 11 | 2026-12-04T08:46:28.800854+00:00 | adapter_call | i2f-tools | result=ok | `0ab3da108f81...` |
| 12 | 2026-12-04T08:46:28.819317+00:00 | tool_call | i2f-tools | tool=first_failing_span, agent=i2f-log-trace-analyst, result=ok | `58c2b16ec8a3...` |
| 13 | 2026-12-04T08:46:28.873716+00:00 | model_input | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `80059e80a584...` |
| 14 | 2026-12-04T08:46:28.882453+00:00 | model_output | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `327aeb9ab7f7...` |
| 15 | 2026-12-04T08:46:28.930560+00:00 | adapter_call | i2f-tools | result=ok | `77fac6dd5f1c...` |
| 16 | 2026-12-04T08:46:28.970680+00:00 | tool_call | i2f-tools | tool=get_logs, agent=i2f-log-trace-analyst, result=ok | `6e75fb2f515f...` |
| 17 | 2026-12-04T08:46:29.149177+00:00 | model_input | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `4a55fd96f2ca...` |
| 18 | 2026-12-04T08:46:29.164164+00:00 | model_output | i2f-log-trace-analyst | agent=i2f-log-trace-analyst | `6d6715f86d3e...` |
| 19 | 2026-12-04T08:46:29.176237+00:00 | tool_call | i2f-tools | tool=submit_findings, agent=i2f-log-trace-analyst, result=ok | `71774cac8dd4...` |
| 20 | 2026-12-04T08:46:29.202561+00:00 | model_input | i2f-dlq-inspector | agent=i2f-dlq-inspector | `c21c20f9fb78...` |
| 21 | 2026-12-04T08:46:29.210327+00:00 | model_output | i2f-dlq-inspector | agent=i2f-dlq-inspector | `65aa8f53c5d7...` |
| 22 | 2026-12-04T08:46:29.241755+00:00 | adapter_call | i2f-tools | result=ok | `8da4f22b3616...` |
| 23 | 2026-12-04T08:46:29.251262+00:00 | tool_call | i2f-tools | tool=group_dlq, agent=i2f-dlq-inspector, result=ok | `892791d643ee...` |
| 24 | 2026-12-04T08:46:29.277473+00:00 | model_input | i2f-dlq-inspector | agent=i2f-dlq-inspector | `67077dedd570...` |
| 25 | 2026-12-04T08:46:29.285349+00:00 | model_output | i2f-dlq-inspector | agent=i2f-dlq-inspector | `3c1e574e50d4...` |
| 26 | 2026-12-04T08:46:29.311516+00:00 | adapter_call | i2f-tools | result=ok | `06dc074c5c57...` |
| 27 | 2026-12-04T08:46:29.329058+00:00 | tool_call | i2f-tools | tool=validate_message_contract, agent=i2f-dlq-inspector, result=ok | `75d860df2b1c...` |
| 28 | 2026-12-04T08:46:29.356255+00:00 | model_input | i2f-dlq-inspector | agent=i2f-dlq-inspector | `c1dc67a7a8d3...` |
| 29 | 2026-12-04T08:46:29.370818+00:00 | model_output | i2f-dlq-inspector | agent=i2f-dlq-inspector | `232445dc205b...` |
| 30 | 2026-12-04T08:46:29.379388+00:00 | tool_call | i2f-tools | tool=submit_findings, agent=i2f-dlq-inspector, result=ok | `00bbb3bd1c38...` |
| 31 | 2026-12-04T08:46:29.416256+00:00 | model_input | i2f-change-correlator | agent=i2f-change-correlator | `5044090c4b4d...` |
| 32 | 2026-12-04T08:46:29.426883+00:00 | model_output | i2f-change-correlator | agent=i2f-change-correlator | `4fc7a63e9ab5...` |
| 33 | 2026-12-04T08:46:31.044759+00:00 | adapter_call | i2f-tools | result=ok | `c858170ea17c...` |
| 34 | 2026-12-04T08:46:31.054050+00:00 | tool_call | i2f-tools | tool=rank_commits, agent=i2f-change-correlator, result=ok | `63339f44a82a...` |
| 35 | 2026-12-04T08:46:31.096510+00:00 | model_input | i2f-change-correlator | agent=i2f-change-correlator | `58d1629c12b5...` |
| 36 | 2026-12-04T08:46:31.103532+00:00 | model_output | i2f-change-correlator | agent=i2f-change-correlator | `a0d1228cf65d...` |
| 37 | 2026-12-04T08:46:31.116668+00:00 | adapter_call | i2f-tools | result=ok | `7722ec10d069...` |
| 38 | 2026-12-04T08:46:31.472302+00:00 | adapter_call | i2f-tools | result=ok | `be6853a44260...` |
| 39 | 2026-12-04T08:46:31.479927+00:00 | tool_call | i2f-tools | tool=get_diff_excerpt, agent=i2f-change-correlator, result=ok | `7c03f4166f67...` |
| 40 | 2026-12-04T08:46:31.514186+00:00 | model_input | i2f-change-correlator | agent=i2f-change-correlator | `552b2c264aaf...` |
| 41 | 2026-12-04T08:46:31.525130+00:00 | model_output | i2f-change-correlator | agent=i2f-change-correlator | `bc27057b8306...` |
| 42 | 2026-12-04T08:46:31.535527+00:00 | agent_invoked | run-controller |  | `f9af2ef0888f...` |
| 43 | 2026-12-04T08:46:31.540473+00:00 | agent_invoked | run-controller |  | `2d542af0186d...` |
| 44 | 2026-12-04T08:46:31.546195+00:00 | agent_invoked | run-controller |  | `8ceb0ec63f9d...` |
| 45 | 2026-12-04T08:46:31.555047+00:00 | tool_call | i2f-tools | tool=submit_findings, agent=i2f-change-correlator, result=ok | `b482d403e44e...` |
| 46 | 2026-12-04T08:46:31.587213+00:00 | model_input | i2f-orchestrator | agent=i2f-orchestrator | `a6abf0d627e7...` |
| 47 | 2026-12-04T08:46:31.594294+00:00 | model_output | i2f-orchestrator | agent=i2f-orchestrator | `c59c1375c17a...` |
| 48 | 2026-12-04T08:46:31.610561+00:00 | tool_call | i2f-tools | tool=get_run, agent=i2f-orchestrator, result=ok | `d25bc08ae870...` |
| 49 | 2026-12-04T08:46:31.664611+00:00 | model_input | i2f-orchestrator | agent=i2f-orchestrator | `dbabebf61a16...` |
| 50 | 2026-12-04T08:46:31.693127+00:00 | model_output | i2f-orchestrator | agent=i2f-orchestrator | `aca73d7bc8f8...` |
| 51 | 2026-12-04T08:46:31.888659+00:00 | tool_call | run-controller | tool=submit_rca, result=accepted | `d2ab8b5af3b2...` |
| 52 | 2026-12-04T08:46:31.895663+00:00 | tool_call | run-controller | tool=route_after_rca, route=draft_fix | `e27b99548571...` |
| 53 | 2026-12-04T08:46:31.900747+00:00 | tool_call | i2f-tools | tool=submit_rca, agent=i2f-orchestrator, result=ok | `858c00f955ed...` |
| 54 | 2026-12-04T08:46:31.936856+00:00 | model_input | i2f-fix-drafter | agent=i2f-fix-drafter | `946c82e8fc06...` |
| 55 | 2026-12-04T08:46:31.944065+00:00 | model_output | i2f-fix-drafter | agent=i2f-fix-drafter | `c646a5b88576...` |
| 56 | 2026-12-04T08:46:33.390557+00:00 | tool_call | i2f-tools | tool=read_source_file, agent=i2f-fix-drafter, result=ok | `984f1f85f517...` |
| 57 | 2026-12-04T08:46:33.459890+00:00 | model_input | i2f-fix-drafter | agent=i2f-fix-drafter | `42374007f409...` |
| 58 | 2026-12-04T08:46:33.503518+00:00 | model_output | i2f-fix-drafter | agent=i2f-fix-drafter | `1d14fae1ed64...` |
| 59 | 2026-12-04T08:46:34.143259+00:00 | tool_call | i2f-tools | tool=propose_patch, agent=i2f-fix-drafter, result=ok | `385d8b25b8ae...` |
| 60 | 2026-12-04T08:46:34.244948+00:00 | model_input | i2f-fix-drafter | agent=i2f-fix-drafter | `0f8407add7c4...` |
| 61 | 2026-12-04T08:46:34.276619+00:00 | model_output | i2f-fix-drafter | agent=i2f-fix-drafter | `530346519b97...` |
| 62 | 2026-12-04T08:46:44.418615+00:00 | fix_build | fix-verifier | phase=restore | `e9e51d370043...` |
| 63 | 2026-12-04T08:47:15.419500+00:00 | fix_test | fix-verifier | phase=repro_without_fix | `49f5dac0e0b4...` |
| 64 | 2026-12-04T08:47:40.498568+00:00 | fix_build | fix-verifier | phase=build_with_fix | `76d6d170b946...` |
| 65 | 2026-12-04T08:47:48.731117+00:00 | fix_test | fix-verifier | phase=tests_with_fix | `8d416bb47cc0...` |
| 66 | 2026-12-04T08:47:48.756212+00:00 | tool_call | i2f-tools | tool=verify_fix, agent=i2f-fix-drafter, result=ok | `db51520b8b39...` |
| 67 | 2026-12-04T08:47:48.917287+00:00 | model_input | i2f-fix-drafter | agent=i2f-fix-drafter | `3a9df332d83f...` |
| 68 | 2026-12-04T08:47:48.927444+00:00 | model_output | i2f-fix-drafter | agent=i2f-fix-drafter | `dcd3fb366d92...` |
| 69 | 2026-12-04T08:47:48.935955+00:00 | tool_call | i2f-tools | tool=submit_fix, agent=i2f-fix-drafter, result=ok | `08d326b961ca...` |
| 70 | 2026-12-04T08:47:48.944586+00:00 | approval_requested | run-controller |  | `590f51bd00fb...` |
| 71 | 2026-12-04T08:47:48.990942+00:00 | tool_call | i2f-tools | tool=request_approval, agent=i2f-orchestrator, result=ok | `1a44dfb5e894...` |
| 72 | 2026-12-04T08:47:48.996981+00:00 | approval_decision | run-controller | decision=approve | `5033a201fd35...` |
| 73 | 2026-12-04T08:47:49.029085+00:00 | external_write | run-controller | action=create_branch, result=ok | `09e38ec6216e...` |
| 74 | 2026-12-04T08:47:49.042042+00:00 | external_write | run-controller | action=open_draft_pr, result=ok | `26cc86804f49...` |
| 75 | 2026-12-04T08:47:49.050298+00:00 | run_closed | run-controller | outcome=published | `48c517e3682a...` |
