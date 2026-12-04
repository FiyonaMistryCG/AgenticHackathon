# Publishing checklist

[Back to README](../README.md)

Run from the kit root before pushing to GitLab and publishing to the catalog.

- [ ] Replace `<team-name>` and `<team-contact-email>` with the team name and a team mailbox (no personal data) in `apm.yml` (`author`), `catalog.yml` (`owner.team`, `owner.contact`), [LICENSE](../LICENSE) and the README.
- [ ] Replace `<namespace>` in the README install line with the final catalog path, and `<demo-video-link>` in [docs/samples/screenshots/README.md](samples/screenshots/README.md).
- [ ] Review the catalog host's publishing guidelines and adjust `catalog.yml` if needed.
- [ ] `uv run i2f package validate --strict` passes (placeholders count as failures in strict mode; without `--strict` they are the only 3 warnings).
- [ ] `uv run i2f package scan` reports `CLEAN`. PNG screenshots are skipped as binary; they are rendered only from the path-sanitised files in `docs/samples/`.
- [ ] `uv run python scripts/sync_apm.py --check` passes (bundled engine and hook masker match `src/`).
- [ ] `uv run pytest -q -m "not integration"` passes.
- [ ] Record a manual baseline: engineers who do not know the seeded defects triage each incident with their usual tools; record wall-clock time to a correct root cause and to a passing fix in `dataset/baseline.json` and set `"source": "manual"`. Re-run `uv run i2f eval run --automated --replay-dir tests/fixtures/replay` so the report labels reductions as measured.
- [ ] Optional: run a live-model evaluation (`uv run i2f eval run --automated`) and `uv run i2f eval readme-table`.
- [ ] Optional: refresh evidence with `uv run python scripts/build_demo_evidence.py` and `uv run python scripts/capture_screens.py`.
- [ ] Push to the GitLab repository (a new branch, then merge through review).
- [ ] Publish to the catalog (assets.engine.capgemini.com) and check that `apm install https://assets.engine.capgemini.com/<namespace>/incident-to-fix` deploys all artifacts (`i2f verify-install`).
- [ ] Submit the hackathon submission form by 7 Dec 2026, 23:59 CET.
