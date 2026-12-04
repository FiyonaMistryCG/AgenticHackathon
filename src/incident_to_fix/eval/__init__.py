"""incident_to_fix.eval: the Evaluation_Harness (Req 12).

* :class:`EvalHarness` / :class:`EvalSettings` - run every Seeded_Incident headless
  (``i2f eval run``) and return an :class:`EvalResult`.
* :mod:`.metrics` - pure metric formulas (timings, root cause, masking, reductions).
* :mod:`.acceptance` - hidden acceptance tests in a harness-only working copy.
* :mod:`.results` - the structured result model consumed by the report writers.
* :mod:`.report` - JSON/Markdown reports and the README supported-models table (19.2).
"""

from .acceptance import AcceptanceRunner
from .harness import EvalHarness, EvalSettings
from .report import (
    load_results,
    render_markdown,
    render_models_table,
    update_readme,
    write_reports,
)
from .results import (
    AcceptanceResult,
    AggregateMetrics,
    BaselineComparison,
    EvalResult,
    IncidentEval,
    MaskingScore,
    RootCauseMatch,
    RunTimings,
)

__all__ = [
    "AcceptanceResult",
    "AcceptanceRunner",
    "AggregateMetrics",
    "BaselineComparison",
    "EvalHarness",
    "EvalResult",
    "EvalSettings",
    "IncidentEval",
    "MaskingScore",
    "RootCauseMatch",
    "RunTimings",
    "load_results",
    "render_markdown",
    "render_models_table",
    "update_readme",
    "write_reports",
]
