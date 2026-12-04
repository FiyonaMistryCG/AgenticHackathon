"""Shared pytest configuration and Hypothesis profiles.

Profiles:
- ``dev`` (default): 100 examples, local example database under ``.hypothesis/``.
- ``ci``: 200 examples, no deadline, with a committed example database under
  ``tests/.hypothesis-ci`` so shrunk counterexamples are replayed on later CI runs.
  (Hypothesis forbids combining ``derandomize`` with a database, so the saved DB is
  what makes failures reproducible.)

Select with ``HYPOTHESIS_PROFILE=ci``.
"""

import os
from pathlib import Path

from hypothesis import HealthCheck, settings
from hypothesis.database import DirectoryBasedExampleDatabase

_CI_DB = Path(__file__).parent / ".hypothesis-ci"

settings.register_profile("dev", max_examples=100)
settings.register_profile(
    "ci",
    max_examples=200,
    print_blob=True,
    database=DirectoryBasedExampleDatabase(str(_CI_DB)),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "dev"))
