"""incident_to_fix.dataset: deterministic Synthetic_Dataset generator (task 12.1)."""

from .generator import DEFAULT_SEED, GENERATOR_VERSION, GenerationReport, generate_dataset
from .sensitive import ALL_CATEGORIES, SyntheticValues, is_fictional

__all__ = [
    "ALL_CATEGORIES",
    "DEFAULT_SEED",
    "GENERATOR_VERSION",
    "GenerationReport",
    "SyntheticValues",
    "generate_dataset",
    "is_fictional",
]
