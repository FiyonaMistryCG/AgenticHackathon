"""Vendored synthetic name lists.

Used by the PERSON_NAME detector and (later) by the dataset generator so that every
injected synthetic name is detectable. Generic given/family names only; combinations
are fictional. Ambiguous English words (for example "May", "Will", "Mark") are
deliberately excluded to limit false positives in log prose.
"""

from __future__ import annotations

__all__ = ["FIRST_NAMES", "LAST_NAMES"]

FIRST_NAMES: tuple[str, ...] = (
    "Alice", "Amara", "Anika", "Ben", "Carlos", "Chloe", "Daniel", "Elena", "Emeka",
    "Farah", "Fatima", "Felix", "Hana", "Hugo", "Ingrid", "Isaac", "Jasmine", "Javier",
    "Kenji", "Lars", "Leila", "Lucia", "Marta", "Mateo", "Mei", "Nadia", "Nikhil",
    "Noah", "Olivia", "Omar", "Priya", "Rafael", "Ravi", "Sofia", "Tariq", "Tomas",
    "Uma", "Victor", "Yara", "Zoe",
)

LAST_NAMES: tuple[str, ...] = (
    "Andersen", "Banerjee", "Castillo", "Dubois", "Eriksson", "Fernandes", "Garcia",
    "Haddad", "Ivanova", "Johansson", "Kowalski", "Larsen", "Moreau", "Nakamura",
    "Novak", "Okafor", "Petrov", "Quinn", "Rossi", "Schmidt", "Silva", "Tanaka",
    "Usman", "Varga", "Weber", "Xu", "Yilmaz", "Zielinski",
)
