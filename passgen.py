"""
SeQue – Password Generator Utility
====================================
Cryptographically secure password generator using ``secrets`` (CSPRNG).

Features
--------
* Configurable length and character-class toggles.
* Guarantees at least one character from every enabled class (avoids the
  "shuffle bias" pitfall of naive generators).
* ``estimate_entropy`` gives bits-of-entropy so the UI can show a strength
  meter.
"""

from __future__ import annotations

import math
import secrets
import string
from typing import Optional

# ---------------------------------------------------------------------------
#  Character pools
# ---------------------------------------------------------------------------
_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase
_DIGITS = string.digits
_SYMBOLS = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~"

# ---------------------------------------------------------------------------
#  Public API
# ---------------------------------------------------------------------------

def generate_password(
    length: int = 20,
    *,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """
    Return a cryptographically random password of the requested *length*.

    At least one character from each enabled class is guaranteed.
    Raises ``ValueError`` if length is less than the number of enabled classes
    (can't guarantee representation otherwise).
    """
    pools: list[str] = []
    if use_lower:
        pools.append(_LOWER)
    if use_upper:
        pools.append(_UPPER)
    if use_digits:
        pools.append(_DIGITS)
    if use_symbols:
        pools.append(_SYMBOLS)

    if not pools:
        raise ValueError("At least one character class must be enabled.")
    if length < len(pools):
        raise ValueError(
            f"Length ({length}) must be >= enabled classes ({len(pools)})."
        )

    # 1. Pick one character from each required pool.
    mandatory = [secrets.choice(pool) for pool in pools]

    # 2. Fill the rest from the combined alphabet.
    alphabet = "".join(pools)
    remaining = [secrets.choice(alphabet) for _ in range(length - len(mandatory))]

    # 3. Shuffle with Fisher-Yates (secrets-based).
    result = mandatory + remaining
    _secure_shuffle(result)

    return "".join(result)


def estimate_entropy(password: str) -> float:
    """
    Estimate the bits of entropy for *password* based on its character
    classes and length.  (Rough metric for a UI strength bar.)
    """
    pool_size = 0
    if any(c in _LOWER for c in password):
        pool_size += len(_LOWER)
    if any(c in _UPPER for c in password):
        pool_size += len(_UPPER)
    if any(c in _DIGITS for c in password):
        pool_size += len(_DIGITS)
    if any(c in _SYMBOLS for c in password):
        pool_size += len(_SYMBOLS)
    if pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def password_strength_label(entropy: float) -> str:
    """Human-readable label for the given entropy value."""
    if entropy < 40:
        return "Weak"
    if entropy < 60:
        return "Fair"
    if entropy < 80:
        return "Strong"
    return "Very Strong"


# ---------------------------------------------------------------------------
#  Internal
# ---------------------------------------------------------------------------

def _secure_shuffle(lst: list) -> None:
    """In-place Fisher-Yates shuffle using ``secrets.randbelow``."""
    for i in range(len(lst) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        lst[i], lst[j] = lst[j], lst[i]
