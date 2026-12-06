"""An educational, dependency-free hash cracker."""

from .algorithms import SUPPORTED_ALGORITHMS, compute_hash, identify_hash
from .cracker import CrackOutcome, Target, crack

__version__ = "0.1.0"
__all__ = [
    "CrackOutcome",
    "SUPPORTED_ALGORITHMS",
    "Target",
    "compute_hash",
    "crack",
    "identify_hash",
    "__version__",
]
