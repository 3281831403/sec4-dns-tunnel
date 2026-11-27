"""DNS 隧道检测引擎包。"""

from .detect import (
    check_rate,
    count_unique,
    decide,
    detect_batch,
    label_entropy,
    parse_query,
    score,
    validate_policy,
)

__all__ = [
    "parse_query",
    "label_entropy",
    "count_unique",
    "check_rate",
    "score",
    "decide",
    "validate_policy",
    "detect_batch",
]