import json
from typing import Any, NamedTuple


class Finding(NamedTuple):
    line: int
    check: str
    severity: str
    message: str


SEVERITIES = ("error", "warning", "info")


def show(v: Any) -> str:
    return json.dumps(v, ensure_ascii=True)
