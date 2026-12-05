import re
from decimal import Decimal, InvalidOperation
from typing import NamedTuple, Optional


class Number(NamedTuple):
    value: Decimal
    scientific: bool
    places: int


def parse_number(text: str) -> Optional[Number]:
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?(?:[eE]-?[0-9]+)?', text):
        return None
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError, OverflowError):
        return None
    exponent = value.as_tuple().exponent
    return Number(value, 'e' in text or 'E' in text, max(0, -exponent))
