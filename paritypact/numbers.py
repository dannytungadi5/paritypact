"""One validator for every numeric field.

A `PaymentContext` carries numbers that end up in an ABI encoder, a signed transaction and a
policy decision. All three must agree on what a valid number is, so they all call `to_uint`.
"""

from typing import Any

UINT64_MAX = 2**64 - 1
UINT256_MAX = 2**256 - 1

FIELD_MAXIMUMS = {
    "chain_id": UINT256_MAX,
    "nonce": UINT64_MAX,
    "gas_limit": UINT64_MAX,
    "max_fee_per_gas": UINT256_MAX,
    "max_priority_fee_per_gas": UINT256_MAX,
    "effective_priority_fee_per_gas": UINT256_MAX,
    "value": UINT256_MAX,
    "now": UINT256_MAX,
    "remaining_wei": UINT256_MAX,
}


def to_uint(value: Any, field: str, maximum: int = UINT256_MAX) -> int:
    """A number as an int, checked against the ABI type it will be encoded as.

    Accepts a JSON int, a decimal string or a 0x-prefixed hex string. Raises ValueError when
    the value is not a number or does not fit, so a caller can refuse instead of encoding a
    truncated value.
    """
    if isinstance(value, bool):
        raise ValueError(f"{field}: a boolean is not a number")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{field}: empty")
        result = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    else:
        raise ValueError(f"{field}: expected a number, got {type(value).__name__}")
    if result < 0 or result > maximum:
        raise ValueError(f"{field}: {result} is outside 0..{maximum}")
    return result
