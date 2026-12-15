"""The reason-code table. One source of truth for both generated artifacts.

The order of this list is the order the checks run in, in the Solidity contract and
in the Python guard. A code that means something different on one side would be a
parity bug, so both generators read this table and nothing else.
"""

from typing import NamedTuple


class Reason(NamedTuple):
    name: str
    code: int
    text: str


REASONS = (
    Reason("Approved", 0, "the policy allows this transaction"),
    Reason(
        "PolicyInactive",
        1,
        "the policy is closed: the expiry latch is set, or the deadline has passed",
    ),
    Reason("WrongChain", 2, "ctx.chainId is not the chain the spec targets"),
    Reason("SenderMismatch", 3, "ctx.sender is not the account signing the transaction"),
    Reason("NotSingleCall", 4, "a sponsored transaction must carry exactly one call"),
    Reason("TargetNotAllowed", 5, "the call target is not on the allowlist"),
    Reason("SelectorNotAllowed", 6, "the target is allowlisted but this selector is not"),
    Reason("GasLimitTooHigh", 7, "ctx.gasLimit exceeds the gas cap for this entry"),
    Reason("GasPriceTooHigh", 8, "ctx.maxFeePerGas exceeds the spec gas-price cap"),
    Reason("QuotaExhausted", 9, "the sender quota cannot cover gasLimit * maxFeePerGas"),
)

APPROVED = 0
CODES = {r.name: r.code for r in REASONS}
NAMES = {r.code: r.name for r in REASONS}
TEXT = {r.code: r.text for r in REASONS}


def name(code: int) -> str:
    return NAMES.get(code, f"Unknown({code})")
