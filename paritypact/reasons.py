"""The reason-code table. One source of truth for both generated artifacts.

Codes are stable identifiers, not the order the checks run in. The check order is listed
below and is identical in the Solidity contract and in the Python guard:

    PolicyInactive, WrongChain, SenderMismatch, NotSingleCall, TargetNotAllowed,
    NonZeroValue, SelectorNotAllowed, GasLimitTooHigh, GasPriceTooHigh, QuotaExhausted

MalformedContext never reaches the contract: a malformed PaymentContext cannot be ABI
encoded, so it is a guard-only outcome.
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
    Reason("SenderMismatch", 3, "ctx.sender is not the verified signing account"),
    Reason("NotSingleCall", 4, "a sponsored transaction must carry exactly one call"),
    Reason("TargetNotAllowed", 5, "the call target is not on the allowlist"),
    Reason("SelectorNotAllowed", 6, "the target is allowlisted but this selector is not"),
    Reason("GasLimitTooHigh", 7, "ctx.gasLimit exceeds the gas cap for this entry"),
    Reason("GasPriceTooHigh", 8, "ctx.maxFeePerGas exceeds the spec gas-price cap"),
    Reason("QuotaExhausted", 9, "the sender quota cannot cover gasLimit * maxFeePerGas"),
    Reason("NonZeroValue", 10, "a sponsored call must not carry native value"),
    Reason("MalformedContext", 11, "the context is not a well formed PaymentContext"),
)

APPROVED = 0
CODES = {r.name: r.code for r in REASONS}
NAMES = {r.code: r.name for r in REASONS}
TEXT = {r.code: r.text for r in REASONS}


def name(code: int) -> str:
    return NAMES.get(code, f"Unknown({code})")
