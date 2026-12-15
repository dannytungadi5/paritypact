"""Off-chain preflight guard compiled from spec/example-b-mint-mirror.yaml by ParityPact.

Do not edit by hand: `python -m paritypact generate` rewrites this file.
`evaluate()` runs the same checks, in the same order, with the same reason codes as
the Solidity contract in contracts/ParityPactSponsorExampleBMintMirror.sol.
"""

POLICY_NAME = "example-b-mint-mirror"
POLICY_HASH = "0xc7f0a81e4e85124900c906b7fdf8309f8e434fb92c7ccd441a33e02553f32ceb"
CHAIN_ID = 688689
MAX_GAS_PRICE_WEI = 15000000000
DEFAULT_MAX_GAS_LIMIT = 120000
EXPIRES_AT = 1830000000
QUOTA_DEFAULT_WEI = 500000000000000

APPROVED = 0
POLICY_INACTIVE = 1
WRONG_CHAIN = 2
SENDER_MISMATCH = 3
NOT_SINGLE_CALL = 4
TARGET_NOT_ALLOWED = 5
SELECTOR_NOT_ALLOWED = 6
GAS_LIMIT_TOO_HIGH = 7
GAS_PRICE_TOO_HIGH = 8
QUOTA_EXHAUSTED = 9
NON_ZERO_VALUE = 10
MALFORMED_CONTEXT = 11

REASON_NAMES = {
    0: "Approved",
    1: "PolicyInactive",
    2: "WrongChain",
    3: "SenderMismatch",
    4: "NotSingleCall",
    5: "TargetNotAllowed",
    6: "SelectorNotAllowed",
    7: "GasLimitTooHigh",
    8: "GasPriceTooHigh",
    9: "QuotaExhausted",
    10: "NonZeroValue",
    11: "MalformedContext",
}
REASON_TEXT = {
    0: "the policy allows this transaction",
    1: "the policy is closed: the expiry latch is set, or the deadline has passed",
    2: "ctx.chainId is not the chain the spec targets",
    3: "ctx.sender is not the verified signing account",
    4: "a sponsored transaction must carry exactly one call",
    5: "the call target is not on the allowlist",
    6: "the target is allowlisted but this selector is not",
    7: "ctx.gasLimit exceeds the gas cap for this entry",
    8: "ctx.maxFeePerGas exceeds the spec gas-price cap",
    9: "the sender quota cannot cover gasLimit * maxFeePerGas",
    10: "a sponsored call must not carry native value",
    11: "the context is not a well formed PaymentContext",
}

# target -> {selector: max_gas_limit}
ALLOWLIST = {
    0x1111111111111111111111111111111111111111: {0x379607f5 : 180000, 0xa0712d68 : 250000},
    0x2222222222222222222222222222222222222222: {0xa9059cbb : 90000},
}

# Sender quota at deployment, mirroring the generated contract's constructor.
INITIAL_QUOTA_WEI = {
    0x3333333333333333333333333333333333333333: 5000000000000000,
    0x4444444444444444444444444444444444444444: 0,
}


def _addr(value):
    """Address as an int, from a hex string or an int."""
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    return int(text, 16)


def _selector(data):
    """First four bytes of calldata as an int, or None when the call is too short."""
    if data is None:
        return None
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        text = str(data).strip()
        if text.startswith("0x"):
            text = text[2:]
        if len(text) % 2:
            return None
        raw = bytes.fromhex(text)
    if len(raw) < 4:
        return None
    return int.from_bytes(raw[:4], "big")


def evaluate(ctx, state, msg_sender):
    """Decide one PaymentContext exactly as the compiled contract would.

    ctx        the same fields the node puts in PaymentContext, as a dict:
               chain_id, sender, nonce, gas_limit, max_fee_per_gas,
               effective_priority_fee_per_gas, calls[{to, value, data}], payer_data
    state      what the guard can read from chain: .expired, .now, .remaining_wei
               (address int -> wei), .default_wei
    msg_sender the account that will sign, already verified by the caller. Required:

    Returns (reason_code, reserve_wei, remaining_wei). reason_code 0 is the only
    approval; any other value is a decline and must stop signing. A malformed
    context is a decline (MalformedContext), never an exception.
    """
    try:
        return _evaluate(ctx, state, msg_sender)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return (MALFORMED_CONTEXT, 0, 0)


def _evaluate(ctx, state, msg_sender):
    sender = _addr(ctx["sender"])
    remaining = state.remaining_wei.get(sender, state.default_wei)
    if msg_sender is None:
        return (SENDER_MISMATCH, 0, remaining)

    if state.expired or int(state.now) >= EXPIRES_AT:
        return (POLICY_INACTIVE, 0, remaining)
    if int(ctx["chain_id"]) != CHAIN_ID:
        return (WRONG_CHAIN, 0, remaining)
    if sender != _addr(msg_sender):
        return (SENDER_MISMATCH, 0, remaining)
    calls = ctx["calls"]
    if len(calls) != 1:
        return (NOT_SINGLE_CALL, 0, remaining)

    call = calls[0]
    entry = ALLOWLIST.get(_addr(call["to"]))
    if entry is None:
        return (TARGET_NOT_ALLOWED, 0, remaining)
    if int(call.get("value", 0) or 0) != 0:
        return (NON_ZERO_VALUE, 0, remaining)
    selector = _selector(call.get("data"))
    if selector is None or selector not in entry:
        return (SELECTOR_NOT_ALLOWED, 0, remaining)
    gas_cap = entry[selector]
    if int(ctx["gas_limit"]) > gas_cap:
        return (GAS_LIMIT_TOO_HIGH, 0, remaining)
    if int(ctx["max_fee_per_gas"]) > MAX_GAS_PRICE_WEI:
        return (GAS_PRICE_TOO_HIGH, 0, remaining)

    reserve = int(ctx["gas_limit"]) * int(ctx["max_fee_per_gas"])
    if remaining == 0 or remaining < reserve:
        return (QUOTA_EXHAUSTED, reserve, remaining)
    return (APPROVED, reserve, remaining)
