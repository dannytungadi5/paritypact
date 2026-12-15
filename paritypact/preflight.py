"""Chain preconditions a policy decision cannot see.

`evaluate()` answers one question: may this transaction be sponsored under the spec.
A real preflight also needs to know whether the sender can sign at all and whether the
sponsor can pay right now. Those are reads against the chain, not policy, so they live
here and are reported next to the decision instead of being folded into it.
"""

from typing import Any, Dict, List, Optional

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from . import evm, reference
from .rpc import Rpc, RpcError

REGISTRY = "0x6971878d08a820dcd2ac83a879752788ade4f6c5"
CHECKPAYMENT_SELECTOR = keccak(text=f"checkPayment({evm.PAYMENT_CONTEXT_TYPE})")[:4]


def _call(rpc: Rpc, to: str, signature: str, args: bytes = b"") -> bytes:
    selector = keccak(text=signature)[:4]
    return bytes.fromhex(rpc.eth_call(to, "0x" + (selector + args).hex())[2:])


def check(
    rpc: Rpc,
    ctx: Dict[str, Any],
    sponsor: str,
    registry: str = REGISTRY,
    guard_reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the preconditions. Each entry says pass, fail, or unknown."""
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: Optional[bool], detail: str) -> None:
        checks.append({"check": name, "pass": ok, "detail": detail})

    try:
        nonce = int(rpc.call("eth_getTransactionCount", [ctx["sender"], "latest"]), 16)
        balance = int(rpc.call("eth_getBalance", [ctx["sender"], "latest"]), 16)
        add(
            "sender_activated",
            nonce > 0 or balance > 0,
            f"nonce {nonce}, balance {balance} wei. A sender that has never received funds "
            "cannot send a sponsored transaction on this chain version.",
        )
    except (RpcError, ValueError) as error:
        add("sender_activated", None, f"unreadable: {error}")

    try:
        cap = int.from_bytes(
            _call(rpc, registry, "maxGasPriceOf(address)", bytes.fromhex(sponsor[2:]).rjust(32, b"\x00")),
            "big",
        )
        add(
            "sponsor_gas_price_cap",
            cap >= int(ctx["max_fee_per_gas"]),
            f"registry cap {cap} wei vs maxFeePerGas {ctx['max_fee_per_gas']} wei. "
            "Above the cap the node rejects the transaction before inclusion.",
        )
    except (RpcError, ValueError) as error:
        add("sponsor_gas_price_cap", None, f"unreadable: {error}")

    try:
        locked = int.from_bytes(
            _call(rpc, registry, "lockedBalanceOf(address)", bytes.fromhex(sponsor[2:]).rjust(32, b"\x00")),
            "big",
        )
        add(
            "sponsor_locked_balance",
            locked > 0,
            f"{locked} wei locked for the sponsor. The chain's water level is higher than this "
            "number; a sponsor near it can be rejected with TX_SPONSOR_BELOW_WATER_LEVEL.",
        )
    except (RpcError, ValueError) as error:
        add("sponsor_locked_balance", None, f"unreadable: {error}")

    try:
        raw = _call(rpc, registry, "withdrawalOf(address)", bytes.fromhex(sponsor[2:]).rjust(32, b"\x00"))
        amount, ready = abi_decode(["uint256", "uint256"], raw)
        add(
            "sponsor_not_exiting",
            int(amount) == 0,
            f"pending exit {amount} wei, ready block {ready}. A sponsor that is exiting sponsors nothing new.",
        )
    except (RpcError, ValueError) as error:
        add("sponsor_not_exiting", None, f"unreadable: {error}")

    preview_index = None
    if guard_reason is not None:
        index = sponsor_preview(rpc, ctx, sponsor)
        preview_index = index
        if index is None:
            add(
                "sponsor_agrees_with_guard",
                None,
                "the deployed sponsor exposes no checkPayment, so there is nothing to compare",
            )
        else:
            theirs = reference.from_mirror(index)
            add(
                "sponsor_agrees_with_guard",
                theirs == guard_reason,
                f"sponsor preview is enum index {index}, which maps to {theirs}; "
                f"the guard said {guard_reason}",
            )

    failed = [entry for entry in checks if entry["pass"] is False]
    return {
        "checks": checks,
        "all_pass": not failed,
        "failed": [entry["check"] for entry in failed],
        "sponsor_preview_enum_index": preview_index,
    }


def sponsor_preview(rpc: Rpc, ctx: Dict[str, Any], sponsor: str) -> Optional[int]:
    """Ask a deployed sponsor for its own decision, if it exposes one."""
    data = "0x" + (
        CHECKPAYMENT_SELECTOR + abi_encode([evm.PAYMENT_CONTEXT_TYPE], [evm.ctx_tuple(ctx)])
    ).hex()
    try:
        raw = bytes.fromhex(rpc.eth_call(sponsor, data, sender=ctx["sender"])[2:])
    except (RpcError, ValueError):
        return None
    decision = abi_decode(["uint8"], raw)[0]
    return int(decision)
