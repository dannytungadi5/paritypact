#!/usr/bin/env python3
"""The Atlantic boundary run: decide two contexts, then send the one that should pass.

Boundary 1 (accepted): a sponsored call with gasLimit exactly at the entry's gas cap.
Boundary 2 (declined): the same context with gasLimit one above the cap. The guard must
stop it before signing, so no nonce is burned and no gas is paid.

Both decisions are also asked of the sponsor that is already deployed on Atlantic
(ChallengeSponsor, whose policy spec/cohort-136.yaml describes), with eth_call, so the
off-chain guard and the on-chain policy answer the same question side by side.

    python scripts/boundary.py --rpc-url https://atlantic.dplabs-internal.com \
        --key-env PRIVATE_KEY_A --out evidence/boundary.json [--broadcast]

The private key is read from the environment variable named by --key-env. It is never
printed, written or logged.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from paritypact import evm, reference, spec as specmod
from paritypact.guard import ChainState, Guard
from paritypact.rpc import Rpc
from paritypact.sponsored import sign

CHALLENGE_SPONSOR = "0xfa219F1493D5ee63cEbC266327E40F0A299D431B"
REFERENCE_APP = "0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983"
RUN_SELECTOR = "0xa444f5e9"

# The reference sponsor's Decision enum lives in paritypact/reference.py.
THEIR_DECISIONS = reference.REFERENCE_ENUM
NAME_MAP = reference.REFERENCE_TO_OUR
CHECKPAYMENT_SELECTOR = keccak(text=f"checkPayment({evm.PAYMENT_CONTEXT_TYPE})")[:4]
QUOTA_RESERVED_TOPIC = "0x" + keccak(text="QuotaReserved(address,uint64,uint256,uint256)").hex()


def hexint(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def build_ctx(sender, nonce, gas_limit, max_fee, data, chain_id=688689):
    return {
        "chain_id": chain_id,
        "sender": sender,
        "nonce": int(nonce),
        "gas_limit": int(gas_limit),
        "max_fee_per_gas": int(max_fee),
        "effective_priority_fee_per_gas": 0,
        "calls": [{"to": REFERENCE_APP, "value": 0, "data": data}],
        "payer_data": "0x",
    }


def ask_sponsor(rpc, ctx):
    data = "0x" + (
        CHECKPAYMENT_SELECTOR + abi_encode([evm.PAYMENT_CONTEXT_TYPE], [evm.ctx_tuple(ctx)])
    ).hex()
    raw = rpc.eth_call(CHALLENGE_SPONSOR, data, sender=ctx["sender"])
    decision, reserve, remaining = abi_decode(["uint8", "uint256", "uint256"], bytes.fromhex(raw[2:]))
    return {
        "decision": THEIR_DECISIONS[int(decision)],
        "mapped_reason": NAME_MAP.get(THEIR_DECISIONS[int(decision)], "unmapped"),
        "reserve_wei": str(reserve),
        "remaining_wei": str(remaining),
    }


def read_remaining(rpc, sender, block="latest"):
    return hexint(
        rpc.eth_call(
            CHALLENGE_SPONSOR,
            "0x" + keccak(text="remainingBudgetWei(address)")[:4].hex() + sender[2:].rjust(64, "0"),
            block=block,
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc-url", default="https://atlantic.dplabs-internal.com")
    parser.add_argument("--spec", default="spec/cohort-136.yaml")
    parser.add_argument("--key-env", default="PRIVATE_KEY_A")
    parser.add_argument("--gas-cap", type=int, default=300000)
    parser.add_argument("--out", default="evidence/boundary.json")
    parser.add_argument("--broadcast", action="store_true")
    args = parser.parse_args()

    spec = specmod.load(args.spec)
    guard = Guard(spec)
    rpc = Rpc(args.rpc_url)

    key = os.environ.get(args.key_env, "").strip()
    if not key:
        raise SystemExit(f"{args.key_env} is not set")
    sender = sign(
        key, chain_id=spec["chain_id"], nonce=0, max_fee_per_gas=1, gas_limit=1,
        to=REFERENCE_APP, payer=CHALLENGE_SPONSOR,
    )["sender"]
    sender = "0x" + sender[2:]

    nonce = hexint(rpc.call("eth_getTransactionCount", [sender, "pending"]))
    gas_price = hexint(rpc.call("eth_gasPrice", []))
    data = RUN_SELECTOR + "00" * 31 + "01"  # run(1)

    remaining = read_remaining(rpc, sender)
    paused = hexint(rpc.eth_call(CHALLENGE_SPONSOR, "0x" + keccak(text="paused()")[:4].hex()))
    state = ChainState(
        now=int(time.time()),
        expired=bool(paused),
        remaining_wei={int(sender, 16): remaining},
        default_wei=int(spec["quotas"]["default_wei"]),
    )
    print(f"sender {sender}")
    print(f"nonce {nonce}  gasPrice {gas_price}  remaining budget {remaining}  paused {bool(paused)}")

    results = {}
    for label, gas_limit in (("accepted", args.gas_cap), ("declined", args.gas_cap + 1)):
        ctx = build_ctx(sender, nonce, gas_limit, gas_price, data)
        decision = guard.evaluate(ctx, state, sender)
        sponsor = ask_sponsor(rpc, ctx)
        results[label] = {
            "ctx": ctx,
            "guard": {
                "approved": decision.approved,
                "reason": guard.reason_name(decision.reason),
                "reason_code": decision.reason,
                "reason_text": guard.reason_text(decision.reason),
                "reserve_wei": str(decision.reserve_wei),
                "remaining_wei": str(decision.remaining_wei),
            },
            "sponsor_preview": sponsor,
            "agree": sponsor["mapped_reason"] == guard.reason_name(decision.reason),
        }
        print(
            f"{label:9s} gasLimit {gas_limit}: guard {guard.reason_name(decision.reason):18s}"
            f" sponsor {sponsor['decision']:18s} agree={results[label]['agree']}"
        )

    evidence = {
        "chain_id": spec["chain_id"],
        "sponsor": CHALLENGE_SPONSOR,
        "target": REFERENCE_APP,
        "spec": spec["name"],
        "policy_hash": guard.policy_hash,
        "broadcast": bool(args.broadcast),
        # Everything in this block was read before anything was signed. Nothing later is
        # allowed to rewrite these numbers.
        "captured_at_broadcast": {
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "sender": sender,
            "nonce": nonce,
            "gas_price_wei": gas_price,
            "remaining_budget_wei": str(remaining),
            "boundaries": results,
        },
    }

    if args.broadcast:
        accepted = results["accepted"]["ctx"]
        if not results["accepted"]["guard"]["approved"]:
            raise SystemExit("the guard declined the boundary we meant to send; not broadcasting")
        signed = sign(
            key, chain_id=spec["chain_id"], nonce=accepted["nonce"],
            max_fee_per_gas=accepted["max_fee_per_gas"], gas_limit=accepted["gas_limit"],
            to=REFERENCE_APP, value=0, data=accepted["calls"][0]["data"],
            payer=CHALLENGE_SPONSOR, payer_data=b"",
        )
        balance_before = hexint(rpc.call("eth_getBalance", [sender, "latest"]))
        print(f"raw hash {signed['hash']}")
        sent = rpc.call("eth_sendRawTransaction", [signed["raw"]])
        print(f"sent {sent}")

        receipt = None
        for _ in range(45):
            receipt = rpc.call("eth_getTransactionReceipt", [sent])
            if receipt:
                break
            time.sleep(2)
        if not receipt:
            evidence["outcome"] = "INCONCLUSIVE_TIMEOUT"
        else:
            block = hexint(receipt["blockNumber"])
            balance_after = hexint(rpc.call("eth_getBalance", [sender, hex(block)]))
            remaining_after = read_remaining(rpc, sender, block=hex(block))
            logs = []
            for entry in receipt["logs"]:
                topics = entry["topics"]
                if topics and topics[0].lower() == QUOTA_RESERVED_TOPIC:
                    reserved, remaining_log = abi_decode(["uint256", "uint256"], bytes.fromhex(entry["data"][2:]))
                    logs.append({
                        "event": "QuotaReserved",
                        "emitted_by": entry["address"],
                        "sender": "0x" + topics[1][-40:],
                        "nonce": int(topics[2], 16),
                        "reserved_wei": str(reserved),
                        "remaining_wei": str(remaining_log),
                    })
            gas_used = hexint(receipt["gasUsed"])
            effective = hexint(receipt["effectiveGasPrice"])
            evidence["outcome"] = "INCLUDED"
            # Read after the transaction landed, in the block it landed in.
            evidence["re_read_after_inclusion"] = {
                "read_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "block": block,
                "sender_balance_wei": str(balance_after),
                "remaining_budget_wei": str(remaining_after),
            }
            evidence["tx"] = {
                "hash": receipt["transactionHash"],
                "block": block,
                "type": receipt["type"],
                "status": receipt["status"],
                "gas_limit": accepted["gas_limit"],
                "gas_used": gas_used,
                "effective_gas_price_wei": effective,
                "fee_wei": str(gas_used * effective),
                "sender_balance_before_wei": str(balance_before),
                "sender_balance_after_wei": str(balance_after),
                "sender_delta_wei": str(balance_after - balance_before),
                "remaining_budget_wei_after": str(remaining_after),
                "payer_logs": logs,
            }
            print(json.dumps(evidence["tx"], indent=2))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"written {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
