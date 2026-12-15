"""`python -m paritypact ...`, generate, fuzz, preflight."""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import compiler, fuzz, reasons as R, reference, spec as specmod
from .guard import ChainState, Guard

DEFAULT_SPECS = (
    "spec/cohort-136.yaml",
    "spec/example-b-mint-mirror.yaml",
)


def _spec_paths(args) -> List[str]:
    if args.spec:
        return list(args.spec)
    return [path for path in DEFAULT_SPECS if Path(path).exists()]


def cmd_generate(args) -> int:
    for path in _spec_paths(args):
        spec = specmod.load(path)
        digest = specmod.policy_hash(spec)
        contract = compiler.contract_name(spec)
        module = compiler.guard_module_name(spec)
        solidity_path = Path("contracts") / f"{contract}.sol"
        guard_path = Path("paritypact") / "generated" / f"{module}.py"
        solidity_path.parent.mkdir(parents=True, exist_ok=True)
        guard_path.parent.mkdir(parents=True, exist_ok=True)
        solidity_path.write_text(compiler.emit_solidity(spec, digest))
        guard_path.write_text(compiler.emit_guard(spec, digest))
        print(f"{path}")
        print(f"  policy hash {digest}")
        print(f"  {solidity_path}")
        print(f"  {guard_path}")
    return 0


def cmd_fuzz(args) -> int:
    summary = fuzz.run(
        args.spec or "spec/cohort-136.yaml",
        cases=args.cases,
        seed=args.seed,
        inject=args.inject,
    )
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(summary, indent=2) + "\n")
        print(f"summary written to {args.out}")
    return 1 if summary["mismatches"] else 0


def _load_state(args, spec: Dict[str, Any], ctx: Dict[str, Any]) -> ChainState:
    if args.state:
        raw = json.loads(Path(args.state).read_text() if args.state != "-" else sys.stdin.read())
        return ChainState(
            now=int(raw.get("now", int(time.time()))),
            expired=bool(raw.get("expired", False)),
            remaining_wei={int(k, 16): int(v) for k, v in raw.get("remaining_wei", {}).items()},
            default_wei=int(raw.get("default_wei", spec["quotas"]["default_wei"])),
        )
    if args.rpc_url:
        from .rpc import Rpc

        rpc = Rpc(args.rpc_url)
        sponsor = args.sponsor
        if not sponsor:
            raise SystemExit("--rpc-url needs --sponsor <address>")
        from eth_utils import keccak

        from .rpc import RpcError

        def read(signature: str, argument: str = "") -> Optional[int]:
            data = "0x" + keccak(text=signature)[:4].hex() + argument
            return int(rpc.eth_call(sponsor, data), 16)

        expired = False
        for flag in ("expired()", "paused()"):
            try:
                expired = read(flag) != 0
                break
            except RpcError:
                continue
        padded = ctx["sender"][2:].rjust(64, "0")
        remaining = 0
        for getter in ("remainingOf(address)", "remainingWei(address)", "remainingBudgetWei(address)"):
            try:
                remaining = read(getter, padded)
                break
            except RpcError:
                continue
        return ChainState(
            now=int(time.time()),
            expired=expired,
            remaining_wei={int(ctx["sender"], 16): remaining},
            default_wei=int(spec["quotas"]["default_wei"]),
        )
    state = ChainState.initial(spec, now=int(time.time()))
    return state


def cmd_preflight(args) -> int:
    spec = specmod.load(args.spec or "spec/cohort-136.yaml")
    raw = sys.stdin.read() if args.context == "-" else Path(args.context).read_text()
    ctx = json.loads(raw)
    guard = Guard(spec)
    state = _load_state(args, spec, ctx)
    signer = args.msg_sender or ctx["sender"]
    decision = guard.evaluate(ctx, state, signer)
    payload = {
                "spec": spec["name"],
                "policy_hash": guard.policy_hash,
                "approved": decision.approved,
                "reason": guard.reason_name(decision.reason),
                "reason_code": decision.reason,
                "reason_text": guard.reason_text(decision.reason),
        "reserve_wei": decision.reserve_wei,
        "remaining_wei": decision.remaining_wei,
        "signer": signer,
        "signer_source": "--msg-sender" if args.msg_sender else "ctx.sender (assumed, not verified)",
        "reference_enum": reference.OUR_TO_MIRROR.get(guard.reason_name(decision.reason)),
    }
    if args.rpc_url and args.sponsor:
        from . import preflight as preflight_checks
        from .rpc import Rpc

        rpc = Rpc(args.rpc_url)
        payload["environment"] = preflight_checks.check(
            rpc, ctx, args.sponsor, guard_reason=guard.reason_name(decision.reason)
        )
        payload["sponsor_preview_enum_index"] = preflight_checks.sponsor_preview(
            rpc, ctx, args.sponsor
        )
    print(json.dumps(payload, indent=2))
    return 0 if decision.approved else 2


def cmd_hash(args) -> int:
    for path in _spec_paths(args):
        spec = specmod.load(path)
        print(f"{path}\t{spec['name']}\t{specmod.policy_hash(spec)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="paritypact", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    generate = sub.add_parser("generate", help="write both artifacts from a spec")
    generate.add_argument("--spec", action="append", help="spec file (repeatable)")
    generate.set_defaults(func=cmd_generate)

    fuzz_cmd = sub.add_parser("fuzz", help="differential fuzz the guard against the contract")
    fuzz_cmd.add_argument("--spec", help="spec file")
    fuzz_cmd.add_argument("--cases", type=int, default=10_000)
    fuzz_cmd.add_argument("--seed", type=int, default=136)
    fuzz_cmd.add_argument("--inject", help="break the guard on purpose (control run)")
    fuzz_cmd.add_argument("--out", help="write the summary JSON here")
    fuzz_cmd.set_defaults(func=cmd_fuzz)

    preflight = sub.add_parser("preflight", help="decide one PaymentContext before signing")
    preflight.add_argument("--spec", help="spec file")
    preflight.add_argument("--context", required=True, help="PaymentContext JSON file, or - for stdin")
    preflight.add_argument("--state", help="state JSON file, or - for stdin")
    preflight.add_argument("--rpc-url", help="read state from this RPC endpoint")
    preflight.add_argument("--sponsor", help="deployed sponsor address for --rpc-url")
    preflight.add_argument("--msg-sender", help="account that will sign (defaults to ctx.sender)")
    preflight.set_defaults(func=cmd_preflight)

    hash_cmd = sub.add_parser("hash", help="print the policy hash of a spec")
    hash_cmd.add_argument("--spec", action="append")
    hash_cmd.set_defaults(func=cmd_hash)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
