"""Differential fuzzer: the off-chain guard against the compiled contract.

One case is one PaymentContext. The guard decides it in Python; the contract decides it
in a local EVM through eth_call. The two answers are compared on three things: approve or
decline, the reason code, and the numbers behind the decision (reserved wei and remaining
quota). A single mismatch fails the run.

The recipes below are not all random on purpose. The interesting contexts sit on the exact
boundaries a policy has: gasLimit at the cap and one above it, maxFeePerGas at the cap and
one wei above it, quota exactly equal to the reservation and one wei short, the deadline
itself, and a context whose sender is not the signer.
"""

import json
import random
import time
from typing import Any, Dict, List, Optional, Tuple

from eth_utils import to_checksum_address

from . import evm, reasons as R, spec as specmod
from .guard import ChainState, Guard

# Senders the harness configures beyond the spec, so the quota boundaries can be hit
# exactly. They exist only inside the local EVM.
EXTRAS = {
    "exact": "0xE000000000000000000000000000000000000001",
    "short": "0xE000000000000000000000000000000000000002",
    "tiny": "0xE000000000000000000000000000000000000003",
    "unknown": "0xE000000000000000000000000000000000000004",
    "alt": "0xE000000000000000000000000000000000000005",
    "default": "0xE000000000000000000000000000000000000006",
}

GWEI = 1_000_000_000

# Recipes whose context cannot exist on chain, so only the guard can be asked about them.
# An empty signer is not an address the node would ever call willPay as.
GUARD_ONLY = {"empty_signer", "out_of_range"}

# name, share of the run, the reason the recipe is built to produce
RECIPES: Tuple[Tuple[str, int, str], ...] = (
    ("valid_accept", 12, "Approved"),
    ("target_not_allowed", 8, "TargetNotAllowed"),
    ("selector_wrong", 8, "SelectorNotAllowed"),
    ("gas_limit_at_cap", 8, "Approved"),
    ("gas_limit_over_cap", 8, "GasLimitTooHigh"),
    ("gas_price_at_cap", 6, "Approved"),
    ("gas_price_over_cap", 6, "GasPriceTooHigh"),
    ("quota_exhausted", 8, "QuotaExhausted"),
    ("quota_exact", 6, "Approved"),
    ("quota_one_wei_short", 6, "QuotaExhausted"),
    ("expired", 8, "PolicyInactive"),
    ("sender_mismatch", 5, "SenderMismatch"),
    ("wrong_chain", 4, "WrongChain"),
    ("multi_call", 3, "NotSingleCall"),
    ("empty_calls", 2, "NotSingleCall"),
    ("short_calldata", 3, "SelectorNotAllowed"),
    ("default_quota_accept", 6, "Approved"),
    ("default_quota_exhausted", 6, "QuotaExhausted"),
    ("registered_zero", 4, "QuotaExhausted"),
    ("nonzero_value", 6, "NonZeroValue"),
    ("hex_numeric", 4, "Approved"),
    ("empty_signer", 3, "SenderMismatch"),
    ("out_of_range", 3, "MalformedContext"),
    ("mixed_random", 8, "any"),
    ("mixed_random_expired", 4, "any"),
)


class CaseBuilder:
    def __init__(self, spec: Dict[str, Any], rng: random.Random):
        self.spec = spec
        self.rng = rng
        self.allowlist = spec["allowlist"]
        self.chain_id = spec["chain_id"]
        self.cap_price = spec["gas"]["max_gas_price_wei"]
        self.expires_at = spec["expiry"]["expires_at_unix"]

        # Quotas: the spec's own senders, plus the boundary senders above.
        self.quotas: Dict[int, int] = {
            int(address, 16): int(amount)
            for address, amount in spec["quotas"]["per_sender"].items()
        }
        entry = self.allowlist[0]
        self.entry = entry
        self.entry_cap = entry["max_gas_limit"]
        self.exact_quota = self.entry_cap * GWEI
        self.quotas[int(EXTRAS["exact"], 16)] = self.exact_quota
        self.quotas[int(EXTRAS["short"], 16)] = self.exact_quota - 1
        self.quotas[int(EXTRAS["tiny"], 16)] = 1
        self.quotas[int(EXTRAS["unknown"], 16)] = 0
        self.quotas[int(EXTRAS["alt"], 16)] = self.exact_quota * 3
        # A sender nobody ever configures: it must fall back to the spec's default quota,
        # on the contract and in the guard, or the two disagree.
        self.default_sender = int(EXTRAS["default"], 16)
        self.default_wei = int(spec["quotas"]["default_wei"])
        self.listed_zero = [
            int(address, 16)
            for address, amount in spec["quotas"]["per_sender"].items()
            if int(amount) == 0
        ]

        # The richest spec sender, used whenever a recipe must get past the quota check.
        self.rich = max(self.quotas.items(), key=lambda item: item[1])[0]
        self.zero = int(EXTRAS["unknown"], 16)
        self.senders = list(self.quotas) + [self.default_sender]

        self.other_targets = [
            "0x" + "5a" * 20,
            "0x" + "00" * 19 + "07",
            "0x" + "dead" * 10,
        ]
        self.data_tail = "00" * 32

    # -- helpers ---------------------------------------------------------------

    def _addr(self, value: int) -> str:
        return "0x" + f"{value:040x}"

    def _allow_entry(self) -> Dict[str, Any]:
        return self.rng.choice(self.allowlist)

    def _data(self, selector: str) -> str:
        return selector + self.data_tail

    def _random_selector(self, exclude: Optional[List[str]] = None) -> str:
        while True:
            candidate = "0x" + bytes(self.rng.getrandbits(8) for _ in range(4)).hex()
            if exclude and candidate in exclude:
                continue
            return candidate

    def _ctx(
        self,
        sender: str,
        calls: List[Dict[str, Any]],
        gas_limit: int,
        max_fee: int,
        chain_id: Optional[int] = None,
        value: int = 0,
        payer_data: str = "0x",
    ) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id if chain_id is None else chain_id,
            "sender": to_checksum_address(sender),
            "nonce": self.rng.randrange(0, 2**32),
            "gas_limit": int(gas_limit),
            "max_fee_per_gas": int(max_fee),
            "effective_priority_fee_per_gas": 0,
            "calls": [
                {
                    "to": to_checksum_address(call["to"]),
                    "value": int(call.get("value", value)),
                    "data": call["data"],
                }
                for call in calls
            ],
            "payer_data": payer_data,
        }

    # -- recipes ---------------------------------------------------------------

    def build(self, category: str) -> Tuple[Dict[str, Any], str, str]:
        """Return (ctx, msg_sender, phase)."""
        rng = self.rng
        entry = self._allow_entry()
        cap = entry["max_gas_limit"]
        ok_call = {"to": entry["target"], "data": self._data(entry["selector"])}
        rich = self._addr(self.rich)

        if category == "valid_accept":
            gas_limit = rng.randint(21_000, cap)
            max_fee = rng.choice([GWEI, 1_500_000_000, self.cap_price])
            return self._ctx(rich, [ok_call], gas_limit, max_fee), rich, "active"

        if category == "target_not_allowed":
            target = rng.choice(self.other_targets)
            call = {"to": target, "data": self._data(entry["selector"])}
            return self._ctx(rich, [call], rng.randint(21_000, cap), GWEI), rich, "active"

        if category == "selector_wrong":
            wrong = self._random_selector(exclude=[e["selector"] for e in self.allowlist])
            call = {"to": entry["target"], "data": self._data(wrong)}
            return self._ctx(rich, [call], rng.randint(21_000, cap), GWEI), rich, "active"

        if category == "gas_limit_at_cap":
            return self._ctx(rich, [ok_call], cap, GWEI), rich, "active"

        if category == "gas_limit_over_cap":
            over = cap + rng.choice([1, 2, 1000, 50_000])
            return self._ctx(rich, [ok_call], over, GWEI), rich, "active"

        if category == "gas_price_at_cap":
            gas_limit = rng.randint(21_000, cap)
            return self._ctx(rich, [ok_call], gas_limit, self.cap_price), rich, "active"

        if category == "gas_price_over_cap":
            over = self.cap_price + rng.choice([1, 2, GWEI])
            return self._ctx(rich, [ok_call], rng.randint(21_000, cap), over), rich, "active"

        if category == "default_quota_accept":
            sender = self._addr(self.default_sender)
            call = {"to": self.entry["target"], "data": self._data(self.entry["selector"])}
            gas_limit = min(100_000, self.entry_cap)
            max_fee = max(1, self.default_wei // gas_limit)
            return self._ctx(sender, [call], gas_limit, max_fee), sender, "active"

        if category == "default_quota_exhausted":
            sender = self._addr(self.default_sender)
            call = {"to": self.entry["target"], "data": self._data(self.entry["selector"])}
            max_fee = min(self.cap_price, self.default_wei // self.entry_cap + 1)
            return self._ctx(sender, [call], self.entry_cap, max(1, max_fee)), sender, "active"

        if category == "registered_zero":
            sender = self._addr(self.listed_zero[0]) if self.listed_zero else self._addr(self.zero)
            call = {"to": self.entry["target"], "data": self._data(self.entry["selector"])}
            return self._ctx(sender, [call], rng.randint(21_000, self.entry_cap), GWEI), sender, "active"

        if category == "hex_numeric":
            ctx = self._ctx(rich, [ok_call], rng.randint(21_000, cap), GWEI)
            ctx["chain_id"] = hex(ctx["chain_id"])
            ctx["gas_limit"] = hex(ctx["gas_limit"])
            ctx["max_fee_per_gas"] = hex(ctx["max_fee_per_gas"])
            ctx["nonce"] = hex(ctx["nonce"])
            ctx["calls"][0]["value"] = hex(0)
            return ctx, rich, "active"

        if category == "out_of_range":
            ctx = self._ctx(rich, [ok_call], rng.randint(21_000, cap), GWEI)
            field = rng.choice(["gas_limit", "max_fee_per_gas", "chain_id", "value"])
            if field == "gas_limit":
                ctx["gas_limit"] = 2**64
            elif field == "max_fee_per_gas":
                ctx["max_fee_per_gas"] = 2**256
            elif field == "chain_id":
                ctx["chain_id"] = -1
            else:
                ctx["calls"][0]["value"] = 2**256
            return ctx, rich, "active"

        if category == "empty_signer":
            ctx = self._ctx(rich, [ok_call], rng.randint(21_000, cap), GWEI)
            return ctx, "", "active"

        if category == "nonzero_value":
            call = {
                "to": entry["target"],
                "data": self._data(entry["selector"]),
                "value": rng.choice([1, 10**15, 10**18]),
            }
            return self._ctx(rich, [call], rng.randint(21_000, cap), GWEI), rich, "active"

        if category == "quota_exhausted":
            sender = rng.choice([self._addr(self.zero), self._addr(int(EXTRAS["tiny"], 16))])
            return self._ctx(sender, [ok_call], rng.randint(21_000, cap), GWEI), sender, "active"

        if category == "quota_exact":
            sender = self._addr(int(EXTRAS["exact"], 16))
            call = {"to": self.entry["target"], "data": self._data(self.entry["selector"])}
            return self._ctx(sender, [call], self.entry_cap, GWEI), sender, "active"

        if category == "quota_one_wei_short":
            sender = self._addr(int(EXTRAS["short"], 16))
            call = {"to": self.entry["target"], "data": self._data(self.entry["selector"])}
            return self._ctx(sender, [call], self.entry_cap, GWEI), sender, "active"

        if category == "expired":
            gas_limit = rng.randint(21_000, cap)
            return self._ctx(rich, [ok_call], gas_limit, GWEI), rich, "expired"

        if category == "sender_mismatch":
            signer = self._addr(int(EXTRAS["alt"], 16))
            if signer == rich:  # the signer must be somebody else
                signer = self._addr(int(EXTRAS["unknown"], 16))
            ctx = self._ctx(rich, [ok_call], rng.randint(21_000, cap), GWEI)
            return ctx, signer, "active"

        if category == "wrong_chain":
            wrong = self.chain_id + rng.choice([1, -1, 13])
            ctx = self._ctx(rich, [ok_call], rng.randint(21_000, cap), GWEI, chain_id=wrong)
            return ctx, rich, "active"

        if category == "multi_call":
            second = self._allow_entry()
            calls = [ok_call, {"to": second["target"], "data": self._data(second["selector"])}]
            return self._ctx(rich, calls, rng.randint(21_000, cap), GWEI), rich, "active"

        if category == "empty_calls":
            return self._ctx(rich, [], rng.randint(21_000, cap), GWEI), rich, "active"

        if category == "short_calldata":
            call = {"to": entry["target"], "data": "0x" + "a4" * rng.choice([0, 1, 2, 3])}
            return self._ctx(rich, [call], rng.randint(21_000, cap), GWEI), rich, "active"

        # mixed_random / mixed_random_expired: nothing is chosen for a reason
        sender = self._addr(rng.choice(self.senders))
        if rng.random() < 0.5:
            target = rng.choice(self.allowlist)["target"]
        else:
            target = rng.choice(self.other_targets)
        data = self._data(
            rng.choice(self.allowlist)["selector"]
            if rng.random() < 0.6
            else self._random_selector()
        )
        calls = [{"to": target, "data": data}]
        if rng.random() < 0.05:
            calls.append({"to": rng.choice(self.other_targets), "data": "0x"})
        value = rng.choice([0, 0, 0, 1, 10**15])
        gas_limit = rng.choice(
            [rng.randint(21_000, self.entry_cap), self.entry_cap, self.entry_cap + 1, 21_000]
        )
        max_fee = rng.choice([GWEI, self.cap_price, self.cap_price + 1, rng.randint(0, GWEI)])
        chain = self.chain_id if rng.random() < 0.9 else self.chain_id + 7
        payer_data = "0x" if rng.random() < 0.8 else "0x" + bytes(rng.getrandbits(8) for _ in range(8)).hex()
        phase = "expired" if category == "mixed_random_expired" else "active"
        return (
            self._ctx(sender, calls, gas_limit, max_fee, chain_id=chain, value=value, payer_data=payer_data),
            sender,
            phase,
        )


def phase_is_expired_category(category: str) -> bool:
    return category in ("expired", "mixed_random_expired")


def plan_cases(cases: int, skip=()) -> List[Tuple[str, str]]:
    """Spread the run over the recipes."""
    recipes = [recipe for recipe in RECIPES if recipe[0] not in skip]
    total_share = sum(share for _, share, _ in recipes)
    plan: List[Tuple[str, str]] = []
    for name, share, expect in recipes:
        count = int(round(cases * share / total_share))
        plan.extend([(name, expect)] * count)
    # Trim or pad on the random recipe so the total is exactly `cases`.
    while len(plan) > cases:
        plan.pop()
    while len(plan) < cases:
        plan.append(("mixed_random", "any"))
    return plan


def run(
    spec_path: str,
    cases: int = 10_000,
    seed: int = 136,
    inject: Optional[str] = None,
    verbose: bool = True,
) -> Dict[str, Any]:
    spec = specmod.load(spec_path)
    rng = random.Random(seed)
    builder = CaseBuilder(spec, rng)

    guard = Guard(spec)
    if inject:
        guard = Guard(spec, _injected_module(spec, inject))

    chain = evm.LocalChain(spec)
    for sender in builder.senders:
        chain.fund(builder._addr(sender), 10**18)
    # The boundary senders exist only here: configure them on the contract too.
    for key in ("exact", "short", "tiny", "unknown", "alt"):
        address = int(EXTRAS[key], 16)
        chain.set_quota(builder._addr(address), builder.quotas[address])

    if chain.policy_hash().lower() != guard.policy_hash.lower():
        raise SystemExit(
            f"policy hash mismatch: contract {chain.policy_hash()} vs guard {guard.policy_hash}"
        )

    state_active = ChainState(
        now=0,
        expired=False,
        remaining_wei=dict(builder.quotas),
        default_wei=int(spec["quotas"]["default_wei"]),
    )
    state_expired = ChainState(
        now=0,
        expired=True,
        remaining_wei=dict(builder.quotas),
        default_wei=int(spec["quotas"]["default_wei"]),
    )

    # A default quota of zero cannot approve anything, so the accept recipe only makes
    # sense for a spec whose default is non-zero.
    skip = () if builder.default_wei > 0 else ("default_quota_accept",)
    plan = plan_cases(cases, skip=skip)
    # Expired cases run last, after the chain has been moved past the deadline.
    plan.sort(key=lambda item: item[0] in ("expired", "mixed_random_expired"))

    started = time.time()
    mismatches: List[Dict[str, Any]] = []
    unexpected: List[Dict[str, Any]] = []
    by_category: Dict[str, Dict[str, Any]] = {}
    by_reason: Dict[str, int] = {}
    approved = 0

    expired_phase_started = False
    for category, expect in plan:
        if phase_is_expired_category(category) and not expired_phase_started:
            chain.expire(spec["expiry"]["expires_at_unix"])
            expired_phase_started = True

        ctx, msg_sender, phase = builder.build(category)
        state = state_expired if phase == "expired" else state_active
        state.now = (
            rng.randrange(spec["expiry"]["expires_at_unix"] - 30 * 86400, spec["expiry"]["expires_at_unix"])
            if phase == "active"
            else spec["expiry"]["expires_at_unix"] + rng.randrange(0, 30 * 86400)
        )

        decision = guard.evaluate(ctx, state, msg_sender)
        if category in GUARD_ONLY:
            contract_ok = contract_reason = contract_reserve = contract_remaining = None
        else:
            contract_ok = chain.will_pay(ctx, msg_sender)
            contract_reason, contract_reserve, contract_remaining = chain.check_payment(ctx, msg_sender)

        bucket = by_category.setdefault(
            category, {"category": category, "cases": 0, "approved": 0, "denied": 0, "mismatches": 0}
        )
        bucket["cases"] += 1
        reason_name = guard.reason_name(decision.reason)
        by_reason[reason_name] = by_reason.get(reason_name, 0) + 1
        if decision.approved:
            approved += 1
            bucket["approved"] += 1
        else:
            bucket["denied"] += 1

        problems = []
        if category in GUARD_ONLY:
            problems = []
        elif contract_ok != decision.approved:
            problems.append("decision")
        if category not in GUARD_ONLY:
            if contract_reason != decision.reason:
                problems.append("reason")
            if contract_reserve != decision.reserve_wei or contract_remaining != decision.remaining_wei:
                problems.append("numbers")
            if contract_ok != (contract_reason == 0):
                problems.append("contract-internal")

        if problems:
            bucket["mismatches"] += 1
            mismatches.append(
                {
                    "category": category,
                    "fields": problems,
                    "guard": {
                        "reason": reason_name,
                        "reserve_wei": decision.reserve_wei,
                        "remaining_wei": decision.remaining_wei,
                    },
                    "contract": {
                        "will_pay": contract_ok,
                        "reason": R.name(contract_reason),
                        "reserve_wei": contract_reserve,
                        "remaining_wei": contract_remaining,
                    },
                    "ctx": _compact(ctx, msg_sender, state.now),
                }
            )
        elif expect != "any" and reason_name != expect:
            unexpected.append(
                {"category": category, "expected": expect, "got": reason_name, "ctx": _compact(ctx, msg_sender, state.now)}
            )

    duration = time.time() - started
    guard_only_cases = sum(row["cases"] for name, row in by_category.items() if name in GUARD_ONLY)
    summary = {
        "spec": spec["name"],
        "spec_path": spec_path,
        "policy_hash": guard.policy_hash,
        "cases": len(plan),
        "parity_cases": len(plan) - guard_only_cases,
        "guard_only_cases": guard_only_cases,
        "seed": seed,
        "injected_fault": inject,
        "mismatches": len(mismatches),
        "unexpected_decisions": len(unexpected),
        "approved": approved,
        "denied": len(plan) - approved,
        "contract_engine": f"solc {evm.SOLC_VERSION} + eth-tester (py-evm), eth_call",
        "duration_seconds": round(duration, 2),
        "by_category": [by_category[name] for name, _, _ in RECIPES if name in by_category],
        "by_reason": dict(sorted(by_reason.items())),
        "mismatch_examples": mismatches[:10],
        "unexpected_examples": unexpected[:10],
    }
    if verbose:
        _print_summary(summary)
    return summary


def _compact(ctx: Dict[str, Any], msg_sender: str, now: int) -> Dict[str, Any]:
    return {
        "chain_id": ctx["chain_id"],
        "sender": ctx["sender"],
        "msg_sender": msg_sender,
        "nonce": ctx["nonce"],
        "gas_limit": ctx["gas_limit"],
        "max_fee_per_gas": ctx["max_fee_per_gas"],
        "calls": [
            {"to": call["to"], "value": call["value"], "data": call["data"][:10] + "..."}
            for call in ctx["calls"]
        ],
        "now": now,
    }


def _injected_module(spec: Dict[str, Any], inject: str):
    """Deliberately break the guard, to prove the harness notices."""
    from . import compiler

    source = compiler.emit_guard(spec, specmod.policy_hash(spec))
    patches = {
        "quota_off_by_one": (
            "    if remaining == 0 or remaining < reserve:",
            "    if remaining == 0 or remaining <= reserve:",
        ),
        "gas_cap_off_by_one": (
            '    if to_uint(ctx["gas_limit"], "gas_limit", UINT64_MAX) > gas_cap:',
            '    if to_uint(ctx["gas_limit"], "gas_limit", UINT64_MAX) >= gas_cap:',
        ),
        "price_cap_off_by_one": (
            '    if to_uint(ctx["max_fee_per_gas"], "max_fee_per_gas") > MAX_GAS_PRICE_WEI:',
            '    if to_uint(ctx["max_fee_per_gas"], "max_fee_per_gas") >= MAX_GAS_PRICE_WEI:',
        ),
    }
    if inject not in patches:
        raise SystemExit(f"unknown injection {inject!r}; pick one of {sorted(patches)}")
    old, new = patches[inject]
    if source.count(old) != 1:
        raise SystemExit(f"injection {inject!r} did not find its anchor")
    patched = source.replace(old, new)

    import types

    module = types.ModuleType("paritypact.injected")
    exec(compile(patched, f"<injected guard: {inject}>", "exec"), module.__dict__)
    return module


def _print_summary(summary: Dict[str, Any]) -> None:
    print(f"spec {summary['spec']}  hash {summary['policy_hash']}")
    print(f"{summary['cases']} cases, seed {summary['seed']}, {summary['duration_seconds']}s")
    if summary["injected_fault"]:
        print(f"INJECTED FAULT: {summary['injected_fault']}")
    print("")
    print(f"{'recipe':24s} {'cases':>6s} {'ok':>6s} {'denied':>7s} {'mismatch':>9s}")
    for row in summary["by_category"]:
        print(
            f"{row['category']:24s} {row['cases']:6d} {row['approved']:6d} {row['denied']:7d} {row['mismatches']:9d}"
        )
    print("")
    print("reasons:", ", ".join(f"{k}={v}" for k, v in summary["by_reason"].items()))
    print("")
    if summary["mismatches"]:
        print(f"MISMATCHES: {summary['mismatches']} (first {len(summary['mismatch_examples'])} below)")
        for example in summary["mismatch_examples"]:
            print(json.dumps(example, indent=2))
    else:
        print("mismatches: 0")
    if summary["unexpected_decisions"]:
        print(f"unexpected decisions: {summary['unexpected_decisions']}")
        for example in summary["unexpected_examples"]:
            print(json.dumps(example, indent=2))
