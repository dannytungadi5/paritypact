"""Behaviour the audit asked for: default quota, value, signer, malformed input."""

import unittest

from paritypact import compiler, evm, spec as specmod
from paritypact.guard import ChainState, Guard

DEFAULT_SPEC = {
    "version": 1,
    "name": "default-quota-check",
    "chain_id": 688689,
    "policy": {
        "allowlist": [
            {"target": "0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983", "selector": "0xa444f5e9", "max_gas_limit": 300000}
        ],
        "gas": {"max_gas_limit": 300000, "max_gas_price_wei": 20_000_000_000},
        "quotas": {
            "default_wei": 500_000_000_000_000,
            "per_sender": {"0xB0d09167Bb230b315A38127f0bec0a041Af764D3": 0},
        },
        "expiry": {"expires_at_unix": 4_000_000_000},
    },
}

UNLISTED = "0xE000000000000000000000000000000000000006"
LISTED_ZERO = "0xB0d09167Bb230b315A38127f0bec0a041Af764D3"
TARGET = "0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983"
DATA = "0xa444f5e9" + "00" * 31 + "01"


def _source(spec):
    return compiler.emit_solidity(spec, specmod.policy_hash(spec))


def ctx(sender, value=0, gas_limit=100_000, max_fee=1_000_000_000):
    return {
        "chain_id": 688689,
        "sender": sender,
        "nonce": 1,
        "gas_limit": gas_limit,
        "max_fee_per_gas": max_fee,
        "effective_priority_fee_per_gas": 0,
        "calls": [{"to": TARGET, "value": value, "data": DATA}],
        "payer_data": "0x",
    }


class DefaultQuotaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = specmod.normalize(DEFAULT_SPEC)
        cls.guard = Guard(cls.spec)
        cls.chain = evm.LocalChain(cls.spec, _source(cls.spec))
        for address in (UNLISTED, LISTED_ZERO):
            cls.chain.fund(address)
        cls.state = ChainState.initial(cls.spec, now=1_800_000_000)

    def test_unlisted_sender_uses_the_default_on_both_sides(self):
        case = ctx(UNLISTED, gas_limit=100_000, max_fee=1_000_000_000)
        decision = self.guard.evaluate(case, self.state, UNLISTED)
        self.assertEqual(self.guard.reason_name(decision.reason), "Approved")
        self.assertTrue(self.chain.will_pay(case, UNLISTED))
        self.assertEqual(self.chain.check_payment(case, UNLISTED)[0], decision.reason)

    def test_unlisted_sender_over_the_default_is_declined_on_both_sides(self):
        case = ctx(UNLISTED, gas_limit=300_000, max_fee=20_000_000_000)  # 6e15 > 5e14
        decision = self.guard.evaluate(case, self.state, UNLISTED)
        self.assertEqual(self.guard.reason_name(decision.reason), "QuotaExhausted")
        self.assertFalse(self.chain.will_pay(case, UNLISTED))
        self.assertEqual(self.chain.check_payment(case, UNLISTED)[0], decision.reason)

    def test_sender_listed_with_zero_stays_zero(self):
        case = ctx(LISTED_ZERO, gas_limit=100_000, max_fee=1_000_000_000)
        decision = self.guard.evaluate(case, self.state, LISTED_ZERO)
        self.assertEqual(self.guard.reason_name(decision.reason), "QuotaExhausted")
        self.assertFalse(self.chain.will_pay(case, LISTED_ZERO))
        self.assertEqual(self.chain.check_payment(case, LISTED_ZERO)[0], decision.reason)


class ValueTests(unittest.TestCase):
    def test_value_must_be_zero_on_both_sides(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        chain = evm.LocalChain(spec, _source(spec))
        chain.fund(UNLISTED)
        state = ChainState.initial(spec, now=1_800_000_000)
        case = ctx(UNLISTED, value=1)
        decision = guard.evaluate(case, state, UNLISTED)
        self.assertEqual(guard.reason_name(decision.reason), "NonZeroValue")
        self.assertFalse(chain.will_pay(case, UNLISTED))
        self.assertEqual(chain.check_payment(case, UNLISTED)[0], decision.reason)


class SignerTests(unittest.TestCase):
    def test_guard_requires_a_verified_signer(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        case = ctx(UNLISTED)
        self.assertEqual(guard.reason_name(guard.evaluate(case, state, None).reason), "SenderMismatch")
        other = "0x1111111111111111111111111111111111111111"
        self.assertEqual(guard.reason_name(guard.evaluate(case, state, other).reason), "SenderMismatch")


class InputFormatTests(unittest.TestCase):
    def test_numbers_may_be_decimal_or_hex_strings(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        decimal = ctx(UNLISTED)
        hexadecimal = ctx(UNLISTED)
        for key in ("chain_id", "nonce", "gas_limit", "max_fee_per_gas"):
            hexadecimal[key] = hex(hexadecimal[key])
        hexadecimal["calls"][0]["value"] = "0x0"
        self.assertEqual(
            guard.reason_name(guard.evaluate(decimal, state, UNLISTED).reason),
            guard.reason_name(guard.evaluate(hexadecimal, state, UNLISTED).reason),
        )

    def test_empty_signer_is_refused(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        for signer in (None, "", "   "):
            decision = guard.evaluate(ctx(UNLISTED), state, signer)
            self.assertEqual(guard.reason_name(decision.reason), "SenderMismatch", signer)


class OrderTests(unittest.TestCase):
    def test_expiry_is_decided_before_identity(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        expired = ChainState.initial(spec, now=4_000_000_001, expired=True)
        for signer in (None, "", UNLISTED):
            decision = guard.evaluate(ctx(UNLISTED), expired, signer)
            self.assertEqual(guard.reason_name(decision.reason), "PolicyInactive", signer)


class RangeTests(unittest.TestCase):
    def test_numbers_outside_the_abi_range_are_refused(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        cases = []
        for field, value in (
            ("gas_limit", 2**64),
            ("max_fee_per_gas", 2**256),
            ("chain_id", -1),
            ("nonce", 2**64),
            ("effective_priority_fee_per_gas", 2**256),
        ):
            case = ctx(UNLISTED)
            case[field] = value
            cases.append(case)
        case = ctx(UNLISTED)
        case["calls"][0]["value"] = 2**256
        cases.append(case)
        for case in cases:
            decision = guard.evaluate(case, state, UNLISTED)
            self.assertEqual(guard.reason_name(decision.reason), "MalformedContext", case)

    def test_the_wrapper_requires_a_signer(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        with self.assertRaises(TypeError):
            guard.evaluate(ctx(UNLISTED), state)


class MalformedTests(unittest.TestCase):
    def test_malformed_context_is_a_decline_not_an_exception(self):
        spec = specmod.normalize(DEFAULT_SPEC)
        guard = Guard(spec)
        state = ChainState.initial(spec, now=1_800_000_000)
        broken = [
            {},
            {"sender": "not-an-address", "chain_id": 688689, "calls": [], "gas_limit": 1, "max_fee_per_gas": 1},
            {"sender": UNLISTED, "chain_id": "x", "calls": [{"to": TARGET}], "gas_limit": 1, "max_fee_per_gas": 1},
            {"sender": UNLISTED, "chain_id": 688689, "calls": [{}], "gas_limit": 1, "max_fee_per_gas": 1},
        ]
        for case in broken:
            decision = guard.evaluate(case, state, UNLISTED)
            self.assertEqual(guard.reason_name(decision.reason), "MalformedContext", case)


if __name__ == "__main__":
    unittest.main()
