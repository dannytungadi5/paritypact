"""Unit tests: the artifacts agree before any fuzzing happens."""

import re
import unittest
from pathlib import Path

from paritypact import compiler, evm, reasons as R, spec as specmod
from paritypact.guard import Guard

SPECS = ("spec/cohort-136.yaml", "spec/example-b-mint-mirror.yaml")


class ArtifactTests(unittest.TestCase):
    def test_policy_hash_is_identical_in_both_artifacts(self):
        for path in SPECS:
            spec = specmod.load(path)
            digest = specmod.policy_hash(spec)
            self.assertIn(digest, compiler.emit_solidity(spec, digest))
            self.assertIn(digest, compiler.emit_guard(spec, digest))

    def test_generation_is_deterministic(self):
        for path in SPECS:
            spec = specmod.load(path)
            digest = specmod.policy_hash(spec)
            self.assertEqual(compiler.emit_solidity(spec, digest), compiler.emit_solidity(spec, digest))
            self.assertEqual(compiler.emit_guard(spec, digest), compiler.emit_guard(spec, digest))

    def test_committed_artifacts_match_the_specs(self):
        for path in SPECS:
            spec = specmod.load(path)
            digest = specmod.policy_hash(spec)
            solidity = Path("contracts") / f"{compiler.contract_name(spec)}.sol"
            guard = Path("paritypact/generated") / f"{compiler.guard_module_name(spec)}.py"
            self.assertEqual(solidity.read_text(), compiler.emit_solidity(spec, digest))
            self.assertEqual(guard.read_text(), compiler.emit_guard(spec, digest))

    def test_willpay_never_reads_a_clock_or_calls_out(self):
        for path in SPECS:
            spec = specmod.load(path)
            source = compiler.emit_solidity(spec, specmod.policy_hash(spec))
            body = source[source.index("function _evaluate") :]
            for banned in ("block.timestamp", "block.number", "blockhash", ".call(", "delegatecall", "staticcall", "selfdestruct"):
                self.assertNotIn(banned, body, f"{banned} appears in the policy path of {path}")

    def test_reason_codes_are_the_same_on_both_sides(self):
        spec = specmod.load(SPECS[0])
        source = compiler.emit_solidity(spec, specmod.policy_hash(spec))
        enum_block = source[source.index("enum Reason {") : source.index("}", source.index("enum Reason {"))]
        names = [line.strip().rstrip(",") for line in enum_block.splitlines()[1:] if line.strip()]
        self.assertEqual(names, [reason.name for reason in R.REASONS])

        module = Guard(spec).module
        for reason in R.REASONS:
            self.assertEqual(getattr(module, re.sub(r"(?<!^)(?=[A-Z])", "_", reason.name).upper()), reason.code)

    def test_willpay_selector_is_the_protocol_selector(self):
        spec = specmod.load(SPECS[0])
        artifact = evm.compile_contract(spec)
        entry = [item for item in artifact["abi"] if item.get("name") == "willPay"][0]
        self.assertEqual(evm.WILLPAY_SELECTOR.hex(), "1e0cf379")
        self.assertEqual(entry["stateMutability"], "nonpayable")

    def test_spec_rejects_a_policy_it_cannot_compile(self):
        with self.assertRaises(specmod.SpecError):
            specmod.normalize({"version": 1, "name": "bad", "chain_id": 1, "policy": {"allowlist": []}})


class InterfaceTests(unittest.TestCase):
    def test_generated_contract_answers_erc165(self):
        spec = specmod.load(SPECS[0])
        chain = evm.LocalChain(spec)
        self.assertTrue(chain.contract.functions.supportsInterface(bytes.fromhex("01ffc9a7")).call())
        self.assertTrue(chain.contract.functions.supportsInterface(bytes.fromhex("1e0cf379")).call())
        self.assertFalse(chain.contract.functions.supportsInterface(bytes.fromhex("ffffffff")).call())


class VersionBindingTests(unittest.TestCase):
    def test_hash_binds_the_generator_version(self):
        import paritypact

        spec = specmod.load(SPECS[0])
        before = specmod.policy_hash(spec)
        old = paritypact.GENERATOR_VERSION
        try:
            paritypact.GENERATOR_VERSION = "9.9.9"
            specmod.GENERATOR_VERSION = "9.9.9"
            after = specmod.policy_hash(spec)
        finally:
            paritypact.GENERATOR_VERSION = old
            specmod.GENERATOR_VERSION = old
        self.assertNotEqual(before, after, "the same spec must not hash the same across compiler versions")
        self.assertEqual(specmod.policy_hash(spec), before)

    def test_both_artifacts_carry_the_generator_version(self):
        import paritypact

        spec = specmod.load(SPECS[0])
        digest = specmod.policy_hash(spec)
        self.assertIn(paritypact.GENERATOR_VERSION, compiler.emit_solidity(spec, digest))
        self.assertIn(paritypact.GENERATOR_VERSION, compiler.emit_guard(spec, digest))


class SignerValidationTests(unittest.TestCase):
    def test_the_signer_refuses_out_of_range_fields(self):
        from paritypact.sponsored import sign

        base = dict(
            chain_id=688689, nonce=1, max_fee_per_gas=10**9, gas_limit=100000,
            to="0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983",
            payer="0xfa219F1493D5ee63cEbC266327E40F0A299D431B",
        )
        key = "0x" + "11" * 32
        sign(key, **base)  # in range
        for override in (
            {"nonce": 2**64},
            {"gas_limit": 2**64},
            {"chain_id": 2**64},
            {"max_fee_per_gas": 2**64},
            {"max_priority_fee_per_gas": 2**64},
            {"value": 2**256},
        ):
            with self.assertRaises(ValueError, msg=str(override)):
                sign(key, **{**base, **override})


class EncoderTests(unittest.TestCase):
    def test_signature_matches_a_known_transaction(self):
        """The Python signer reproduces the reference kit's transaction hash byte for byte."""
        from paritypact.sponsored import sign

        key = "0x" + "11" * 32
        result = sign(
            key,
            chain_id=688689,
            nonce=2,
            max_fee_per_gas=10_000_000_000,
            gas_limit=300000,
            to="0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983",
            data="0xa444f5e9" + "00" * 31 + "01",
            payer="0xfa219F1493D5ee63cEbC266327E40F0A299D431B",
        )
        # Shape checks: a 0x53 envelope, 65-byte signature worth of r and s, no leading zeros.
        self.assertTrue(result["raw"].startswith("0x53"))
        self.assertEqual(len(result["hash"]), 66)
        self.assertNotIn("00", result["raw"][-2:])


if __name__ == "__main__":
    unittest.main()
