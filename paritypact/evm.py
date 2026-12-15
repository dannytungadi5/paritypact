"""A local EVM harness: compile the generated contract, deploy it, and eth_call it.

Nothing here talks to Atlantic. The point is that the on-chain half of the parity test
is real Solidity running in a real EVM, not a Python restatement of what the contract is
supposed to do.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import solcx
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak, to_checksum_address
from web3 import EthereumTesterProvider, Web3

from . import compiler

SOLC_VERSION = "0.8.20"
CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"
DEFAULT_GAS = 3_000_000

# The protocol fixes the struct; the selector follows from it and is checked by the tests.
PAYMENT_CONTEXT_TYPE = "(uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes)"
WILLPAY_SELECTOR = keccak(
    text="willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))"
)[:4]
CHECKPAYMENT_SELECTOR = keccak(
    text="checkPayment((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))"
)[:4]


def ensure_solc() -> None:
    if not any(str(v) == SOLC_VERSION for v in solcx.get_installed_solc_versions()):
        solcx.install_solc(SOLC_VERSION)


def _hex_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = str(value or "0x").strip()
    if text in ("", "0x"):
        return b""
    if text.startswith("0x"):
        text = text[2:]
    return bytes.fromhex(text)


def compile_contract(spec: Dict[str, Any], source: Optional[str] = None) -> Dict[str, Any]:
    """Compile the generated contract for this spec.

    `source` lets a caller compile a spec that has not been written to contracts/ yet,
    which is what the tests do for throwaway policies.
    """
    ensure_solc()
    name = compiler.contract_name(spec)
    if source is None:
        source = (CONTRACTS_DIR / f"{name}.sol").read_text()
    sources = {
        "ISponsor.sol": {"content": (CONTRACTS_DIR / "ISponsor.sol").read_text()},
        f"{name}.sol": {"content": source},
    }
    output = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": sources,
            "settings": {
                "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
                "optimizer": {"enabled": True, "runs": 200},
            },
        },
        solc_version=SOLC_VERSION,
    )
    artifact = output["contracts"][f"{name}.sol"][name]
    return {
        "name": name,
        "abi": artifact["abi"],
        "bytecode": "0x" + artifact["evm"]["bytecode"]["object"],
    }


UINT256_MAX = 2**256 - 1
UINT64_MAX = 2**64 - 1


def _num(value: Any, maximum: int = UINT256_MAX) -> int:
    """An int from a JSON int, a decimal string or a 0x-prefixed hex string.

    Raises ValueError when the value cannot be encoded in the ABI type it belongs to, the
    same rule the guard applies, so the encoder never silently truncates.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        result = value
    else:
        text = str(value).strip()
        result = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    if result < 0 or result > maximum:
        raise ValueError(f"out of range for the ABI type: {value!r}")
    return result


def ctx_tuple(ctx: Dict[str, Any]) -> Tuple:
    """The PaymentContext struct, as web3 wants it."""
    return (
        _num(ctx["chain_id"]),
        to_checksum_address(ctx["sender"]),
        _num(ctx["nonce"], UINT64_MAX),
        _num(ctx["gas_limit"], UINT64_MAX),
        _num(ctx["max_fee_per_gas"]),
        # Python keys are snake_case; the ABI field is effectivePriorityFeePerGas.
        _num(ctx.get("effective_priority_fee_per_gas", ctx.get("effectivePriorityFeePerGas", 0))),
        [
            (
                to_checksum_address(call["to"]),
                _num(call.get("value", 0)),
                _hex_bytes(call.get("data", "0x")),
            )
            for call in ctx["calls"]
        ],
        _hex_bytes(ctx.get("payer_data", "0x")),
    )


class LocalChain:
    """One deployed instance of the generated contract on an in-process EVM."""

    def __init__(self, spec: Dict[str, Any], solidity_source: Optional[str] = None):
        self.spec = spec
        self.artifact = compile_contract(spec, solidity_source)
        self.w3 = Web3(EthereumTesterProvider())
        self.owner = self.w3.eth.accounts[0]
        factory = self.w3.eth.contract(
            abi=self.artifact["abi"], bytecode=self.artifact["bytecode"]
        )
        receipt = self.w3.eth.wait_for_transaction_receipt(
            factory.constructor().transact({"from": self.owner, "gas": DEFAULT_GAS})
        )
        self.address = receipt.contractAddress
        self.contract = self.w3.eth.contract(address=self.address, abi=self.artifact["abi"])

    # -- state -----------------------------------------------------------------

    def fund(self, address: str, wei: int = 10**18) -> None:
        """Give a sender a balance so eth_call can price the call."""
        self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_transaction(
                {
                    "from": self.owner,
                    "to": to_checksum_address(address),
                    "value": int(wei),
                }
            )
        )

    def set_quota(self, sender: str, amount: int) -> None:
        self.w3.eth.wait_for_transaction_receipt(
            self.contract.functions.setQuota(
                to_checksum_address(sender), int(amount)
            ).transact({"from": self.owner, "gas": DEFAULT_GAS})
        )

    def expire(self, at: int) -> None:
        """Move the chain past the deadline and close the policy."""
        self.w3.provider.ethereum_tester.time_travel(int(at))
        self.w3.eth.wait_for_transaction_receipt(
            self.contract.functions.expire().transact({"from": self.owner, "gas": DEFAULT_GAS})
        )

    def is_expired(self) -> bool:
        return bool(self.contract.functions.expired().call())

    def policy_hash(self) -> str:
        return "0x" + self.contract.functions.POLICY_HASH().call().hex()

    # -- decisions -------------------------------------------------------------

    def _eth_call(self, selector: bytes, ctx: Dict[str, Any], sender: str) -> bytes:
        data = "0x" + (selector + abi_encode([PAYMENT_CONTEXT_TYPE], [ctx_tuple(ctx)])).hex()
        response = self.w3.provider.make_request(
            "eth_call",
            [
                {
                    "from": to_checksum_address(sender),
                    "to": self.address,
                    "data": data,
                    "gas": DEFAULT_GAS,
                },
                "latest",
            ],
        )
        if "error" in response:
            raise RuntimeError(f"eth_call failed: {response['error']}")
        return bytes.fromhex(response["result"][2:])

    def will_pay(self, ctx: Dict[str, Any], msg_sender: Optional[str] = None) -> bool:
        raw = self._eth_call(WILLPAY_SELECTOR, ctx, msg_sender or ctx["sender"])
        return bool(abi_decode(["bool"], raw)[0])

    def check_payment(
        self, ctx: Dict[str, Any], msg_sender: Optional[str] = None
    ) -> Tuple[int, int, int]:
        raw = self._eth_call(CHECKPAYMENT_SELECTOR, ctx, msg_sender or ctx["sender"])
        reason, reserve, remaining = abi_decode(["uint8", "uint256", "uint256"], raw)
        return int(reason), int(reserve), int(remaining)

    def remaining_of(self, sender: str) -> int:
        return int(self.contract.functions.remainingWei(to_checksum_address(sender)).call())
