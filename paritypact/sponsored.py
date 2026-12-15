"""Sign a Pharos sponsored transaction (type 0x53) with nothing but the standard library
and the two crypto helpers that ship with eth-account.

The envelope is the one the protocol defines:

    0x53 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value,
                 data, accessList, payer, payerData, yParity, r, s])

and the sender signs the digest of the same list without the signature. `r` and `s` are
encoded as minimal integers: a leading zero byte makes the node reject the transaction
with TX_DECODE_FAILED roughly once in 128 signatures.
"""

from typing import Any, Dict, Optional, Sequence

import rlp
from eth_keys import keys
from eth_utils import keccak

from .numbers import UINT64_MAX, UINT256_MAX, to_uint

TX_TYPE = 0x53


def _int(value: int) -> bytes:
    """Minimal big-endian integer: 0 is the empty string, never 0x00."""
    if value == 0:
        return b""
    return int(value).to_bytes((int(value).bit_length() + 7) // 8, "big")


def _to_bytes(value: str) -> bytes:
    text = value[2:] if value.startswith("0x") else value
    return bytes.fromhex(text)


def _data(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = str(value)
    return _to_bytes(text) if text not in ("", "0x") else b""


def _access_list(entries: Sequence[Dict[str, Any]]) -> list:
    return [
        [_to_bytes(entry["address"]), [_to_bytes(key) for key in entry.get("storageKeys", [])]]
        for entry in entries
    ]


def sign(
    private_key: str,
    *,
    chain_id: int,
    nonce: int,
    max_fee_per_gas: int,
    max_priority_fee_per_gas: int = 0,
    gas_limit: int,
    to: str,
    value: int = 0,
    data: Any = b"",
    payer: str,
    payer_data: Any = b"",
    access_list: Sequence[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """Return {raw, hash, sender} for a sponsored transaction."""
    # The 0x53 envelope carries these five as unsigned 64-bit fields, which is narrower than
    # the sponsor's PaymentContext (uint256 for chainId and both fee fields). The signer holds
    # the envelope to the envelope's rule; the guard and the encoder hold the context to the
    # ABI's rule. value stays uint256 because it is not one of the five.
    chain_id = to_uint(chain_id, "chain_id", UINT64_MAX)
    nonce = to_uint(nonce, "nonce", UINT64_MAX)
    max_priority_fee_per_gas = to_uint(max_priority_fee_per_gas, "max_priority_fee_per_gas", UINT64_MAX)
    max_fee_per_gas = to_uint(max_fee_per_gas, "max_fee_per_gas", UINT64_MAX)
    gas_limit = to_uint(gas_limit, "gas_limit", UINT64_MAX)
    value = to_uint(value, "value")

    key = keys.PrivateKey(_to_bytes(private_key))
    payload = [
        _int(chain_id),
        _int(nonce),
        _int(max_priority_fee_per_gas),
        _int(max_fee_per_gas),
        _int(gas_limit),
        _to_bytes(to),
        _int(value),
        _data(data),
        _access_list(access_list),
        _to_bytes(payer),
        _data(payer_data),
    ]
    digest = keccak(b"\x53" + rlp.encode(payload))
    signature = key.sign_msg_hash(digest)
    y_parity = signature.v - 27 if signature.v >= 27 else signature.v
    signed = payload + [_int(y_parity), _int(signature.r), _int(signature.s)]
    raw = b"\x53" + rlp.encode(signed)
    return {
        "raw": "0x" + raw.hex(),
        "hash": "0x" + keccak(raw).hex(),
        "sender": "0x" + key.public_key.to_checksum_address()[2:].lower(),
    }
