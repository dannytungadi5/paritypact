"""Load, validate and canonicalize a ParityPact spec.

The canonical form is what gets hashed: sorted allowlist entries, lowercase hex,
integers rather than YAML strings. Two specs that describe the same policy produce
the same POLICY_HASH, which is how a reviewer can tell that the deployed contract and
the guard in their hand came from the same file.
"""

import json
import re
from typing import Any, Dict

import yaml
from eth_utils import keccak

from . import GENERATOR_VERSION

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SELECTOR_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class SpecError(ValueError):
    """The spec is malformed or outside what ParityPact supports."""


def _addr(value: Any, where: str) -> str:
    if not isinstance(value, str) or not ADDRESS_RE.match(value.strip()):
        raise SpecError(f"{where}: expected a 0x-prefixed 20-byte address, got {value!r}")
    return value.strip().lower()


def _selector(value: Any, where: str) -> str:
    if not isinstance(value, str) or not SELECTOR_RE.match(value.strip()):
        raise SpecError(f"{where}: expected a 0x-prefixed 4-byte selector, got {value!r}")
    return value.strip().lower()


def _uint(value: Any, where: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and value.strip().isdigit():
            value = int(value.strip())
        else:
            raise SpecError(f"{where}: expected an integer, got {value!r}")
    if value < minimum:
        raise SpecError(f"{where}: expected >= {minimum}, got {value}")
    return value


def load(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    return normalize(raw, source=path)


def normalize(raw: Dict[str, Any], source: str = "<memory>") -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise SpecError(f"{source}: top level must be a mapping")

    version = _uint(raw.get("version"), "version", 1)
    if version != 1:
        raise SpecError(f"{source}: unsupported spec version {version}")

    name = str(raw.get("name", "")).strip()
    if not NAME_RE.match(name):
        raise SpecError(f"{source}: name must match {NAME_RE.pattern}, got {name!r}")

    chain_id = _uint(raw.get("chain_id"), "chain_id", 1)

    policy = raw.get("policy")
    if not isinstance(policy, dict):
        raise SpecError(f"{source}: policy block is required")

    entries = policy.get("allowlist")
    if not isinstance(entries, list) or not entries:
        raise SpecError(f"{source}: policy.allowlist must be a non-empty list")

    gas = policy.get("gas") or {}
    default_cap = _uint(gas.get("max_gas_limit"), "policy.gas.max_gas_limit", 1)
    max_gas_price = _uint(gas.get("max_gas_price_wei"), "policy.gas.max_gas_price_wei", 1)

    allowlist = []
    seen = set()
    for index, entry in enumerate(entries):
        where = f"policy.allowlist[{index}]"
        if not isinstance(entry, dict):
            raise SpecError(f"{where}: expected a mapping")
        target = _addr(entry.get("target"), f"{where}.target")
        selector = _selector(entry.get("selector"), f"{where}.selector")
        cap = entry.get("max_gas_limit", default_cap)
        cap = _uint(cap, f"{where}.max_gas_limit", 1)
        key = (target, selector)
        if key in seen:
            raise SpecError(f"{where}: duplicate entry for {target} {selector}")
        seen.add(key)
        allowlist.append({"target": target, "selector": selector, "max_gas_limit": cap})
    allowlist.sort(key=lambda item: (item["target"], item["selector"]))

    quotas = policy.get("quotas") or {}
    default_quota = _uint(quotas.get("default_wei", 0), "policy.quotas.default_wei", 0)
    per_sender_raw = quotas.get("per_sender") or {}
    if not isinstance(per_sender_raw, dict):
        raise SpecError(f"{source}: policy.quotas.per_sender must be a mapping")
    per_sender = {}
    for address, amount in per_sender_raw.items():
        key = _addr(address, "policy.quotas.per_sender key")
        per_sender[key] = _uint(amount, f"policy.quotas.per_sender[{key}]", 0)

    expiry = policy.get("expiry") or {}
    expires_at = _uint(expiry.get("expires_at_unix"), "policy.expiry.expires_at_unix", 1)

    return {
        "version": version,
        "name": name,
        "chain_id": chain_id,
        "allowlist": allowlist,
        "gas": {"max_gas_limit": default_cap, "max_gas_price_wei": max_gas_price},
        "quotas": {"default_wei": default_quota, "per_sender": dict(sorted(per_sender.items()))},
        "expiry": {"expires_at_unix": expires_at},
    }


def canonical_bytes(spec: Dict[str, Any]) -> bytes:
    return json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")


HASH_DOMAIN = b"paritypact/policy-hash/v1"


def policy_hash(spec: Dict[str, Any]) -> str:
    """Hash of the policy *and* the generator that compiled it.

    Two artifacts built from the same spec by different compiler versions must not share a
    hash: the policy text can stay the same while the emitted rules change. Binding the
    generator version into the hash is what makes the parity check mean something.
    """
    material = HASH_DOMAIN + b"\x00" + GENERATOR_VERSION.encode() + b"\x00" + canonical_bytes(spec)
    return "0x" + keccak(material).hex()
