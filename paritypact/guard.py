"""The off-chain half of ParityPact: load a generated guard and decide a context.

The guard never re-implements the policy. It execs the module the compiler emitted for
the spec, so the code a caller runs is the code in `paritypact/generated/`.
"""

import types
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from . import compiler, spec as specmod


@dataclass
class ChainState:
    """Everything the guard needs to read from chain before deciding."""

    now: int
    expired: bool = False
    remaining_wei: Dict[int, int] = field(default_factory=dict)
    default_wei: int = 0

    @classmethod
    def initial(cls, spec: Dict[str, Any], now: int, expired: bool = False) -> "ChainState":
        remaining = {
            int(address, 16): int(amount)
            for address, amount in spec["quotas"]["per_sender"].items()
        }
        return cls(
            now=int(now),
            expired=bool(expired),
            remaining_wei=remaining,
            default_wei=int(spec["quotas"]["default_wei"]),
        )


@dataclass
class Decision:
    reason: int
    reserve_wei: int
    remaining_wei: int

    @property
    def approved(self) -> bool:
        return self.reason == 0


def load_module(spec: Dict[str, Any]) -> types.ModuleType:
    """Compile the spec and exec its guard, in memory."""
    source = compiler.emit_guard(spec, specmod.policy_hash(spec))
    module = types.ModuleType(f"paritypact.generated.{compiler.guard_module_name(spec)}")
    exec(compile(source, "<generated guard>", "exec"), module.__dict__)
    return module


class Guard:
    def __init__(self, spec: Dict[str, Any], module: Optional[types.ModuleType] = None):
        self.spec = spec
        self.module = module or load_module(spec)

    @classmethod
    def from_spec_path(cls, path: str) -> "Guard":
        return cls(specmod.load(path))

    @property
    def policy_hash(self) -> str:
        return self.module.POLICY_HASH

    def evaluate(self, ctx: Dict[str, Any], state: ChainState, msg_sender: str) -> Decision:
        """Decide one context. `msg_sender` is required: pass the account you verified."""
        reason, reserve, remaining = self.module.evaluate(ctx, state, msg_sender)
        return Decision(int(reason), int(reserve), int(remaining))

    def reason_name(self, code: int) -> str:
        return self.module.REASON_NAMES.get(int(code), f"Unknown({code})")

    def reason_text(self, code: int) -> str:
        return self.module.REASON_TEXT.get(int(code), "")
