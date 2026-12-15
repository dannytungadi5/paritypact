"""How our reason codes line up with the ChallengeSponsor decision mirror.

The mirror is the small enum in scripts/boundary.py that names the decisions the deployed
reference sponsor returns. It is our own transcription, not an enum published by Pharos, so
treat it as a convenience for side-by-side comparison and not as an authority.

One caveat worth stating: the mirror's `Paused` state is not the same idea as our expiry
latch, so mapping PolicyInactive to it is a best fit and the expiry coverage of that mapping
has not been verified against the deployed contract.

Two of our codes have no mirror counterpart: GasPriceTooHigh (the mirror's contract leaves
price to the registry) and MalformedContext (a malformed context cannot be ABI encoded, so
the contract never sees one).
"""

MIRROR_ENUM = (
    "Approved",            # 0
    "Paused",              # 1
    "WrongChain",          # 2
    "SenderMismatch",      # 3
    "NotSingleCall",       # 4
    "WrongTarget",         # 5
    "NonZeroValue",        # 6
    "WrongSelector",       # 7
    "GasLimitTooHigh",     # 8
    "InsufficientBudget",  # 9
)

OUR_TO_MIRROR = {
    "Approved": "Approved",
    "PolicyInactive": "Paused",
    "WrongChain": "WrongChain",
    "SenderMismatch": "SenderMismatch",
    "NotSingleCall": "NotSingleCall",
    "TargetNotAllowed": "WrongTarget",
    "NonZeroValue": "NonZeroValue",
    "SelectorNotAllowed": "WrongSelector",
    "GasLimitTooHigh": "GasLimitTooHigh",
    "QuotaExhausted": "InsufficientBudget",
    "GasPriceTooHigh": None,
    "MalformedContext": None,
}

MIRROR_TO_OUR = {value: key for key, value in OUR_TO_MIRROR.items() if value}

# Names the boundary script already imports.
REFERENCE_ENUM = MIRROR_ENUM
REFERENCE_TO_OUR = MIRROR_TO_OUR


def from_mirror(index: int) -> str:
    """Our reason name for a mirror enum index."""
    if 0 <= index < len(MIRROR_ENUM):
        return MIRROR_TO_OUR.get(MIRROR_ENUM[index], f"unmapped({MIRROR_ENUM[index]})")
    return f"unknown({index})"


from_reference = from_mirror
