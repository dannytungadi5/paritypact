"""ParityPact: one policy spec, two artifacts that cannot drift apart."""

# Bumped whenever the generated artifacts change shape. It is part of POLICY_HASH, so two
# artifacts built by different compiler versions can never share a hash.
GENERATOR_VERSION = "1.2.0"

__version__ = GENERATOR_VERSION
