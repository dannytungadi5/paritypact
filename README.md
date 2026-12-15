# ParityPact

Write a gasless policy once. Get the on-chain `willPay` contract and the off-chain preflight
guard from the same file, and a fuzzer that proves they never disagree.

```
spec/cohort-136.yaml
        |
        +--> contracts/ParityPactSponsorCohort136.sol          (on-chain policy)
        +--> paritypact/generated/cohort_136_guard.py          (off-chain guard)
                    |
                    +--> 10,000 random PaymentContexts, decided twice, compared
```

## What it is, in one line

Write the policy once, and prove that the on-chain contract and the off-chain guard never
disagree: same spec, two generated artifacts, one differential fuzz run that fails on the
first difference.

## The problem: two copies of one policy

A sponsored transaction is approved by `willPay` on chain. Good products also check the
same policy before signing, so a user does not burn a nonce and pay gas for a transaction
the sponsor will refuse. That means writing the policy twice, in two languages, and the two
copies drift. The drift is silent in both directions:

* The guard is looser than the chain: the user signs, the sponsor declines, the transaction
  is included with status `0x0`, the nonce is spent and the sender pays for the gas.
* The guard is tighter than the chain: the user is blocked from a transaction the sponsor
  would have paid for, and nobody notices because nothing fails.

Neither shows up as a crash. Both show up as a support ticket, or as a policy that quietly
stops doing what its author wrote.

ParityPact makes the two copies impossible to write by hand. The spec is the policy. Both
artifacts are generated from it, both embed the same `POLICY_HASH`, and a differential
fuzzer runs the same contexts through the Solidity contract and the Python guard and fails
on the first disagreement.

## Reproduce it offline, in one command

```bash
pip install -r requirements.txt          # Python 3.10 or newer; see the note below
python -m paritypact fuzz --cases 10000 --seed 136
```

`requirements.txt` pins `eth-tester` and `py-evm` to exact pre-release versions. Both are
published as pre-releases only, so a range like `eth-tester>=0.11` makes pip refuse the
install. Tested on CPython 3.10.12 in a clean virtualenv.

That compiles `contracts/ParityPactSponsorCohort136.sol` with solc, deploys it into an
in-process EVM, generates 10,000 `PaymentContext`s from `spec/cohort-136.yaml`, asks the
Python guard and the deployed contract about each one, and compares three things: approve or
decline, the reason code, and the numbers behind the decision (reserved wei, remaining quota).
No network, no keys, no wallet.

Expected output ends with `mismatches: 0`. The run takes about a minute.

Two more commands worth knowing:

```bash
python -m paritypact generate                                   # rewrite both artifacts from every spec
python -m paritypact fuzz --cases 400 --seed 7 --inject quota_off_by_one   # control: must FAIL
python -m paritypact preflight --context ctx.json --rpc-url https://atlantic.dplabs-internal.com \
    --sponsor 0xfa219F1493D5ee63cEbC266327E40F0A299D431B        # decide one context, live
```

## What a spec can say

Four things, and nothing else:

| Field | Meaning |
| --- | --- |
| `policy.allowlist[]` | which `(target, selector)` pairs a sponsored call may reach, and the gas cap for that pair |
| `policy.gas` | the default gas cap, and the global gas-price cap |
| `policy.quotas` | the upfront reservation each sender may spend, plus a default for senders not listed |
| `policy.expiry` | the deadline after which the policy stops sponsoring |

A quota is spent as `gasLimit * maxFeePerGas`, the worst case the contract can see before
execution. Settlement charges the real `gasUsed * effectiveGasPrice`.

One rule is not configurable: a sponsored call must carry no native value. Both artifacts
refuse it with the same code, because a payer should never pay for a transfer nobody approved.
That check is compiled in, so it does not appear in the spec and does not change the policy
hash.

`spec/example-b-mint-mirror.yaml` is a second, deliberately different policy: three
allowlist entries with three different gas caps across two targets, a 15 gwei price cap, a
shared default quota, a different deadline. Nothing in the compiler knows about the first
spec, and the second spec passes the same 10,000-case fuzz with 0 mismatches.

## Reason codes

Both artifacts carry the same table, in the same order. The contract returns the code from
`checkPayment()` and returns `false` from `willPay` for anything but code 0, so a decline
never reverts and an `eth_call` preview always gives a clean answer.

| Code | Reason | Check | Mirror index in `scripts/boundary.py` |
| --- | --- | --- | --- |
| 0 | `Approved` | nothing failed | 0 |
| 1 | `PolicyInactive` | the expiry latch is set, or the guard sees the deadline passed | 1 (`Paused`, a best fit, expiry coverage unverified) |
| 2 | `WrongChain` | `ctx.chainId` is not the spec's chain | 2 |
| 3 | `SenderMismatch` | `ctx.sender` is not the verified signing account | 3 |
| 4 | `NotSingleCall` | the transaction carries more or fewer than one call | 4 |
| 5 | `TargetNotAllowed` | the call target is not on the allowlist | 5 |
| 6 | `SelectorNotAllowed` | the target is allowlisted but this selector is not | 7 |
| 7 | `GasLimitTooHigh` | `ctx.gasLimit` is above the cap for that entry | 8 |
| 8 | `GasPriceTooHigh` | `ctx.maxFeePerGas` is above the spec's price cap | none |
| 9 | `QuotaExhausted` | the sender's quota cannot cover `gasLimit * maxFeePerGas` | 9 |
| 10 | `NonZeroValue` | the call carries native value | 6 |
| 11 | `MalformedContext` | the context is not a well formed `PaymentContext` | none |

The mirror is our own transcription of the decisions the deployed reference sponsor returns,
in `scripts/boundary.py`; it is not an enum published by Pharos. Two of our codes have no
counterpart there: `GasPriceTooHigh`, because that sponsor leaves price to the registry, and
`MalformedContext`, because a malformed context cannot be ABI encoded and never reaches a
contract. The preflight output prints the mirror index next to our code so the difference is
visible instead of implied.

The checks run in this order, in both artifacts: `PolicyInactive`, `WrongChain`,
`SenderMismatch`, `NotSingleCall`, `TargetNotAllowed`, `NonZeroValue`, `SelectorNotAllowed`,
`GasLimitTooHigh`, `GasPriceTooHigh`, `QuotaExhausted`. Expiry is decided before identity, so a
closed policy never depends on who is asking.

The guard requires the signing account as a mandatory argument and refuses a context whose
`sender` is not that account, including an empty one. It cannot verify a signature itself, so the caller must pass an
account it has already authenticated; that assumption is the one thing the guard trusts.

## Three design decisions that keep the policy deterministic

**Expiry does not read the clock.** Pharos asks a policy not to read `block.timestamp`,
`block.number` or `blockhash`, so that every node reaches the same decision. ParityPact
compiles the deadline into an immutable `EXPIRES_AT` plus a permissionless `expire()` that
latches `expired = true` once the deadline has passed. `willPay` only reads the latch. The
guard applies the deadline itself, so it is stricter than the chain in the window between
the deadline and the `expire()` transaction, and that is the safe direction to be wrong in.

**Quota is written per sender.** `willPay` touches `remainingWei[msg.sender]` and nothing
else, so two senders never conflict and a busy payer is not serialised by one hot slot.

**The hash covers the generator, not only the spec.** A spec can stay identical while the
compiler that reads it changes what it emits, so `POLICY_HASH` is taken over the spec and the
generator version together. Both artifacts carry the same `GENERATOR_VERSION` constant, and
two artifacts built by different compiler versions can never collide on a hash.

**A default quota needs a marker, not a zero.** A spec can grant every unlisted sender the
same quota. A mapping cannot tell "not set" from "set to zero", so the contract keeps
`quotaTouched[sender]` and returns `remainingWei[sender]` once set, `DEFAULT_QUOTA_WEI`
otherwise. The guard applies the same rule from the spec's `default_wei`. A sender listed
with zero stays at zero, which is a different case from a sender nobody listed, and the
fuzzer tests both.

## The differential fuzzer

Each case is one `PaymentContext`. The guard decides it in Python; the contract decides it
in a local EVM through `eth_call`. A run fails on any disagreement about the decision, the
reason code, or the reserved and remaining numbers.

Random contexts are not enough: a policy is only interesting at its edges. Every run is
built from recipes, so the edges are guaranteed to be covered rather than hoped for:

| Recipe | What it pins down |
| --- | --- |
| `gas_limit_at_cap`, `gas_limit_over_cap` | `gasLimit` exactly at the entry cap, and one above |
| `gas_price_at_cap`, `gas_price_over_cap` | `maxFeePerGas` exactly at the price cap, and one wei above |
| `quota_exact`, `quota_one_wei_short` | reservation exactly equal to the quota, and one wei short |
| `expired` | the deadline reached |
| `target_not_allowed`, `selector_wrong`, `short_calldata` | allowlist and selector matching |
| `quota_exhausted` | a sender with no quota, and a sender with one wei |
| `sender_mismatch`, `wrong_chain`, `multi_call`, `empty_calls` | context sanity |
| `default_quota_accept`, `default_quota_exhausted` | a sender nobody configured: the contract must fall back to the spec's default quota exactly like the guard, and refuse once the reservation passes it |
| `registered_zero` | a sender the spec lists with zero quota, which must not inherit the default |
| `nonzero_value` | a call that carries native value |
| `hex_numeric` | the same context with numbers written as 0x-prefixed strings |
| `empty_signer` | no verified signer at all (guard-only: a node never calls `willPay` as an empty address) |
| `out_of_range` | numbers outside the ABI type, such as a `gasLimit` above 2^64 (guard-only: the node could not encode it) |
| `valid_accept` | an ordinary sponsored call |
| `mixed_random`, `mixed_random_expired` | unconstrained mixes, to catch what the recipes miss |

The harness is only worth trusting if it can fail. Three deliberate one-line breakages of the
generated guard prove it does:

| Injected fault | Result on a 400-case run |
| --- | --- |
| `quota_off_by_one` (`<` becomes `<=`) | 19 mismatches |
| `gas_cap_off_by_one` (`>` becomes `>=`) | 82 mismatches |
| `price_cap_off_by_one` (`>` becomes `>=`) | 31 mismatches |

A clean run reports `mismatches: 0`; an injected one exits non-zero.

## What the evidence proves, and what it does not

The receipts prove the sponsored-transaction mechanism: type `0x53`, ChallengeSponsor as the
payer, a sender balance delta of zero, and a fee attributed from the receipt. They also show
that the guard's decision for that exact context matched the deployed sponsor's preview.

Parity itself is proven offline: the generated contract and the generated guard are compared
case by case in a local EVM, 9,568 and 9,586 comparison cases across the two specs, zero
disagreements.

A ParityPact-generated sponsor has never acted as a payer on Atlantic. It holds no locked
balance in SponsorRegistry and was never allowlisted, because Track 2 does not need one. Every
on-chain receipt here belongs to ChallengeSponsor, not to a contract ParityPact generated.

## Evidence on Atlantic

All of it is in `SUBMISSION_PROOF.md`, with the raw JSON under `evidence/`. In short:

* 10,000 cases on `spec/cohort-136.yaml` (seed 136) and 10,000 on the second spec (seed
  2026), 0 mismatches each.
* Boundary accepted: `gasLimit` exactly at the 300,000 cap, sponsored by ChallengeSponsor,
  receipt type `0x53`, status `0x1`, sender balance delta exactly 0, `QuotaReserved` log.
* Boundary declined: the same context with `gasLimit` 300,001, stopped by the guard before
  signing. The deployed sponsor's own preview says the same thing, and no nonce was spent.
* A clean control transaction from account B.

## Context format

A `PaymentContext` is plain JSON. Numbers may be JSON integers, decimal strings, or
0x-prefixed hex strings; the guard normalises all three. Addresses are 20-byte hex, checksummed
or lowercase. Calldata and `payer_data` are 0x-prefixed hex. Anything else is refused with
`MalformedContext` rather than raising, so a caller always gets a decision back.

Numbers are checked against the ABI type they will be encoded as: `uint64` for `nonce` and
`gas_limit`, `uint256` for the rest. Out of range is `MalformedContext`, never a truncation.
Python keys are snake_case and the ABI field names are camelCase, so `effective_priority_fee_per_gas`
in Python is `effectivePriorityFeePerGas` in `ISponsor`: same type, same position. Both spellings
are accepted on input.

The generated contract also answers ERC-165: true for `0x01ffc9a7` and for the ISponsor
interface id `0x1e0cf379`, false for anything else.

## Preflight rule coverage

A preflight is more than a policy decision. The ten rules a careful preflight checks, and
where each one lives here:

| Rule | Where it is handled |
| --- | --- |
| allowlist of target and selector | spec, contract, guard |
| gas cap | spec, contract, guard |
| quota per sender | spec, contract, guard |
| expiry | spec, contract latch, guard |
| payer identity (`ctx.sender` must be the signer) | contract (`msg.sender`), guard |
| sender activation | `preflight.check()`: nonce and balance read before deciding |
| sponsor funded | `preflight.check()`: registry locked balance reported |
| sponsor gas-price cap | `preflight.check()`: registry cap compared with `maxFeePerGas` |
| dry run / preview | `checkPayment()` on the contract, `python -m paritypact preflight` off chain |
| value must be zero | contract and guard, as a fixed rule that is compiled in rather than configured in the spec |
| voucher in `payerData` | deliberately out of scope: the spec has no voucher field, and `willPay` never reads `payerData` |
| malformed input | guard only: a context that cannot be parsed is a `MalformedContext` decline, never an exception |

## What this does not claim

* Not multi-tenant, no router, no dashboard, no hosted service. One spec, one policy, one
  deployment.
* No claim about acceptance rate, capital saved, or gas saved. None of that was measured.
* The fuzz result is a statement about the cases that ran: 10,000 per spec, on the seeds in
  the evidence files. It is not a proof for every possible context.
* Expiry parity assumes the `expire()` latch is set punctually. Between the deadline and that
  transaction the guard is stricter than the chain, by design.

## Layout

```
spec/                     the policy, one file per policy
contracts/                ISponsor.sol and the generated sponsors
paritypact/
  spec.py                 load, validate, canonicalize, hash
  reasons.py              the shared reason table
  compiler.py             spec -> Solidity, spec -> Python guard
  guard.py                run a generated guard
  evm.py                  compile, deploy, eth_call in a local EVM
  fuzz.py                 the differential fuzzer
  preflight.py            chain preconditions around a decision
  sponsored.py            sign a type 0x53 transaction
  rpc.py                  a small JSON-RPC client
scripts/boundary.py       the Atlantic boundary run
tests/                    unit tests, including the injection control
evidence/                 fuzz summaries and receipts
```

## License

MIT.
