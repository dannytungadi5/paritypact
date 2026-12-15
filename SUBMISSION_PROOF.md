# SUBMISSION_PROOF

ParityPact, Track 2 (preflight guard / diagnostics SDK), Pharos Build Gasless on Atlantic
testnet (chain ID 688689).

Every number below comes from a run that is in `evidence/` and can be repeated with the
command next to it. Nothing here was measured twice or rounded up.

Policy under test: `spec/cohort-136.yaml`
Policy hash: `0x394758418eb9f16f5522963ac9c5d4855371251718abdd45d072fa056964abea`
Generator version `1.3.0`, bound into that hash. The same value is embedded in
`contracts/ParityPactSponsorCohort136.sol` and in `paritypact/generated/cohort_136_guard.py`,
and the harness refuses to run when the contract and the guard report different hashes.

## What is proven where, and what is not

Three different things, kept apart on purpose.

**On chain**, the receipts prove the sponsored-transaction mechanism itself: a type `0x53`
transaction with ChallengeSponsor as the payer, a sender balance delta of zero, and a fee
attributed from the receipt. They also show that the guard's decision for that exact context
matched the deployed sponsor's own preview.

**Offline**, the generated ParityPact contract and the generated guard are compared case by
case in a local EVM. That is where parity is proven: same spec, two artifacts,
9,568 and 9,586 comparison cases, zero disagreements.

**Not proven, and not claimed:** a ParityPact-generated sponsor has never acted as a payer on
Atlantic. It has no locked balance in SponsorRegistry and was never allowlisted, because Track
2 does not need one. Every on-chain receipt here belongs to ChallengeSponsor, not to a contract
ParityPact generated.

---

## 1. Differential fuzz: 10,000 cases, 0 mismatches

```
$ python -m paritypact fuzz --cases 10000 --seed 136 --out evidence/fuzz-summary-cohort-136.json
10000 cases, seed 136, 55.47s
mismatches: 0
```

Of those 10,000 cases, **9,568 are parity cases** (the guard and the
compiled contract are both asked and compared) and **432 are guard-only**
contexts that cannot exist on chain: an empty signer, and numbers outside the ABI range. The
guard-only cases check the guard's own refusal and are never counted as comparisons.

A parity case counts as a mismatch if the two artifacts disagree about the decision, the reason
code, or the reserved and remaining numbers.

| Recipe | Cases | Approved | Declined | Mismatches |
| --- | ---: | ---: | ---: | ---: |
| valid_accept | 863 | 863 | 0 | 0 |
| target_not_allowed | 576 | 0 | 576 | 0 |
| selector_wrong | 576 | 0 | 576 | 0 |
| gas_limit_at_cap | 576 | 576 | 0 | 0 |
| gas_limit_over_cap | 576 | 0 | 576 | 0 |
| gas_price_at_cap | 432 | 432 | 0 | 0 |
| gas_price_over_cap | 432 | 0 | 432 | 0 |
| quota_exhausted | 576 | 0 | 576 | 0 |
| quota_exact | 432 | 432 | 0 | 0 |
| quota_one_wei_short | 432 | 0 | 432 | 0 |
| expired | 576 | 0 | 576 | 0 |
| sender_mismatch | 360 | 0 | 360 | 0 |
| wrong_chain | 288 | 0 | 288 | 0 |
| multi_call | 216 | 0 | 216 | 0 |
| empty_calls | 144 | 0 | 144 | 0 |
| short_calldata | 216 | 0 | 216 | 0 |
| default_quota_exhausted | 432 | 0 | 432 | 0 |
| registered_zero | 288 | 0 | 288 | 0 |
| nonzero_value | 432 | 0 | 432 | 0 |
| hex_numeric | 288 | 288 | 0 | 0 |
| empty_signer | 216 | 0 | 216 | 0 |
| out_of_range | 216 | 0 | 216 | 0 |
| mixed_random | 576 | 20 | 556 | 0 |
| mixed_random_expired | 281 | 0 | 281 | 0 |

Reasons reached across the run: Approved 2611, GasLimitTooHigh 597, GasPriceTooHigh 442, MalformedContext 216, NonZeroValue 532, NotSingleCall 390, PolicyInactive 857, QuotaExhausted 1756, SelectorNotAllowed 844, SenderMismatch 576, TargetNotAllowed 844, WrongChain 335.

The second spec, a different policy with three allowlist entries, a 15 gwei price cap and a
shared default quota for senders that are not listed:

```
$ python -m paritypact fuzz --spec spec/example-b-mint-mirror.yaml --cases 10000 --seed 2026
10000 cases, seed 2026, 60.89s
mismatches: 0
```

9,586 parity cases, 414 guard-only, 0 mismatches.

| Recipe | Cases | Approved | Declined | Mismatches |
| --- | ---: | ---: | ---: | ---: |
| valid_accept | 828 | 828 | 0 | 0 |
| target_not_allowed | 552 | 0 | 552 | 0 |
| selector_wrong | 552 | 0 | 552 | 0 |
| gas_limit_at_cap | 552 | 552 | 0 | 0 |
| gas_limit_over_cap | 552 | 0 | 552 | 0 |
| gas_price_at_cap | 414 | 414 | 0 | 0 |
| gas_price_over_cap | 414 | 0 | 414 | 0 |
| quota_exhausted | 552 | 0 | 552 | 0 |
| quota_exact | 414 | 414 | 0 | 0 |
| quota_one_wei_short | 414 | 0 | 414 | 0 |
| expired | 552 | 0 | 552 | 0 |
| sender_mismatch | 345 | 0 | 345 | 0 |
| wrong_chain | 276 | 0 | 276 | 0 |
| multi_call | 207 | 0 | 207 | 0 |
| empty_calls | 138 | 0 | 138 | 0 |
| short_calldata | 207 | 0 | 207 | 0 |
| default_quota_accept | 414 | 414 | 0 | 0 |
| default_quota_exhausted | 414 | 0 | 414 | 0 |
| registered_zero | 276 | 0 | 276 | 0 |
| nonzero_value | 414 | 0 | 414 | 0 |
| hex_numeric | 276 | 276 | 0 | 0 |
| empty_signer | 207 | 0 | 207 | 0 |
| out_of_range | 207 | 0 | 207 | 0 |
| mixed_random | 552 | 3 | 549 | 0 |
| mixed_random_expired | 271 | 0 | 271 | 0 |

Reasons reached across the run: Approved 2901, GasLimitTooHigh 560, GasPriceTooHigh 423, MalformedContext 207, NonZeroValue 513, NotSingleCall 370, PolicyInactive 823, QuotaExhausted 1669, SelectorNotAllowed 858, SenderMismatch 552, TargetNotAllowed 786, WrongChain 338.

### The harness can fail

A fuzzer that never fails proves nothing. Three one-line breakages of the generated guard,
each on a 400-case run (seed 7):

| Injected fault | Mismatches found |
| --- | ---: |
| quota comparison `<` becomes `<=` | 17 |
| gas cap comparison `>` becomes `>=` | 75 |
| gas price cap comparison `>` becomes `>=` | 28 |

The injected runs exit non-zero. `tests/test_injection.py` keeps this honest.

---

## 2. Two boundaries on Atlantic

### 2a. Boundary accepted: `gasLimit` exactly at the cap

The context was decided by the guard before signing, then signed and sent. Nothing about the
transaction changed between the decision and the signature.

`evidence/boundary.json` keeps two blocks apart: `captured_at_broadcast`, read before anything
was signed, and `re_read_after_inclusion`, read later in the block the transaction landed in. No
field mixes the two.

Captured before signing: sender `0xb0d09167bb230b315a38127f0bec0a041af764d3`, nonce 2,
`maxFeePerGas` 10000000000 wei, remaining budget 20000000000000000 wei,
guard decision `Approved`, sponsor preview `Approved`.

| Field | Value |
| --- | --- |
| Transaction | `0x3b70a9c7e724e46396d1eba70329b13070b69f641b608ee84c7a867d52e21e5c` |
| Block | 34681937 |
| Type | `0x53` (sponsored) |
| Status | `0x1` |
| Payer | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` (ChallengeSponsor) |
| Call | `ReferenceApp.run(1)`, selector `0xa444f5e9` |
| `gasLimit` | 300000, exactly the entry's cap |
| `gasUsed` | 34266 |
| `effectiveGasPrice` | 1000000000 wei |
| Fee paid by the payer | 34266000000000 wei |
| Sender balance, read after inclusion | 19951601000000000 wei |
| Sender delta | **0 wei** |
| `QuotaReserved` log | reserved 3000000000000000 wei, remaining 17000000000000000 wei |
| Re-read at block 34681937 | remaining budget 17000000000000000 wei |

The receipt is historical: it was broadcast with generator 1.1.0, before `POLICY_HASH` bound the
generator version, and the evidence file labels it as such. The spec is unchanged, so the
decision is the same policy; only the hash domain and the generator version have moved since.
The preflight evidence next to it was regenerated at the current version.

### 2b. Boundary declined: `gasLimit` one above the cap, stopped before signing

The same context with `gasLimit` 300001:

| Layer | Answer |
| --- | --- |
| ParityPact guard (off chain, before signing) | `GasLimitTooHigh` (code 7) |
| ChallengeSponsor `checkPayment` (live `eth_call`) | mirror index 8, which maps to `GasLimitTooHigh` |
| Transaction sent | none |
| Nonce spent | none. Account A's nonce moved from 2 to 3 because of the accepted transaction above, not because of this one |

The guard's other preconditions were read live and all passed, so the decline is the policy and
not the environment: sender activated, registry gas-price cap 20000000000 wei against
`maxFeePerGas` 10000000000 wei, locked balance reported, no pending exit.

Evidence: `evidence/boundary.json` and `evidence/boundary-declined-preflight.json`. The preflight
reads the sponsor preview once and uses that same read for both the printed index and the
comparison.

---

## 3. Clean control from account B, and where the fee came from

| Field | Value |
| --- | --- |
| Transaction | `0x77490cf2864b1c3a8a320eea7b863728f4df432decf0c9b240704206cd30cb5d` |
| Type / status | `0x53` / `0x1` |
| Sender | `0x6f079e465b5E2C1264556A5e896CB6b1aa4B1327` (account B) |
| `gasLimit` / `gasUsed` | 53477 / 34266 |
| `effectiveGasPrice` | 1000000000 wei |
| Fee | 34266000000000 wei, paid by the payer through SponsorRegistry |
| Sender delta | **0 wei** |
| `QuotaReserved` | reserved 534770000000000 wei, remaining 9465230000000000 wei |

The fee is attributed from the receipt itself, not from a shared vault balance: transaction type
`0x53`, `gasUsed * effectiveGasPrice`, the sender's balance delta of exactly zero, and the
sponsor's own `QuotaReserved` log in the same receipt. Evidence: `evidence/control-b.json`.

---

## What is not in this repository

No private keys, no seed phrases, no funded addresses beyond the public A/B/C addresses the
challenge issued, no tokens, and no `.env`. `scripts/boundary.py` reads the key from an
environment variable named on the command line and never prints, logs or stores it.

## Reproduce

```bash
pip install -r requirements.txt          # Python 3.10 or newer
python -m paritypact generate
python -m paritypact fuzz --cases 10000 --seed 136
python -m paritypact fuzz --cases 400 --seed 7 --inject gas_cap_off_by_one   # must fail
```

The Atlantic boundary run needs a funded, granted wallet and is not reproducible without one:

```bash
export PRIVATE_KEY_A=...            # never committed
python scripts/boundary.py --out evidence/boundary.json --broadcast
```
