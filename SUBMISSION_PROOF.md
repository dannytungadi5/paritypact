# SUBMISSION_PROOF

ParityPact, Track 2 (preflight guard / diagnostics SDK), Pharos Build Gasless on Atlantic
testnet (chain ID 688689).

Every number below comes from a run that is in `evidence/` and can be repeated with the
command next to it. Nothing here was measured twice or rounded up.

Policy under test: `spec/cohort-136.yaml`
Policy hash: `0xc6af578f34b337858179e5b80897435593190d6eaf5458d9147d2ce241c944c0`
The same hash is embedded in `contracts/ParityPactSponsorCohort136.sol` and in
`paritypact/generated/cohort_136_guard.py`. The fuzz harness refuses to run if the deployed
contract and the guard report different hashes.

---

## 1. Differential fuzz: 10,000 cases, 0 mismatches

```
$ python -m paritypact fuzz --cases 10000 --seed 136 --out evidence/fuzz-summary-cohort-136.json
10000 cases, seed 136, 57.85s
mismatches: 0
```

Every case is one `PaymentContext`, decided twice: once by the Python guard, once by the
compiled Solidity contract through `eth_call` in a local EVM (solc 0.8.20 + eth-tester /
py-evm). A case counts as a mismatch if the two disagree about the decision, the reason code,
or the reserved and remaining numbers.

| Recipe | Cases | Approved | Declined | Mismatches |
| --- | ---: | ---: | ---: | ---: |
| valid_accept | 930 | 930 | 0 | 0 |
| target_not_allowed | 620 | 0 | 620 | 0 |
| selector_wrong | 620 | 0 | 620 | 0 |
| gas_limit_at_cap | 620 | 620 | 0 | 0 |
| gas_limit_over_cap | 620 | 0 | 620 | 0 |
| gas_price_at_cap | 465 | 465 | 0 | 0 |
| gas_price_over_cap | 465 | 0 | 465 | 0 |
| quota_exhausted | 620 | 0 | 620 | 0 |
| quota_exact | 465 | 465 | 0 | 0 |
| quota_one_wei_short | 465 | 0 | 465 | 0 |
| expired | 620 | 0 | 620 | 0 |
| sender_mismatch | 388 | 0 | 388 | 0 |
| wrong_chain | 310 | 0 | 310 | 0 |
| multi_call | 233 | 0 | 233 | 0 |
| empty_calls | 155 | 0 | 155 | 0 |
| short_calldata | 233 | 0 | 233 | 0 |
| default_quota_exhausted | 465 | 0 | 465 | 0 |
| registered_zero | 310 | 0 | 310 | 0 |
| nonzero_value | 465 | 0 | 465 | 0 |
| mixed_random | 621 | 22 | 599 | 0 |
| mixed_random_expired | 310 | 0 | 310 | 0 |

Reasons reached across the run: Approved 2502, GasLimitTooHigh 643, GasPriceTooHigh 476, NonZeroValue 573, NotSingleCall 418, PolicyInactive 930, QuotaExhausted 1888, SelectorNotAllowed 909, SenderMismatch 388, TargetNotAllowed 914, WrongChain 359.

The second spec, a different policy with three allowlist entries, a 15 gwei price cap and a
shared default quota for senders that are not listed, passes the same test:

```
$ python -m paritypact fuzz --spec spec/example-b-mint-mirror.yaml --cases 10000 --seed 2026
10000 cases, seed 2026, 65.72s
mismatches: 0
```

| Recipe | Cases | Approved | Declined | Mismatches |
| --- | ---: | ---: | ---: | ---: |
| valid_accept | 889 | 889 | 0 | 0 |
| target_not_allowed | 593 | 0 | 593 | 0 |
| selector_wrong | 593 | 0 | 593 | 0 |
| gas_limit_at_cap | 593 | 593 | 0 | 0 |
| gas_limit_over_cap | 593 | 0 | 593 | 0 |
| gas_price_at_cap | 444 | 444 | 0 | 0 |
| gas_price_over_cap | 444 | 0 | 444 | 0 |
| quota_exhausted | 593 | 0 | 593 | 0 |
| quota_exact | 444 | 444 | 0 | 0 |
| quota_one_wei_short | 444 | 0 | 444 | 0 |
| expired | 593 | 0 | 593 | 0 |
| sender_mismatch | 370 | 0 | 370 | 0 |
| wrong_chain | 296 | 0 | 296 | 0 |
| multi_call | 222 | 0 | 222 | 0 |
| empty_calls | 148 | 0 | 148 | 0 |
| short_calldata | 222 | 0 | 222 | 0 |
| default_quota_accept | 444 | 444 | 0 | 0 |
| default_quota_exhausted | 444 | 0 | 444 | 0 |
| registered_zero | 296 | 0 | 296 | 0 |
| nonzero_value | 444 | 0 | 444 | 0 |
| mixed_random | 595 | 4 | 591 | 0 |
| mixed_random_expired | 296 | 0 | 296 | 0 |

Reasons reached across the run: Approved 2818, GasLimitTooHigh 600, GasPriceTooHigh 454, NonZeroValue 552, NotSingleCall 396, PolicyInactive 889, QuotaExhausted 1792, SelectorNotAllowed 917, SenderMismatch 370, TargetNotAllowed 851, WrongChain 361.

The second spec is the one that exercises the default quota, because its default is non-zero.
`default_quota_accept` sends an unlisted sender to the contract, which must fall back to
`DEFAULT_QUOTA_WEI` exactly as the guard does.

### The harness can fail

A fuzzer that never fails proves nothing. Three one-line breakages of the generated guard,
each on a 400-case run (seed 7):

| Injected fault | Mismatches found |
| --- | ---: |
| quota comparison `<` becomes `<=` | 19 |
| gas cap comparison `>` becomes `>=` | 82 |
| gas price cap comparison `>` becomes `>=` | 31 |

The injected runs exit non-zero. `tests/test_injection.py` keeps this honest.

---

## 2. Two boundaries on Atlantic

### 2a. Boundary accepted: `gasLimit` exactly at the cap

The context was decided by the guard before signing, then signed and sent as a sponsored
transaction. Nothing about the transaction changed between the decision and the signature.

| Field | Value |
| --- | --- |
| Transaction | `0x3b70a9c7e724e46396d1eba70329b13070b69f641b608ee84c7a867d52e21e5c` |
| Block | 34681937 |
| Type | `0x53` (sponsored) |
| Status | `0x1` |
| Sender | `0xB0d09167Bb230b315A38127f0bec0a041Af764D3` (account A) |
| Payer | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` (ChallengeSponsor) |
| Call | `ReferenceApp.run(1)`, selector `0xa444f5e9` |
| `gasLimit` | 300000, exactly the entry's cap |
| `gasUsed` | 34266 |
| `effectiveGasPrice` | 1000000000 wei |
| Fee paid by the payer | 34266000000000 wei |
| Sender balance before / after | 19951601000000000 / 19951601000000000 wei |
| Sender delta | **0 wei** |
| `QuotaReserved` log | reserved 3000000000000000 wei, remaining 17000000000000000 wei |

Guard decision before signing: `Approved` (code 0), reserve 3000000000000000 wei, remaining
20000000000000000 wei. The deployed ChallengeSponsor's own `checkPayment` preview for the same
context also said `Approved`. Both are in `evidence/boundary.json`.

### 2b. Boundary declined: `gasLimit` one above the cap, stopped before signing

The same context with `gasLimit` 300001:

| Layer | Answer |
| --- | --- |
| ParityPact guard (off chain, before signing) | `GasLimitTooHigh` (code 7) |
| ChallengeSponsor `checkPayment` (live `eth_call`) | mirror index 8, which maps to `GasLimitTooHigh` |
| Transaction sent | none |
| Nonce spent | none. Account A's nonce went from 2 to 3 because of the accepted transaction above, not because of this one |

The guard's other preconditions were read live and all passed, so the decline is the policy
and not the environment: sender activated (nonce 3), registry gas-price cap 20000000000 wei
against `maxFeePerGas` 10000000000 wei, 409991470572000000000 wei locked for the sponsor, no
pending exit.

Evidence: `evidence/boundary.json` (both contexts, both decisions) and
`evidence/boundary-declined-preflight.json` (the full preflight output, including the
sponsor-versus-guard comparison).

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

The fee is attributed from the receipt itself, not from a shared vault balance: transaction
type `0x53`, `gasUsed * effectiveGasPrice`, the sender's balance delta of exactly zero, and the
sponsor's own `QuotaReserved` log in the same receipt. Evidence: `evidence/control-b.json`.

---

## What is not in this repository

No private keys, no seed phrases, no funded addresses beyond the public A/B/C addresses that
the challenge issued, no tokens, and no `.env`. `scripts/boundary.py` reads the key from an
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
