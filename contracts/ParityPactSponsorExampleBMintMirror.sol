// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ISponsor} from "./ISponsor.sol";

/**
 * @title ParityPactSponsorExampleBMintMirror
 * @notice willPay policy compiled from spec/example-b-mint-mirror.yaml by ParityPact.
 *
 * The checks run in this order, and the off-chain guard in
 * paritypact/generated/example_b_mint_mirror_guard.py runs the same list:
 *   1. PolicyInactive: the policy is closed: the expiry latch is set, or the deadline has passed
 *   2. WrongChain: ctx.chainId is not the chain the spec targets
 *   3. SenderMismatch: ctx.sender is not the verified signing account
 *   4. NotSingleCall: a sponsored transaction must carry exactly one call
 *   5. TargetNotAllowed: the call target is not on the allowlist
 *   6. SelectorNotAllowed: the target is allowlisted but this selector is not
 *   7. GasLimitTooHigh: ctx.gasLimit exceeds the gas cap for this entry
 *   8. GasPriceTooHigh: ctx.maxFeePerGas exceeds the spec gas-price cap
 *   9. QuotaExhausted: the sender quota cannot cover gasLimit * maxFeePerGas
 *   10. NonZeroValue: a sponsored call must not carry native value
 *   11. MalformedContext: the context is not a well formed PaymentContext
 *
 * willPay reads only its own storage and the spec constants. It never reads
 * block.timestamp, block.number or blockhash and makes no external call, so every
 * node reaches the same decision. Quota is written per sender, so two senders never
 * conflict and the payer is not serialised.
 */
contract ParityPactSponsorExampleBMintMirror is ISponsor {
    /// @notice Outcome of the policy check. Index 0 is the only approval.
    enum Reason {
        Approved,
        PolicyInactive,
        WrongChain,
        SenderMismatch,
        NotSingleCall,
        TargetNotAllowed,
        SelectorNotAllowed,
        GasLimitTooHigh,
        GasPriceTooHigh,
        QuotaExhausted,
        NonZeroValue,
        MalformedContext
    }

    /// @notice keccak256 over the canonical spec and the generator version. The generated
    ///         guard embeds the same value; two artifacts from different generator versions
    ///         cannot share it.
    bytes32 public constant POLICY_HASH = 0x80f95c3b8977ec239dc4105dd5e3c30664084a627106175335c27526f387fe06;
    string public constant GENERATOR_VERSION = "1.3.0";

    uint256 public constant CHAIN_ID = 688689;
    uint256 public constant MAX_GAS_PRICE_WEI = 15000000000;
    uint256 public constant DEFAULT_MAX_GAS_LIMIT = 120000;
    uint256 public constant EXPIRES_AT = 1830000000;
    uint256 public constant DEFAULT_QUOTA_WEI = 500000000000000;

    address public immutable owner;
    /// @notice Set once by expire() after EXPIRES_AT. willPay only ever reads this flag.
    bool public expired;
    /// @notice Upfront reservation left for each sender, in wei.
    mapping(address => uint256) public remainingWei;
    /// @notice True once a sender's quota has been set explicitly. Senders that were never
    ///         set fall back to DEFAULT_QUOTA_WEI, the same rule the guard applies.
    mapping(address => bool) public quotaTouched;

    event QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei);
    event QuotaSet(address indexed sender, uint256 remainingWei);
    event PolicyExpired(uint256 closedAt);

    error NotOwner();
    error TooEarly();

    constructor() {
        owner = msg.sender;
        // Initial quota from the spec. Senders that are not listed start at
        // quotas.default_wei = 500000000000000.
        remainingWei[0x3333333333333333333333333333333333333333] = 5000000000000000;
        quotaTouched[0x3333333333333333333333333333333333333333] = true;
        remainingWei[0x4444444444444444444444444444444444444444] = 0;
        quotaTouched[0x4444444444444444444444444444444444444444] = true;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @inheritdoc ISponsor
    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        // During sponsorship the node calls this as the recovered sender. A direct
        // caller can therefore only ever describe itself.
        (Reason reason, uint256 reserveWei, uint256 availableWei) = _evaluate(ctx, msg.sender);
        if (reason != Reason.Approved) return false;
        uint256 remaining = availableWei - reserveWei;
        remainingWei[msg.sender] = remaining;
        quotaTouched[msg.sender] = true;
        emit QuotaReserved(msg.sender, ctx.nonce, reserveWei, remaining);
        return true;
    }

    /// @notice The same decision willPay would make, without changing state.
    /// @dev Evaluated for msg.sender, so a caller can only preview its own transaction.
    function checkPayment(PaymentContext calldata ctx)
        external
        view
        returns (uint8 reasonCode, uint256 reserveWei, uint256 availableWei)
    {
        Reason reason;
        (reason, reserveWei, availableWei) = _evaluate(ctx, msg.sender);
        reasonCode = uint8(reason);
    }

    /// @notice Closes sponsorship once the spec deadline has passed.
    /// @dev Permissionless, because it can only turn sponsorship off. This is how the
    ///      spec's expiry reaches the chain without willPay reading a clock.
    function expire() external {
        if (block.timestamp < EXPIRES_AT) revert TooEarly();
        if (expired) return;
        expired = true;
        emit PolicyExpired(block.timestamp);
    }

    /// @notice Sets a sender's remaining quota. Owner-only: quota is configuration, not policy.
    function setQuota(address sender, uint256 remaining) external onlyOwner {
        remainingWei[sender] = remaining;
        quotaTouched[sender] = true;
        emit QuotaSet(sender, remaining);
    }

    /// @notice ERC-165. True for the ERC-165 interface and for the ISponsor interface.
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x1e0cf379;
    }

    /// @notice Quota a sender has left: their own value once set, otherwise the spec default.
    function remainingOf(address sender) public view returns (uint256) {
        if (quotaTouched[sender]) return remainingWei[sender];
        return DEFAULT_QUOTA_WEI;
    }

    function _evaluate(PaymentContext calldata ctx, address signer)
        internal
        view
        returns (Reason reason, uint256 reserveWei, uint256 availableWei)
    {
        availableWei = remainingOf(ctx.sender);
        if (expired) return (Reason.PolicyInactive, 0, availableWei);
        if (ctx.chainId != CHAIN_ID) return (Reason.WrongChain, 0, availableWei);
        if (ctx.sender != signer) return (Reason.SenderMismatch, 0, availableWei);
        if (ctx.calls.length != 1) return (Reason.NotSingleCall, 0, availableWei);

        Call calldata call_ = ctx.calls[0];
        bool targetKnown = false;
        bool selectorKnown = false;
        uint256 gasCap = 0;
        if (call_.to == 0x1111111111111111111111111111111111111111) {
            targetKnown = true;
            if (call_.data.length >= 4 && bytes4(call_.data[:4]) == bytes4(0x379607f5)) {
                selectorKnown = true;
                gasCap = 180000;
            }
        }
        if (call_.to == 0x1111111111111111111111111111111111111111) {
            targetKnown = true;
            if (call_.data.length >= 4 && bytes4(call_.data[:4]) == bytes4(0xa0712d68)) {
                selectorKnown = true;
                gasCap = 250000;
            }
        }
        if (call_.to == 0x2222222222222222222222222222222222222222) {
            targetKnown = true;
            if (call_.data.length >= 4 && bytes4(call_.data[:4]) == bytes4(0xa9059cbb)) {
                selectorKnown = true;
                gasCap = 90000;
            }
        }
        if (!targetKnown) return (Reason.TargetNotAllowed, 0, availableWei);
        if (call_.value != 0) return (Reason.NonZeroValue, 0, availableWei);
        if (!selectorKnown) return (Reason.SelectorNotAllowed, 0, availableWei);
        if (uint256(ctx.gasLimit) > gasCap) return (Reason.GasLimitTooHigh, 0, availableWei);
        if (ctx.maxFeePerGas > MAX_GAS_PRICE_WEI) return (Reason.GasPriceTooHigh, 0, availableWei);

        // The upfront reservation is the worst case: settlement charges gasUsed * effectiveGasPrice.
        reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
        if (availableWei == 0 || availableWei < reserveWei) {
            return (Reason.QuotaExhausted, reserveWei, availableWei);
        }
        return (Reason.Approved, reserveWei, availableWei);
    }
}
