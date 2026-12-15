// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ISponsor
 * @notice The payer interface the Pharos node calls before a sponsored (type 0x53) call.
 *
 * The struct layout is fixed by the protocol: the node builds `PaymentContext` from the
 * signed transaction and calls `willPay` with selector 0x1e0cf379. Reordering or
 * retyping a field changes the selector and the node stops calling the contract.
 * `willPay` must return exactly 32 bytes ending in 0x01 to approve.
 */
interface ISponsor {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct PaymentContext {
        uint256 chainId;
        address sender;
        uint64 nonce;
        uint64 gasLimit;
        uint256 maxFeePerGas;
        uint256 effectivePriorityFeePerGas;
        Call[] calls;
        bytes payerData;
    }

    function willPay(PaymentContext calldata ctx) external returns (bool);
}
