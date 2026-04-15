// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureLending
/// @notice Lending market with fixes for all vulnerabilities in VulnerableLending.
///
/// Fixes:
///   [FIX-1] TWAP oracle instead of spot price. The price used for borrow/liquidation
///           is a time-weighted average that cannot be moved in a single block.
///           Reference: Uniswap V3 OracleLibrary, Chainlink price feeds.
///
///   [FIX-2] ReentrancyGuard on borrow(). State update before external transfer.
///
///   [FIX-3] Liquidation requires the position to actually be undercollateralized.
///           Health factor check against TWAP price before any state change.
///
///   [FIX-4] Liquidation bonus capped and bounded by actual collateral balance.
interface ITWAPOracle {
    function getTWAP(address token, uint32 period) external view returns (uint256 price);
}

contract SecureLending is ReentrancyGuard {
    IERC20 public immutable collateral;
    IERC20 public immutable borrowToken;

    // [FIX-1] TWAP oracle — price is an average over `TWAP_PERIOD` seconds
    ITWAPOracle public immutable oracle;
    uint32 public constant TWAP_PERIOD = 1800; // 30-minute TWAP

    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public borrowBalance;

    uint256 public constant COLLATERAL_FACTOR_BPS = 7500;   // 75%
    uint256 public constant LIQUIDATION_THRESHOLD_BPS = 8500; // 85%
    uint256 public constant LIQUIDATION_BONUS_BPS = 500;    // 5% — capped

    event Deposited(address indexed user, uint256 amount);
    event Borrowed(address indexed user, uint256 amount);
    event Repaid(address indexed user, uint256 amount);
    event Liquidated(address indexed user, address indexed liquidator, uint256 repaid, uint256 seized);

    constructor(address _collateral, address _borrowToken, address _oracle) {
        collateral = IERC20(_collateral);
        borrowToken = IERC20(_borrowToken);
        oracle = ITWAPOracle(_oracle);
    }

    function depositCollateral(uint256 amount) external nonReentrant {
        collateral.transferFrom(msg.sender, address(this), amount);
        collateralBalance[msg.sender] += amount;
        emit Deposited(msg.sender, amount);
    }

    // [FIX-2] ReentrancyGuard + state update before transfer
    function borrow(uint256 amount) external nonReentrant {
        // [FIX-1] Use TWAP price — cannot be manipulated in a single block
        uint256 collateralValue = _getCollateralValueTWAP(msg.sender);
        uint256 maxBorrow = (collateralValue * COLLATERAL_FACTOR_BPS) / 10_000;

        require(borrowBalance[msg.sender] + amount <= maxBorrow, "exceeds borrow limit");

        // [FIX-2] Effects before interaction
        borrowBalance[msg.sender] += amount;
        borrowToken.transfer(msg.sender, amount);

        emit Borrowed(msg.sender, amount);
    }

    function repay(uint256 amount) external nonReentrant {
        uint256 debt = borrowBalance[msg.sender];
        uint256 repayAmount = amount > debt ? debt : amount;
        borrowToken.transferFrom(msg.sender, address(this), repayAmount);
        borrowBalance[msg.sender] -= repayAmount;
        emit Repaid(msg.sender, repayAmount);
    }

    // [FIX-3] Liquidation requires position to be undercollateralized
    function liquidate(address user, uint256 repayAmount) external nonReentrant {
        // [FIX-3] Calculate health factor using TWAP
        uint256 collateralValue = _getCollateralValueTWAP(user);
        uint256 debtValue = borrowBalance[user];

        // Health check: (collateralValue * 10000 / debtValue) < LIQUIDATION_THRESHOLD_BPS
        require(debtValue > 0, "no debt");
        uint256 healthBps = (collateralValue * 10_000) / debtValue;
        require(healthBps < LIQUIDATION_THRESHOLD_BPS, "position healthy");

        // Clamp repay to outstanding debt
        uint256 actualRepay = repayAmount > debtValue ? debtValue : repayAmount;

        // [FIX-4] Collateral seized = repaid value + bonus, bounded by actual balance
        uint256 seizedValue = (actualRepay * (10_000 + LIQUIDATION_BONUS_BPS)) / 10_000;
        uint256 collateralToSeize = _valueToCollateral(seizedValue);
        if (collateralToSeize > collateralBalance[user]) {
            collateralToSeize = collateralBalance[user]; // don't seize more than exists
        }

        // Effects
        borrowBalance[user] -= actualRepay;
        collateralBalance[user] -= collateralToSeize;

        // Interactions
        borrowToken.transferFrom(msg.sender, address(this), actualRepay);
        collateral.transfer(msg.sender, collateralToSeize);

        emit Liquidated(user, msg.sender, actualRepay, collateralToSeize);
    }

    function _getCollateralValueTWAP(address user) internal view returns (uint256) {
        uint256 price = oracle.getTWAP(address(collateral), TWAP_PERIOD);
        return (collateralBalance[user] * price) / 1e18;
    }

    function _valueToCollateral(uint256 value) internal view returns (uint256) {
        uint256 price = oracle.getTWAP(address(collateral), TWAP_PERIOD);
        return (value * 1e18) / price;
    }
}
