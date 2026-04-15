// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @title VulnerableLending
/// @notice Intentionally vulnerable lending market.
///
/// VULNERABILITIES:
///   1. Oracle manipulation — uses spot price from a Uniswap V2 pair directly.
///      An attacker can manipulate this price in a flash loan, borrow at an
///      artificially favorable rate, then repay the flash loan. Mirrors the
///      Cream Finance exploit (Oct 2021, ~$130M loss).
///   2. No reentrancy guard — similar pattern to the Rari Fuse exploit.
///   3. Missing access control on liquidate() — any caller, any price.
///   4. Borrow balance stored as uint256 without interest accumulation check —
///      can underflow in edge cases.
contract VulnerableLending {
    IERC20 public immutable collateral;
    IERC20 public immutable borrowToken;

    /// @notice Uniswap V2-style pair used as price oracle — MANIPULABLE
    address public immutable spotPricePair;

    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public borrowBalance;

    uint256 public constant COLLATERAL_FACTOR = 75; // 75% LTV
    uint256 public constant LIQUIDATION_THRESHOLD = 85; // 85% LTV triggers liquidation

    event Deposited(address indexed user, uint256 amount);
    event Borrowed(address indexed user, uint256 amount);
    event Repaid(address indexed user, uint256 amount);
    event Liquidated(address indexed user, address indexed liquidator, uint256 amount);

    constructor(address _collateral, address _borrowToken, address _spotPricePair) {
        collateral = IERC20(_collateral);
        borrowToken = IERC20(_borrowToken);
        spotPricePair = _spotPricePair;
    }

    function depositCollateral(uint256 amount) external {
        collateral.transferFrom(msg.sender, address(this), amount);
        collateralBalance[msg.sender] += amount;
        emit Deposited(msg.sender, amount);
    }

    // ── VULNERABILITY 1: spot price oracle — flash loan manipulable ───────
    /// @notice Borrow tokens against collateral using manipulable spot price.
    function borrow(uint256 amount) external {
        // BUG: getSpotPrice() reads directly from Uniswap V2 reserves.
        // Attacker flash-loans, swaps to move price, calls borrow(),
        // gets excess borrow, swaps back, repays flash loan.
        uint256 collateralValueInBorrowTokens = getSpotPrice(collateralBalance[msg.sender]);
        uint256 maxBorrow = (collateralValueInBorrowTokens * COLLATERAL_FACTOR) / 100;

        require(borrowBalance[msg.sender] + amount <= maxBorrow, "exceeds borrow limit");

        borrowBalance[msg.sender] += amount;
        // BUG: no reentrancy guard — borrowToken.transfer() could reenter if it's an ERC-777
        borrowToken.transfer(msg.sender, amount);
        emit Borrowed(msg.sender, amount);
    }

    function repay(uint256 amount) external {
        require(borrowBalance[msg.sender] >= amount, "repay > borrow");
        borrowToken.transferFrom(msg.sender, address(this), amount);
        borrowBalance[msg.sender] -= amount;
        emit Repaid(msg.sender, amount);
    }

    // ── VULNERABILITY 3: missing access control — anyone can liquidate ─────
    function liquidate(address user, uint256 repayAmount) external {
        // BUG: no check that the position is actually undercollateralized.
        // Any caller can liquidate any user at any time.
        borrowToken.transferFrom(msg.sender, address(this), repayAmount);
        borrowBalance[user] = borrowBalance[user] > repayAmount
            ? borrowBalance[user] - repayAmount
            : 0;
        // Liquidator receives collateral at a discount — calculated with spot price
        uint256 collateralToReceive = (repayAmount * 110) / 100; // 10% bonus
        collateralBalance[user] -= collateralToReceive;
        collateral.transfer(msg.sender, collateralToReceive);
        emit Liquidated(user, msg.sender, repayAmount);
    }

    // ── VULNERABILITY 1 detail: Uniswap V2 spot price ─────────────────────
    /// @notice Reads spot price from Uniswap V2 reserves — NO TWAP, NO CIRCUIT BREAKER
    function getSpotPrice(uint256 amountIn) public view returns (uint256) {
        // Reading reserves directly: susceptible to single-block manipulation
        (bool ok, bytes memory data) = spotPricePair.staticcall(
            abi.encodeWithSignature("getReserves()")
        );
        require(ok, "oracle call failed");
        (uint112 r0, uint112 r1,) = abi.decode(data, (uint112, uint112, uint32));
        // Simplified: assume token0 = collateral, token1 = borrowToken
        // price = r1/r0; amountOut ≈ amountIn * r1 / r0
        return (amountIn * uint256(r1)) / uint256(r0);
    }
}
