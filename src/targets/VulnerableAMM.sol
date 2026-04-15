// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @title VulnerableAMM
/// @notice Intentionally vulnerable constant-product AMM.
///
/// VULNERABILITIES:
///   1. Spot price used as oracle (no TWAP) — flash loan manipulable.
///   2. No minimum liquidity lock — first-LP donation attack.
///   3. Precision loss in getAmountOut — truncation allows fee bypass.
///   4. No deadline / slippage parameter — sandwich attack surface.
contract VulnerableAMM {
    IERC20 public token0;
    IERC20 public token1;

    uint256 public reserve0;
    uint256 public reserve1;
    uint256 public totalLiquidity;
    mapping(address => uint256) public liquidity;

    uint256 public constant FEE_BPS = 30; // 0.3%

    event Swap(address indexed trader, address tokenIn, uint256 amountIn, uint256 amountOut);
    event LiquidityAdded(address indexed provider, uint256 lp);
    event LiquidityRemoved(address indexed provider, uint256 lp);

    constructor(address _token0, address _token1) {
        token0 = IERC20(_token0);
        token1 = IERC20(_token1);
    }

    function addLiquidity(uint256 amount0, uint256 amount1) external returns (uint256 lp) {
        token0.transferFrom(msg.sender, address(this), amount0);
        token1.transferFrom(msg.sender, address(this), amount1);

        // VULN: no minimum liquidity — first LP can withdraw everything
        if (totalLiquidity == 0) {
            lp = sqrt(amount0 * amount1);
        } else {
            lp = min(
                (amount0 * totalLiquidity) / reserve0,
                (amount1 * totalLiquidity) / reserve1
            );
        }

        reserve0 += amount0;
        reserve1 += amount1;
        totalLiquidity += lp;
        liquidity[msg.sender] += lp;
        emit LiquidityAdded(msg.sender, lp);
    }

    function removeLiquidity(uint256 lp) external returns (uint256 amt0, uint256 amt1) {
        require(liquidity[msg.sender] >= lp, "insufficient LP");
        amt0 = (lp * reserve0) / totalLiquidity;
        amt1 = (lp * reserve1) / totalLiquidity;

        liquidity[msg.sender] -= lp;
        totalLiquidity -= lp;
        reserve0 -= amt0;
        reserve1 -= amt1;

        token0.transfer(msg.sender, amt0);
        token1.transfer(msg.sender, amt1);
        emit LiquidityRemoved(msg.sender, lp);
    }

    // ── VULNERABILITY 3: precision loss → fee bypass ──────────────────────
    /// @notice Swap token0 for token1 or vice versa.
    /// @dev No slippage protection (VULN 4), no deadline (VULN 4).
    function swap(address tokenIn, uint256 amountIn) external returns (uint256 amountOut) {
        bool isToken0 = tokenIn == address(token0);
        require(isToken0 || tokenIn == address(token1), "invalid token");

        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);

        (uint256 rIn, uint256 rOut, IERC20 tokenOut) = isToken0
            ? (reserve0, reserve1, token1)
            : (reserve1, reserve0, token0);

        // VULN: getAmountOut uses integer division — tiny amountIn can round fee to 0
        amountOut = getAmountOut(amountIn, rIn, rOut);

        if (isToken0) {
            reserve0 += amountIn;
            reserve1 -= amountOut;
        } else {
            reserve1 += amountIn;
            reserve0 -= amountOut;
        }

        tokenOut.transfer(msg.sender, amountOut);
        emit Swap(msg.sender, tokenIn, amountIn, amountOut);
    }

    // ── VULNERABILITY 1: spot price oracle — no TWAP ──────────────────────
    /// @notice Returns current spot price of token0 in token1 units.
    ///         Direct reserve ratio — manipulable in a flash loan.
    function getSpotPrice() external view returns (uint256) {
        return (reserve1 * 1e18) / reserve0;
    }

    function getAmountOut(uint256 amountIn, uint256 rIn, uint256 rOut)
        public
        pure
        returns (uint256)
    {
        // x * y = k; standard constant product formula with fee
        uint256 amountInWithFee = amountIn * (10_000 - FEE_BPS);
        // VULN: if amountIn is tiny, amountInWithFee / 10000 rounds to 0 → fee bypass
        return (amountInWithFee * rOut) / (rIn * 10_000 + amountInWithFee);
    }

    function sqrt(uint256 x) internal pure returns (uint256 y) {
        if (x == 0) return 0;
        uint256 z = (x + 1) / 2;
        y = x;
        while (z < y) { y = z; z = (x / z + z) / 2; }
    }

    function min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }
}
