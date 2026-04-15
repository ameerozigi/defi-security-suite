// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureAMM
/// @notice Constant-product AMM with fixes for all vulnerabilities in VulnerableAMM.
///
/// Fixes:
///   [FIX-1] TWAP price accumulator. Any consumer of this AMM as an oracle
///           reads from the price accumulator, not the spot price. A single-block
///           manipulation cannot move the TWAP.
///
///   [FIX-2] Minimum liquidity lock. MINIMUM_LIQUIDITY shares are sent to
///           address(0) on first mint, preventing the first-LP attack.
///           Reference: Uniswap V2 MINIMUM_LIQUIDITY.
///
///   [FIX-3] Fee computed before integer division to prevent bypass.
///           Use the standard Uniswap V2 constant-product formula with correct ordering.
///
///   [FIX-4] Slippage and deadline parameters on swap.
contract SecureAMM is ReentrancyGuard {
    IERC20 public token0;
    IERC20 public token1;

    uint256 public reserve0;
    uint256 public reserve1;
    uint256 public totalLiquidity;
    mapping(address => uint256) public liquidity;

    // [FIX-2] Minimum liquidity permanently locked — prevents first-LP attack
    uint256 public constant MINIMUM_LIQUIDITY = 1000;
    uint256 public constant FEE_NUMERATOR = 997;  // 0.3% fee: 997/1000
    uint256 public constant FEE_DENOMINATOR = 1000;

    // [FIX-1] TWAP accumulators (simplified; production uses uint224 overflow wrap)
    uint256 public price0CumulativeLast;
    uint256 public price1CumulativeLast;
    uint256 public blockTimestampLast;

    event Swap(address indexed trader, address tokenIn, uint256 amountIn, uint256 amountOut);

    constructor(address _token0, address _token1) {
        token0 = IERC20(_token0);
        token1 = IERC20(_token1);
    }

    // [FIX-1] Update TWAP accumulators before any reserve change
    function _updateAccumulators(uint256 r0, uint256 r1) private {
        uint256 timeElapsed = block.timestamp - blockTimestampLast;
        if (timeElapsed > 0 && r0 > 0 && r1 > 0) {
            // price0 = r1/r0 (token1 per token0), accumulated over time
            price0CumulativeLast += (r1 * 1e18 / r0) * timeElapsed;
            price1CumulativeLast += (r0 * 1e18 / r1) * timeElapsed;
        }
        blockTimestampLast = block.timestamp;
    }

    function addLiquidity(uint256 amount0, uint256 amount1, uint256 minLP)
        external
        nonReentrant
        returns (uint256 lp)
    {
        _updateAccumulators(reserve0, reserve1);
        token0.transferFrom(msg.sender, address(this), amount0);
        token1.transferFrom(msg.sender, address(this), amount1);

        if (totalLiquidity == 0) {
            lp = sqrt(amount0 * amount1);
            require(lp > MINIMUM_LIQUIDITY, "SecureAMM: insufficient initial liquidity");
            // [FIX-2] Lock minimum liquidity permanently
            liquidity[address(0)] = MINIMUM_LIQUIDITY;
            lp -= MINIMUM_LIQUIDITY;
            totalLiquidity = lp + MINIMUM_LIQUIDITY;
        } else {
            lp = min(
                (amount0 * totalLiquidity) / reserve0,
                (amount1 * totalLiquidity) / reserve1
            );
            totalLiquidity += lp;
        }

        require(lp >= minLP, "SecureAMM: slippage exceeded");
        reserve0 += amount0;
        reserve1 += amount1;
        liquidity[msg.sender] += lp;
    }

    // [FIX-4] Slippage protection + deadline
    function swap(
        address tokenIn,
        uint256 amountIn,
        uint256 minAmountOut,
        uint256 deadline
    ) external nonReentrant returns (uint256 amountOut) {
        // [FIX-4] Deadline check
        require(block.timestamp <= deadline, "SecureAMM: deadline exceeded");

        bool isToken0 = tokenIn == address(token0);
        require(isToken0 || tokenIn == address(token1), "SecureAMM: invalid token");

        _updateAccumulators(reserve0, reserve1);

        (uint256 rIn, uint256 rOut, IERC20 tokenOut) = isToken0
            ? (reserve0, reserve1, token1)
            : (reserve1, reserve0, token0);

        // [FIX-3] Correct fee formula — multiply amountIn by fee numerator FIRST
        amountOut = getAmountOut(amountIn, rIn, rOut);

        // [FIX-4] Slippage check
        require(amountOut >= minAmountOut, "SecureAMM: insufficient output");

        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);

        if (isToken0) { reserve0 += amountIn; reserve1 -= amountOut; }
        else          { reserve1 += amountIn; reserve0 -= amountOut; }

        tokenOut.transfer(msg.sender, amountOut);
        emit Swap(msg.sender, tokenIn, amountIn, amountOut);
    }

    // [FIX-3] Standard Uniswap V2 formula — fee applied BEFORE division
    function getAmountOut(uint256 amountIn, uint256 rIn, uint256 rOut)
        public
        pure
        returns (uint256)
    {
        require(amountIn > 0 && rIn > 0 && rOut > 0, "SecureAMM: invalid");
        uint256 amountInWithFee = amountIn * FEE_NUMERATOR;
        return (amountInWithFee * rOut) / (rIn * FEE_DENOMINATOR + amountInWithFee);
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
