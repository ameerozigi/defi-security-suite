// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @title VulnerableVault
/// @notice Intentionally vulnerable ERC-4626-style vault.
///
/// VULNERABILITIES (do not use in production):
///   1. Reentrancy in withdraw() — external call before state update
///   2. ERC-4626 first-depositor inflation attack — no virtual shares
///   3. Rounding in favor of attacker — integer division truncates
///   4. No slippage protection on deposit/withdraw
///
/// Each vulnerability has a corresponding exploit test in test/exploits/.
contract VulnerableVault is ERC20 {
    IERC20 public immutable asset;

    constructor(address _asset) ERC20("Vulnerable Vault Share", "vvSHARE") {
        asset = IERC20(_asset);
    }

    // ── VULNERABILITY 1: no virtual shares → inflation attack ─────────────
    /// @notice Convert assets to shares. Direct ratio — no floor.
    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 supply = totalSupply();
        if (supply == 0) return assets; // first depositor gets 1:1
        // VULN: attacker can donate assets to inflate this ratio
        return (assets * supply) / totalAssets();
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        uint256 supply = totalSupply();
        if (supply == 0) return shares;
        return (shares * totalAssets()) / supply;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    /// @notice Deposit assets, receive shares.
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = convertToShares(assets);
        require(shares > 0, "zero shares");
        asset.transferFrom(msg.sender, address(this), assets);
        _mint(receiver, shares);
    }

    // ── VULNERABILITY 2: reentrancy — state updated AFTER external call ───
    /// @notice Withdraw assets by burning shares.
    function withdraw(uint256 shares, address receiver) external returns (uint256 assets) {
        assets = convertToAssets(shares);
        require(balanceOf(msg.sender) >= shares, "insufficient shares");

        // BUG: external call happens BEFORE _burn and state update
        // An attacker's receive() can re-enter withdraw() with the same shares
        asset.transfer(receiver, assets); // <-- REENTRANCY POINT

        _burn(msg.sender, shares); // executed too late
    }
}
