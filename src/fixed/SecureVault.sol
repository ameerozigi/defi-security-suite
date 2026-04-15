// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureVault
/// @notice ERC-4626-style vault with fixes for all vulnerabilities in VulnerableVault.
///
/// Fixes applied (each annotated with the vulnerability class it addresses):
///
///   [FIX-1] Virtual shares (1000 shares + 1000 assets as offset) prevent the
///           first-depositor inflation attack. An attacker cannot inflate the
///           share price to grief subsequent depositors because the virtual
///           offset makes the share price manipulation prohibitively expensive.
///           Reference: OpenZeppelin ERC-4626 decimals offset pattern.
///
///   [FIX-2] ReentrancyGuard on withdraw(). State update (_burn) now happens
///           BEFORE the external transfer call. Checks-Effects-Interactions.
///
///   [FIX-3] Rounding direction: convertToShares rounds DOWN (safe for deposit),
///           convertToAssets rounds DOWN (safe for withdraw — protocol slightly favored).
///           This is the correct EIP-4626 rounding direction.
///
///   [FIX-4] Minimum shares check: deposit reverts if shares == 0 after rounding.
contract SecureVault is ERC20, ReentrancyGuard {
    IERC20 public immutable asset;

    // [FIX-1] Virtual offset: pretend 1000 assets and 1000 shares already exist.
    // Makes the share price = 1 until real deposits dwarf the offset.
    // Attacker would need to donate ~1000x their attack capital to halve victim's shares.
    uint256 private constant VIRTUAL_SHARES = 1_000;
    uint256 private constant VIRTUAL_ASSETS = 1_000;

    event Deposited(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    event Withdrawn(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);

    constructor(address _asset) ERC20("Secure Vault Share", "svSHARE") {
        asset = IERC20(_asset);
    }

    // [FIX-1] totalAssets includes virtual offset
    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this)) + VIRTUAL_ASSETS;
    }

    // [FIX-1] totalSupply includes virtual offset
    function _totalSupply() internal view returns (uint256) {
        return totalSupply() + VIRTUAL_SHARES;
    }

    // [FIX-3] Rounds DOWN — safe: depositor gets fewer shares than assets' exact value
    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * _totalSupply()) / totalAssets();
    }

    // [FIX-3] Rounds DOWN — safe: withdrawer gets fewer assets (protocol-favored)
    function convertToAssets(uint256 shares) public view returns (uint256) {
        return (shares * totalAssets()) / _totalSupply();
    }

    function deposit(uint256 assets, address receiver) external nonReentrant returns (uint256 shares) {
        // [FIX-3] calculate shares before transfer to use the pre-deposit ratio
        shares = convertToShares(assets);
        // [FIX-4] prevent 0-share deposits (rounding-down edge case with tiny amounts)
        require(shares > 0, "SecureVault: zero shares minted");

        // [FIX-2] Effects before interaction
        _mint(receiver, shares);
        asset.transferFrom(msg.sender, address(this), assets);

        emit Deposited(msg.sender, receiver, assets, shares);
    }

    // [FIX-2] ReentrancyGuard + CEI pattern
    function withdraw(uint256 shares, address receiver) external nonReentrant returns (uint256 assets) {
        require(balanceOf(msg.sender) >= shares, "SecureVault: insufficient shares");
        assets = convertToAssets(shares);
        require(assets > 0, "SecureVault: zero assets");

        // [FIX-2] EFFECTS FIRST — burn shares before external call
        _burn(msg.sender, shares);

        // [FIX-2] INTERACTION LAST — reentrancy cannot exploit already-burned shares
        asset.transfer(receiver, assets);

        emit Withdrawn(msg.sender, receiver, assets, shares);
    }
}
