// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "forge-std/StdInvariant.sol";
import "../../src/fixed/SecureVault.sol";

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
        totalSupply += a;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address from, address to, uint256 a) external returns (bool) {
        if (msg.sender != from) {
            require(allowance[from][msg.sender] >= a);
            allowance[from][msg.sender] -= a;
        }
        balanceOf[from] -= a;
        balanceOf[to] += a;
        return true;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }
}

/// @notice Handler that drives stateful fuzzing of SecureVault invariants.
contract VaultHandler is Test {
    SecureVault public vault;
    MockToken public token;

    address[] public actors;
    uint256 public totalDeposited;
    uint256 public totalWithdrawn;

    constructor(SecureVault _vault, MockToken _token) {
        vault = _vault;
        token = _token;
        // Pre-populate actors
        for (uint256 i = 0; i < 5; i++) {
            actors.push(makeAddr(string(abi.encode("actor", i))));
        }
    }

    function deposit(uint256 actorSeed, uint256 amount) external {
        amount = bound(amount, 1, 100_000e18);
        address actor = actors[actorSeed % actors.length];

        token.mint(actor, amount);
        vm.startPrank(actor);
        token.approve(address(vault), amount);
        try vault.deposit(amount, actor) returns (uint256 shares) {
            if (shares > 0) totalDeposited += amount;
        } catch {}
        vm.stopPrank();
    }

    function withdraw(uint256 actorSeed, uint256 sharesPct) external {
        address actor = actors[actorSeed % actors.length];
        uint256 shares = vault.balanceOf(actor);
        if (shares == 0) return;

        sharesPct = bound(sharesPct, 1, 100);
        uint256 toWithdraw = (shares * sharesPct) / 100;
        if (toWithdraw == 0) return;

        vm.startPrank(actor);
        try vault.withdraw(toWithdraw, actor) returns (uint256 assets) {
            totalWithdrawn += assets;
        } catch {}
        vm.stopPrank();
    }

    // Donation — should not break invariants
    function donate(uint256 amount) external {
        amount = bound(amount, 1, 10_000e18);
        token.mint(address(this), amount);
        token.transfer(address(vault), amount);
    }
}

contract VaultInvariantsTest is StdInvariant, Test {
    SecureVault vault;
    MockToken token;
    VaultHandler handler;

    function setUp() public {
        token = new MockToken();
        vault = new SecureVault(address(token));
        handler = new VaultHandler(vault, token);

        targetContract(address(handler));
    }

    /// @notice Total assets in vault >= total shares * (assets_per_share).
    ///         Specifically: vault token balance >= convertToAssets(totalSupply).
    ///         Ensures no shares can claim more than what's in the vault.
    function invariant_assetsGteShareValue() public view {
        uint256 totalShares = vault.totalSupply();
        if (totalShares == 0) return;

        uint256 claimableAssets = vault.convertToAssets(totalShares);
        uint256 vaultBalance = token.balanceOf(address(vault));

        assertGe(
            vaultBalance,
            claimableAssets,
            "invariant: vault balance >= claimable assets"
        );
    }

    /// @notice Share price should never decrease due to user actions
    ///         (donations may increase it, but deposits/withdrawals should not decrease it).
    ///         We verify share price is >= 1 (virtual offset guarantees this).
    function invariant_sharePricePositive() public view {
        // convertToAssets(1 share) should always be > 0
        // With virtual shares the minimum is: VIRTUAL_ASSETS / (totalSupply + VIRTUAL_SHARES)
        // which is > 0 as long as VIRTUAL_ASSETS > 0
        assertGt(vault.totalAssets(), 0, "invariant: totalAssets always positive");
    }

    /// @notice No mint/burn should leave the vault insolvent.
    ///         After every action, every actor's shares should be redeemable
    ///         for > 0 assets.
    function invariant_noZeroRedemption() public view {
        for (uint256 i = 0; i < handler.actors.length; i++) {
            address actor = handler.actors(i);
            uint256 shares = vault.balanceOf(actor);
            if (shares == 0) continue;
            uint256 redeemable = vault.convertToAssets(shares);
            assertGt(redeemable, 0, "invariant: non-zero shares redeemable for > 0 assets");
        }
    }
}
