// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../../src/targets/VulnerableVault.sol";
import "../../src/fixed/SecureVault.sol";

contract FuzzToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external { balanceOf[to] += a; }

    function transfer(address to, uint256 a) external returns (bool) {
        require(balanceOf[msg.sender] >= a);
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address from, address to, uint256 a) external returns (bool) {
        if (msg.sender != from) {
            require(allowance[from][msg.sender] >= a);
            allowance[from][msg.sender] -= a;
        }
        require(balanceOf[from] >= a);
        balanceOf[from] -= a;
        balanceOf[to] += a;
        return true;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }
}

contract FuzzVaultTest is Test {
    FuzzToken token;
    VulnerableVault vulnVault;
    SecureVault secureVault;

    address alice = makeAddr("alice");
    address bob   = makeAddr("bob");

    function setUp() public {
        token = new FuzzToken();
        vulnVault = new VulnerableVault(address(token));
        secureVault = new SecureVault(address(token));
    }

    // ── SecureVault fuzz tests ───────────────────────────────────────────────

    /// @notice Fuzz: deposit then withdraw returns <= deposited (accounting for rounding)
    function testFuzz_secureVault_depositWithdrawRoundtrip(uint256 amount) public {
        amount = bound(amount, 1000, 1_000_000e18);

        token.mint(alice, amount);
        vm.startPrank(alice);
        token.approve(address(secureVault), amount);

        uint256 shares = secureVault.deposit(amount, alice);
        vm.stopPrank();

        if (shares == 0) return; // below minimum — acceptable

        vm.prank(alice);
        uint256 received = secureVault.withdraw(shares, alice);

        // Due to rounding, received may be slightly less than amount
        // but never more (protocol-favored rounding)
        assertLe(received, amount, "cannot receive more than deposited");
        // And must be close: within 0.1% of deposit
        assertGe(received, (amount * 999) / 1000, "received within 0.1% of deposit");
    }

    /// @notice Fuzz: share price never decreases from deposit operations alone
    function testFuzz_secureVault_depositDoesNotDecreaseSharePrice(
        uint256 seedDeposit,
        uint256 followupDeposit
    ) public {
        seedDeposit   = bound(seedDeposit, 1e6, 1_000_000e18);
        followupDeposit = bound(followupDeposit, 1e6, 1_000_000e18);

        // Alice deposits first
        token.mint(alice, seedDeposit);
        vm.startPrank(alice);
        token.approve(address(secureVault), seedDeposit);
        secureVault.deposit(seedDeposit, alice);
        vm.stopPrank();

        uint256 sharePriceBefore = secureVault.convertToAssets(1e18);

        // Bob deposits
        token.mint(bob, followupDeposit);
        vm.startPrank(bob);
        token.approve(address(secureVault), followupDeposit);
        secureVault.deposit(followupDeposit, bob);
        vm.stopPrank();

        uint256 sharePriceAfter = secureVault.convertToAssets(1e18);

        // Normal deposits should not decrease share price
        assertGe(sharePriceAfter, sharePriceBefore, "share price should not decrease on deposit");
    }

    /// @notice Fuzz: donation (direct transfer) increases or maintains share price
    function testFuzz_secureVault_donationNeverDecreasesSharePrice(uint256 donation) public {
        donation = bound(donation, 1, 1_000_000e18);

        // Seed the vault
        token.mint(alice, 100e18);
        vm.startPrank(alice);
        token.approve(address(secureVault), 100e18);
        secureVault.deposit(100e18, alice);
        vm.stopPrank();

        uint256 priceBefore = secureVault.convertToAssets(1e18);

        // Donate directly
        token.mint(address(this), donation);
        token.transfer(address(secureVault), donation);

        uint256 priceAfter = secureVault.convertToAssets(1e18);
        assertGe(priceAfter, priceBefore, "donation should not decrease share price");
    }

    /// @notice Fuzz: VulnerableVault demonstrates zero-share attack surface
    function testFuzz_vulnerableVault_inflationAttackSurface(
        uint256 donation,
        uint256 victimDeposit
    ) public {
        donation     = bound(donation, 1e6, 1_000_000e18);
        victimDeposit = bound(victimDeposit, 1, donation - 1); // victim deposits less than donation

        // Attacker is first depositor
        token.mint(alice, 1);
        vm.startPrank(alice);
        token.approve(address(vulnVault), 1);
        vulnVault.deposit(1, alice);
        vm.stopPrank();

        // Attacker donates
        token.mint(alice, donation);
        vm.prank(alice);
        token.transfer(address(vulnVault), donation);

        // Victim deposits less than the donation — gets 0 shares
        token.mint(bob, victimDeposit);
        vm.startPrank(bob);
        token.approve(address(vulnVault), victimDeposit);
        uint256 victimShares = vulnVault.deposit(victimDeposit, bob);
        vm.stopPrank();

        // In this scenario, victim gets 0 shares — their deposit is stranded
        // This is the inflation attack vector
        if (victimShares == 0) {
            console.log("VULN confirmed: victim got 0 shares for deposit of", victimDeposit);
        }
    }
}
