# defi-security-suite

![CI](https://github.com/ameerozigi/defi-security-suite/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Solidity](https://img.shields.io/badge/Solidity-0.8.24-363636)
![Foundry](https://img.shields.io/badge/Built%20with-Foundry-FFDB1C)

Auditor-grade Foundry test suite covering common DeFi vulnerability patterns, historical exploit reproductions, invariant tests, and fuzz campaigns. Each exploit test deploys the vulnerable contract, executes the attack, and demonstrates profit. The patched counterpart is tested in the same file.

---

## Quick Start

```bash
# Install Foundry
curl -L https://foundry.paradigm.xyz | bash && foundryup

# Install dependencies (OpenZeppelin)
forge install OpenZeppelin/openzeppelin-contracts

# Run all tests
forge test -vvv

# Run only exploit PoCs
forge test --match-path "test/exploits/**" -vvv

# Run fuzz tests with more runs
FOUNDRY_FUZZ_RUNS=10000 forge test --match-path "test/fuzz/**"

# Run invariant suite
forge test --match-path "test/invariants/**" -vvv
```

---

## Vulnerability Index

| # | Vulnerability | Severity | Mirrors | Vulnerable Contract | Test File |
|---|---|---|---|---|---|
| 1 | Reentrancy | Critical | The DAO (2016, 3.6M ETH), Rari Fuse (2022, $80M) | `VulnerableVault` | `test/exploits/Reentrancy.t.sol` |
| 2 | ERC-4626 Inflation / Donation Attack | High | Wise Lending, Hundred Finance (2023, $7M) | `VulnerableVault` | `test/exploits/DonationAttack.t.sol` |
| 3 | Flash Loan Oracle Manipulation | Critical | Cream Finance (2021, $130M), Mango (2022) | `VulnerableLending` | `test/exploits/FlashLoanManipulation.t.sol` |
| 4 | Missing Access Control | Critical | Poly Network (2021, $611M), Ronin Bridge (2022, $625M) | `VulnerableAdmin` | `test/exploits/AccessControl.t.sol` |
| 5 | Precision Loss / Rounding | Medium | Compound COMP bug, Hundred Finance | `VulnerableAMM` | `test/exploits/RoundingExploit.t.sol` |

---

## Architecture

```
src/
  targets/          Intentionally vulnerable contracts (clearly marked)
  fixed/            Patched versions — same interface, fixed implementation
test/
  exploits/         PoC tests: deploy vulnerable → exploit → assert profit
  invariants/       Stateful fuzzing with handler pattern
  fuzz/             Property-based fuzz tests on fixed contracts
```

Each vulnerable contract is paired 1:1 with a fixed contract. The fixes are annotated inline with `[FIX-N]` comments referencing the specific vulnerability class.

---

## How to Run Fuzz Tests

Fuzz tests use Foundry's built-in fuzzer. Configure runs in `foundry.toml`:

```toml
[profile.default.fuzz]
runs = 2000

[profile.ci]
fuzz = { runs = 10000 }
```

Run with extra seeds for reproducibility:
```bash
forge test --match-path "test/fuzz/**" --fuzz-seed 0xdeadbeef -vvv
```

---

## How to Add New Exploits

1. Add vulnerable contract to `src/targets/YourVulnerable.sol`
2. Add fixed contract to `src/fixed/YourFixed.sol`
3. Create `test/exploits/YourExploit.t.sol` with:
   - Top comment block: CVE/incident reference, loss amount, root cause
   - `test_exploit_vulnerable()` — proves the attack
   - `test_exploit_fixed()` — proves the fix works
4. Add fuzz coverage to `test/fuzz/FuzzYour.t.sol`
5. Add row to the Vulnerability Index above

---

## Invariant Test Pattern

Invariant tests use the `targetContract` + handler pattern:

```solidity
contract Handler {
    function action1(uint256 seed, uint256 amount) external { ... }
    function action2(uint256 seed) external { ... }
}

contract MyInvariants is StdInvariant, Test {
    function setUp() public {
        targetContract(address(handler));
    }
    function invariant_myProperty() public view { ... }
}
```

Foundry calls handler functions in random sequences. After every sequence, all `invariant_*` functions must pass. This catches bugs that only emerge from specific interaction orders.

---

## License

MIT
