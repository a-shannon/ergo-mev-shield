# Ergo MEV-Shield — Zero-Frontrunning Frequent Batch Auctions on Sigma v6

> **Uniform-price Frequent Batch Auction (FBA) DEX clearing on Ergo Sigma v6 (`treeVersion = 3`): every buyer and seller in a batch clears at ONE consensus-verified price, making MEV sandwich attacks mathematically unprofitable (`0.000 ERG` profit).**

[![CI](https://github.com/a-shannon/ergo-mev-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-mev-shield/actions/workflows/ci.yml)
[![Interactive Simulator](https://img.shields.io/badge/Interactive-MEV%20vs%20Batch%20Lab-14b8a6)](https://a-shannon.github.io/ergo-mev-shield/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why Uniform Batch Auctions Kill Sandwich Attacks

In sequential AMMs (Uniswap/constant-product pools), transaction ordering determines execution price: an MEV bot buys before Alice to push the price up, lets Alice overpay up to her slippage limit, and sells right after her to pocket the spread.

In Ergo's eUTXO model, **`BatchClearingEngine` + `UniformBatchOrder`** clear an entire batch of independent limit BUY and SELL boxes inside **one atomic transaction** at a **single transaction-wide `clearingPrice = OUTPUTS(0).R4(0)`**:
- **Zero Price Discrimination:** If an MEV bot jumps into Alice's batch, both receive the exact same `clearingPrice`—no front-run spread exists!
- **Automatic Price-Improvement Surplus Refund:** If Alice bids up to `0.10 ERG/token` and the batch clears at `0.08 ERG/token`, Ergo consensus forces the solver to refund her exact `+2.004 ERG` surplus in the same transaction.
- **Partial Fills & Anti-Double-Satisfaction:** Unsold tokens stay open in a residual `UniformBatchOrder` bound via `R7 == SELF.id`, while payout receipts bind `R4 == SELF.id`.

---

## Two Plain-Purpose Contracts

| Contract | Plain Role | ErgoTree / Worst `ErgoBox` | Measured Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`BatchClearingEngine`** | Singleton clearing anchor (`engineNftId`) publishing one uniform bounded `clearingPrice <= 1e17` and `feeBps <= maxFeeBps` (`<= 0.30%`) across a 2-sided batch (`>= 1 BUY` and `>= 1 SELL`), with counter overflow guards and application-level rent freshness. | **591 B / 712 B** | **2,954** (`0.30%` of 1M) combined across 1 engine + 4 concurrent limit orders (2 buys + 2 sells + partial fill!) |
| **`UniformBatchOrder`** | Limit BUY (`side = 0`) or Limit SELL (`side = 1`) order box for `assetId`. Strictly enforces `HEIGHT < expiryHeight` (blocking expired zombie fills), `BigInt` price/fee math, clean partial-fill residuals (blocking 0-token dead traps & dust injection), 0-sig expiry refund, and non-identity `proveDlog` cancel. | **1,153 B / 1,367 B** | **291** (`0.03%`, 0 sigs) Expiry refund<br>**655** (`0.07%`) Owner unilateral cancel |

> **Verification:** Both contracts pass **`3/3`** `sigma-state 6.0.3` suites (`0 ERROR` on `ErgoTreeAstAnalyzer`, worst-case `ErgoBox <= 4,096 B`) and support `sbt "run node-parity <url>"` against an Ergo v6 node.

---

## Live Interactive MEV vs Batch Lab

Launch **[AMM Sandwich Attack vs Ergo MEV-Shield](https://a-shannon.github.io/ergo-mev-shield/)**:
- Watch an MEV bot sandwich Alice's 10 ERG swap on a classic sequential AMM (stealing slippage), then switch to **Ergo Uniform Batch Clearing** where Alice gets **+2.004 ERG price-improvement refund** and the MEV bot earns **0.000 ERG**!
- Toggle live attack attempts: **MEV Price Discrimination**, **Limit-Price Violation**, and **Excess Solver Fee (`31 bps > 30 bps`)**.

---

## Quick Start

```bash
# Run the 4-order uniform batch, partial-fill & anti-MEV test suite
sbt test

# Compile both contracts and print mainnet P2S addresses
sbt "run demo"

# Optional: Verify 2/2 byte-for-byte parity against a local Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

## Scope & Honest Limitations

- Reference specification, executable Sigma v6 test suite, and educational simulator; **not** externally audited or deployed with live mainnet funds.
- **Cross-Block Order Selection:** Within a single cleared batch, price discrimination is impossible (`0` intra-batch sandwich profit). Across *different* blocks, an off-chain batcher still selects which open orders enter the current batch; combining FBA with permissionless competing solvers or commit-reveal batch windows further mitigates cross-block censorship.

## License

MIT — see [LICENSE](LICENSE).
