# Protocol & Conservation Design — `ergo-mev-shield`

## 1. Why Every Order Sees One Single Clearing Price (`BatchClearingEngine`: `591 B` / `712 B` box · `UniformBatchOrder`: `1,153 B` / `1,367 B` box)

In `UniformBatchOrderScript`, `OUTPUTS(0).R4[Coll[Long]]` is read **strictly inside `if (engineOk)`** (after verifying `INPUTS(0)` carries `(engineNftId, 1L)` and `OUTPUTS(0)` preserves its `propositionBytes` and `tokens`, so expiry/cancel outputs carrying `R4: Coll[Byte]` never throw `InvalidType`):
```scala
val engMeta    = OUTPUTS(0).R4[Coll[Long]].getOrElse(Coll[Long]())
val clearPrice = engMeta(0)
val feeBps     = engMeta(1)
```
Every order in the transaction references `INPUTS(0)` (authenticated by `(engineNftId, 1L)`), enforces **`HEIGHT < expiryHeight`** (preventing expired-order zombie fills), and reads `OUTPUTS(0).R4(0)`. Because `OUTPUTS(0)` is unique in the transaction:
1. Two buyers in the same batch **cannot** be charged different prices.
2. A buyer and a seller in the same batch **cannot** be matched at a secret hidden spread beyond the transparent `feeBps <= maxFeeBps` cap (`30 bps`), with `clearPrice <= 1e17` and all settlement arithmetic evaluated in `BigInt`.
3. Every trader whose limit price is strictly better than `clearPrice` automatically keeps 100% of the **price-improvement surplus**.

---

## 2. Exact Receipt & Residual Binding (Zero Double-Satisfaction & Zero Dust Traps)

Each order box enforces two unique `SELF.id`-bound output filters:
- **Payout Receipt (`receiptMatches.size == 1`):** `blake2b256(o.propositionBytes) == ownerH && o.R4[Coll[Byte]] == SELF.id`. Even if Alice places two identical 10 ERG limit orders, the solver MUST create two distinct payout boxes!
- **Partial-Fill Residual (`residualMatches.size <= 1`):** When an order is partially filled (like Dave selling 50 out of 120 tokens), the residual box preserves `propositionBytes`, `R4`, `R5`, `R6` identically, enforces `remQty > 0L && residual.tokens.size == 1` (preventing 0-token dead residual traps and dust-token injection), and stamps `R7 == SELF.id` so two partially-filled orders cannot share one residual box!

---

## 3. Liveness Guarantees

- **Unilateral Cancel (non-identity `proveDlog(ownerPk)`):** Traders never rely on a batcher to cancel an unfilled or partially-filled order (works even on malformed terms while rejecting identity point `G^0`).
- **Permissionless Expiry (`HEIGHT >= expiryH`):** Anyone can flush expired orders back to `ownerH` with zero owner signature (`291` cost).
