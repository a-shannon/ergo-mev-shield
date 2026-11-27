package ergo.mevshield

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Zero-Frontrunning Frequent Batch Auctions (FBA) & Uniform-Price DEX Clearing on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two cooperating contracts eliminating MEV sandwich attacks at Ergo L1 consensus:
  *   1. `BatchClearingEngineScript`:
  *        Singleton clearing anchor (`engineNftId`) publishing ONE transaction-wide uniform `clearingPrice`
  *        and bounded `feeBps <= maxFeeBps` across a multi-order batch (`>= 1 BUY` and `>= 1 SELL`).
  *   2. `UniformBatchOrderScript`:
  *        Limit BUY (`side = 0`) or Limit SELL (`side = 1`) order box for `assetId`. Co-spends with
  *        `BatchClearingEngine` at `INPUTS(0)`, enforces the single uniform `clearingPrice` against the
  *        trader's limit, returns full price-improvement surplus (or keeps a partial-fill residual order),
  *        binds receipts to `R4 == SELF.id` (zero double-satisfaction), and supports expiry refund & owner cancel.
  */
object MevShieldContracts {

  val DefaultMaxFeeBps: Long = 30L // 0.30% cap on batcher/solver fee

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. BATCH CLEARING ENGINE (Singleton `engineNftId` — Single Uniform Clearing Price per Batch!)
  // =================================================================================================
  val BatchClearingEngineScript: String =
    """{
      |  // tokens(0): (engineNftId, 1L)
      |  // R4: Coll(lastClearingPrice, feeBps, batchId, lastBatchHeight, totalClearedOrders)
      |  val hasNft  = SELF.tokens.size == 1 && SELF.tokens(0)._1 == engineNftId && SELF.tokens(0)._2 == 1L
      |  val meta    = SELF.R4[Coll[Long]].get
      |  val stateOk = hasNft && meta.size == 5 && INPUTS(0).id == SELF.id && OUTPUTS.size >= 1
      |
      |  val batchId     = if (stateOk) meta(2) else 0L
      |  val totalOrders = if (stateOk) meta(4) else 0L
      |  val succ        = OUTPUTS(0)
      |  val succMeta    = succ.R4[Coll[Long]].getOrElse(Coll[Long]())
      |
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.value >= SELF.value &&
      |    succMeta.size == 5
      |
      |  val orderCount = INPUTS.size - 1
      |  val isBatchClear = if (succCoreOk && orderCount >= 2) {
      |    val clearPrice = succMeta(0)
      |    val feeBps     = succMeta(1)
      |    val orderIns   = INPUTS.slice(1, INPUTS.size)
      |    val hasBuy     = orderIns.exists({ (b: Box) => b.R4[Coll[Long]].isDefined && b.R4[Coll[Long]].get.size == 4 && b.R4[Coll[Long]].get(0) == 0L })
      |    val hasSell    = orderIns.exists({ (b: Box) => b.R4[Coll[Long]].isDefined && b.R4[Coll[Long]].get.size == 4 && b.R4[Coll[Long]].get(0) == 1L })
      |
      |    clearPrice > 0L &&
      |    feeBps >= 0L &&
      |    feeBps <= maxFeeBps &&
      |    hasBuy &&
      |    hasSell &&
      |    succMeta(2) == batchId + 1L &&
      |    succMeta(3) == HEIGHT.toLong &&
      |    succMeta(4) == totalOrders + orderCount.toLong
      |  } else false
      |
      |  sigmaProp(isBatchClear)
      |}""".stripMargin

  // =================================================================================================
  // 2. UNIFORM BATCH ORDER (Limit BUY / SELL Box — Price-Improvement Refund & Partial Fill Support!)
  // =================================================================================================
  val UniformBatchOrderScript: String =
    """{
      |  // R4: Coll(side, limitPriceNanoPerToken, expiryHeight, minBoxErg)
      |  //     side: 0 = BUY `assetId` with ERG | 1 = SELL `assetId` for ERG
      |  // R5: ownerPropHash (32B blake2b256 of owner payout ErgoTree)
      |  // R6: ownerPk (GroupElement for unilateral cancel anytime)
      |  val terms    = SELF.R4[Coll[Long]].get
      |  val ownerH   = SELF.R5[Coll[Byte]].get
      |  val ownerPk  = SELF.R6[GroupElement].get
      |
      |  val termsOk    = terms.size == 4 && ownerH.size == 32 && OUTPUTS.size >= 1
      |  val side       = if (termsOk) terms(0) else -1L
      |  val limitPrice = if (termsOk) terms(1) else 0L
      |  val expiryH    = if (termsOk) terms(2) else 0L
      |  val minBoxErg  = if (termsOk) terms(3) else 1000000L
      |
      |  // Branch 0: Uniform-Price Batch Settlement via authenticated BatchClearingEngine at INPUTS(0)
      |  val engineOk =
      |    termsOk &&
      |    INPUTS.size >= 3 &&
      |    INPUTS(0).tokens.size == 1 &&
      |    INPUTS(0).tokens(0)._1 == engineNftId &&
      |    INPUTS(0).tokens(0)._2 == 1L &&
      |    OUTPUTS(0).R4[Coll[Long]].isDefined &&
      |    OUTPUTS(0).R4[Coll[Long]].get.size == 5
      |
      |  val isUniformFill = if (engineOk) {
      |    val engMeta    = OUTPUTS(0).R4[Coll[Long]].get
      |    val clearPrice = engMeta(0)
      |    val feeBps     = engMeta(1)
      |
      |    // Locate exact payout box bound to SELF.id (prevents double-satisfaction across identical orders!)
      |    val receiptMatches = OUTPUTS.filter({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == ownerH &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |
      |    // Optional partial-fill residual order box bound via R7 == SELF.id
      |    val residualMatches = OUTPUTS.filter({ (o: Box) =>
      |      o.propositionBytes == SELF.propositionBytes &&
      |      o.R4[Coll[Long]].getOrElse(Coll[Long]()) == terms &&
      |      o.R5[Coll[Byte]].getOrElse(Coll[Byte]()) == ownerH &&
      |      o.R6[GroupElement].getOrElse(groupGenerator.exp(0.toBigInt)) == ownerPk &&
      |      o.R7[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |
      |    if (receiptMatches.size == 1 && residualMatches.size <= 1 && clearPrice > 0L && feeBps >= 0L) {
      |      val rec    = receiptMatches(0)
      |      val hasRem = residualMatches.size == 1
      |
      |      if (side == 0L) {
      |        // BUY Order: enforce clearPrice <= limitPrice, deliver `fillTokens` of `assetId`, and return surplus ERG!
      |        val boughtOpt = rec.tokens.filter({ (t: (Coll[Byte], Long)) => t._1 == assetId })
      |        val fillTok   = if (boughtOpt.size == 1) boughtOpt(0)._2 else 0L
      |        val costBig   = fillTok.toBigInt * clearPrice.toBigInt
      |        val feeBig    = (costBig * feeBps.toBigInt) / 10000.toBigInt
      |        val totalCost = (costBig + feeBig).toLong
      |        val remErg    = if (hasRem) residualMatches(0).value else 0L
      |        val remOk     = if (hasRem) (residualMatches(0).value >= minBoxErg && residualMatches(0).tokens.size == 0) else true
      |
      |        clearPrice <= limitPrice &&
      |        fillTok > 0L &&
      |        remOk &&
      |        (rec.value + remErg) >= (SELF.value - totalCost)
      |      } else if (side == 1L) {
      |        // SELL Order: enforce clearPrice >= limitPrice, pay exact ERG proceeds, preserve unsold tokens in residual!
      |        val selfTokOpt = SELF.tokens.filter({ (t: (Coll[Byte], Long)) => t._1 == assetId })
      |        val selfQty    = if (selfTokOpt.size == 1) selfTokOpt(0)._2 else 0L
      |        val remQty     = if (hasRem) {
      |          val rTok = residualMatches(0).tokens.filter({ (t: (Coll[Byte], Long)) => t._1 == assetId })
      |          if (rTok.size == 1) rTok(0)._2 else 0L
      |        } else 0L
      |        val fillTok    = selfQty - remQty
      |        val grossBig   = fillTok.toBigInt * clearPrice.toBigInt
      |        val feeBig     = (grossBig * feeBps.toBigInt) / 10000.toBigInt
      |        val netErg     = (grossBig - feeBig).toLong
      |        val remErgOk   = if (hasRem) residualMatches(0).value >= SELF.value else true
      |        val fullCarry  = if (hasRem) 0L else SELF.value
      |
      |        clearPrice >= limitPrice &&
      |        selfQty > 0L &&
      |        fillTok > 0L &&
      |        remQty >= 0L &&
      |        remErgOk &&
      |        rec.value >= (netErg + fullCarry)
      |      } else false
      |    } else false
      |  } else false
      |
      |  // Branch 1: Permissionless Expiry Refund after HEIGHT >= expiryH (bound to R4 == SELF.id!)
      |  val isExpiryRefund =
      |    termsOk &&
      |    HEIGHT.toLong >= expiryH &&
      |    OUTPUTS.exists({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == ownerH &&
      |      o.value >= SELF.value &&
      |      o.tokens == SELF.tokens &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |
      |  // Branch 2: Owner Unilateral Cancel anytime via proveDlog(ownerPk)
      |  sigmaProp(isUniformFill || isExpiryRefund) || proveDlog(ownerPk)
      |}""".stripMargin

  def engineEnv(engineNftId: Array[Byte], maxFeeBps: Long = DefaultMaxFeeBps): ScriptEnv =
    Map("engineNftId" -> CAnyValue(engineNftId.toColl), "maxFeeBps" -> CAnyValue(maxFeeBps))

  def orderEnv(engineNftId: Array[Byte], assetId: Array[Byte]): ScriptEnv =
    Map("engineNftId" -> CAnyValue(engineNftId.toColl), "assetId" -> CAnyValue(assetId.toColl))
}
