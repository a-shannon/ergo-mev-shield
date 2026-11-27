package ergo.mevshield

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class MevShieldSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long         = 1_000_000L
  private val OneErg: Long            = 1_000_000_000L
  private val MinBoxErg: Long         = 1_000_000L
  private val EngineNft: Array[Byte]  = Blake2b256.hash("MEV_SHIELD_ENGINE_NFT".getBytes("UTF-8"))
  private val AssetId: Array[Byte]    = Blake2b256.hash("SIGUSD_TOKEN_ID".getBytes("UTF-8"))

  private def tok(id: Array[Byte], qty: Long = 1L): (TokenId, Long) = (Digest32Coll @@ id.toColl, qty)
  private def txId(tag: String): ModifierId                         = bytesToId(Blake2b256.hash(tag.getBytes("UTF-8")))
  private def be64(v: Long): Array[Byte]                            = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private def verifyTx(
      inputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.map(b => new UnsignedInput(b.id, ContextExtension.empty)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          idx.toShort,
          ContextExtension.empty,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val prs = inputs.indices.map { i =>
        val pres = prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get
        ProverResult(pres.proof, ContextExtension.empty)
      }
      val stx = utx.toSigned(prs)
      var totalCost = 0L
      var allOk     = true
      inputs.indices.foreach { i =>
        val (ok, cost) = verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get
        if (!ok) allOk = false
        totalCost += cost
      }
      (allOk, totalCost)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long)], label: String): Unit = res match {
    case Success((true, cost)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _))   => ()
    case Failure(_)            => ()
  }

  "BatchClearingEngine + UniformBatchOrder (Anti-MEV Frequent Batch Auction)" should
    "clear a 4-order batch (2 buys + 2 sells w/ partial fill & price-improvement refund) at ONE uniform price, block MEV price discrimination/limit breaches, and allow expiry & cancel" in {
      println("\n=== ERGO MEV-SHIELD: 4-ORDER UNIFORM-PRICE FREQUENT BATCH AUCTION ===")
      val (engTree, engBytes) =
        MevShieldContracts.compileV6(MevShieldContracts.BatchClearingEngineScript, MevShieldContracts.engineEnv(EngineNft))
      val (ordTree, ordBytes) =
        MevShieldContracts.compileV6(MevShieldContracts.UniformBatchOrderScript, MevShieldContracts.orderEnv(EngineNft, AssetId))
      engBytes.length should be < 4096
      ordBytes.length should be < 4096

      val h0       = 3_000_000
      val expiryH  = h0 + 500L
      val feeBps   = 20L // 0.20% solver fee (<= 30 bps max)
      val clearP   = 80_000_000L // 0.08 ERG per token uniform clearing price!

      val engineBox = new ErgoBox(
        MinBoxErg,
        engTree,
        Colls.fromItems(tok(EngineNft)),
        Map(R4 -> LongArrayConstant(Array(75_000_000L, 20L, 0L, h0.toLong, 0L))),
        txId("ENG_0"),
        0.toShort,
        h0
      )

      // 4 Traders enter the SAME batch:
      //   Buyer 1 (Alice):  willing to pay up to 0.10 ERG/tok, locks 10.02 ERG -> buys 100 tok @ 0.08 + 0.016 fee -> gets 2.004 ERG PRICE IMPROVEMENT REFUND!
      //   Buyer 2 (Bob):    willing to pay up to 0.085 ERG/tok, locks 4.01 ERG -> buys  50 tok @ 0.08 + 0.008 fee -> full fill!
      //   Seller 1 (Carol): willing to sell >= 0.07 ERG/tok, locks 100 tok -> sells ALL 100 tok @ 0.08 (receives 7.984 ERG net + carrier)!
      //   Seller 2 (Dave):  willing to sell >= 0.08 ERG/tok, locks 120 tok -> PARTIAL FILL of 50 tok (receives 3.992 ERG net + 70 unsold tok stay open in residual order)!
      val alicePk = DLogProverInput.random(); val aliceTree = p2pkTree(); val aliceH = Blake2b256.hash(aliceTree.bytes)
      val bobPk   = DLogProverInput.random(); val bobTree   = p2pkTree(); val bobH   = Blake2b256.hash(bobTree.bytes)
      val carolPk = DLogProverInput.random(); val carolTree = p2pkTree(); val carolH = Blake2b256.hash(carolTree.bytes)
      val davePk  = DLogProverInput.random(); val daveTree  = p2pkTree(); val daveH  = Blake2b256.hash(daveTree.bytes)
      val solverTree = p2pkTree()

      val aliceOrd = new ErgoBox(
        10_020_000_000L, ordTree, Colls.emptyColl,
        Map(R4 -> LongArrayConstant(Array(0L, 100_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(aliceH), R6 -> GroupElementConstant(CGroupElement(alicePk.publicImage.value))),
        txId("ORD_ALICE"), 0.toShort, h0 + 1
      )
      val bobOrd = new ErgoBox(
        4_010_000_000L, ordTree, Colls.emptyColl,
        Map(R4 -> LongArrayConstant(Array(0L, 85_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(bobH), R6 -> GroupElementConstant(CGroupElement(bobPk.publicImage.value))),
        txId("ORD_BOB"), 1.toShort, h0 + 1
      )
      val carolOrd = new ErgoBox(
        MinBoxErg, ordTree, Colls.fromItems(tok(AssetId, 100L)),
        Map(R4 -> LongArrayConstant(Array(1L, 70_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(carolH), R6 -> GroupElementConstant(CGroupElement(carolPk.publicImage.value))),
        txId("ORD_CAROL"), 2.toShort, h0 + 1
      )
      val daveOrd = new ErgoBox(
        MinBoxErg, ordTree, Colls.fromItems(tok(AssetId, 120L)),
        Map(R4 -> LongArrayConstant(Array(1L, 80_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(daveH), R6 -> GroupElementConstant(CGroupElement(davePk.publicImage.value))),
        txId("ORD_DAVE"), 3.toShort, h0 + 1
      )

      val hClear = h0 + 5
      val succEng = new ErgoBoxCandidate(
        MinBoxErg, engTree, hClear, Colls.fromItems(tok(EngineNft)),
        Map(R4 -> LongArrayConstant(Array(clearP, feeBps, 1L, hClear.toLong, 4L)))
      )
      // Exact uniform clearing math:
      //   Alice buys 100 @ 0.08 = 8.000 ERG + 0.016 fee = 8.016 -> surplus returned = 2.004 ERG!
      //   Bob   buys  50 @ 0.08 = 4.000 ERG + 0.008 fee = 4.008 -> surplus returned = 0.002 ERG!
      //   Carol sells 100 @ 0.08 = 8.000 - 0.016 fee = 7.984 ERG + 0.001 carrier = 7.985 ERG!
      //   Dave  sells  50 @ 0.08 = 4.000 - 0.008 fee = 3.992 ERG; 70 tokens stay in residual order!
      //   Solver collects total fee = 0.016 + 0.008 + 0.016 + 0.008 = 0.048 ERG!
      val aliceOut = new ErgoBoxCandidate(2_004_000_000L, aliceTree, hClear, Colls.fromItems(tok(AssetId, 100L)), Map(R4 -> ByteArrayConstant(aliceOrd.id)))
      val bobOut   = new ErgoBoxCandidate(2_000_000L, bobTree, hClear, Colls.fromItems(tok(AssetId, 50L)), Map(R4 -> ByteArrayConstant(bobOrd.id)))
      val carolOut = new ErgoBoxCandidate(7_984_000_000L + MinBoxErg, carolTree, hClear, Colls.emptyColl, Map(R4 -> ByteArrayConstant(carolOrd.id)))
      val davePay  = new ErgoBoxCandidate(3_992_000_000L, daveTree, hClear, Colls.emptyColl, Map(R4 -> ByteArrayConstant(daveOrd.id)))
      val daveRem  = new ErgoBoxCandidate(
        MinBoxErg, ordTree, hClear, Colls.fromItems(tok(AssetId, 70L)),
        daveOrd.additionalRegisters.toMap.updated(R7, ByteArrayConstant(daveOrd.id))
      )
      val solverFeeOut = new ErgoBoxCandidate(48_000_000L, solverTree, hClear)

      val ins  = IndexedSeq(engineBox, aliceOrd, bobOrd, carolOrd, daveOrd)
      val outs = IndexedSeq(succEng, aliceOut, bobOut, carolOut, davePay, daveRem, solverFeeOut)

      // Verify exact ERG conservation: sum(in) == sum(out)!
      ins.map(_.value).sum shouldBe outs.map(_.value).sum

      val (okBatch, costBatch) = verifyTx(ins, outs, hClear).get
      okBatch shouldBe true
      println(f"[4-Order Uniform Batch Clear] Engine=${engBytes.length}%3d B | Order=${ordBytes.length}%3d B | TotalCost=$costBatch%4d (${costBatch / 10000.0}%.2f%% of 1M | 0 MEV sandwich!)")

      // NEGATIVE 1 (ANTI-SANDWICH / PRICE DISCRIMINATION): MEV bot tries to charge Alice 0.095 ERG/tok while batch cleared at 0.08 (stealing 1.5 ERG of Alice's surplus!) -> REJECTED!
      val mevStealAlice = new ErgoBoxCandidate(504_000_000L, aliceTree, hClear, Colls.fromItems(tok(AssetId, 100L)), Map(R4 -> ByteArrayConstant(aliceOrd.id)))
      assertRejected(verifyTx(ins, outs.updated(1, mevStealAlice), hClear), "MEV sandwich price discrimination against Alice")

      // NEGATIVE 2 (LIMIT VIOLATION): Solver clears at 0.09 ERG/tok (> Bob's 0.085 limit!) -> Bob's order REJECTS!
      val badPriceEng = new ErgoBoxCandidate(MinBoxErg, engTree, hClear, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(90_000_000L, feeBps, 1L, hClear.toLong, 4L))))
      assertRejected(verifyTx(ins, outs.updated(0, badPriceEng), hClear), "Clearing price violates Bob limit")

      // NEGATIVE 3 (EXCESS SOLVER FEE): Solver sets feeBps = 31 (> 30 maxFeeBps) -> Engine REJECTS!
      val badFeeEng = new ErgoBoxCandidate(MinBoxErg, engTree, hClear, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(clearP, 31L, 1L, hClear.toLong, 4L))))
      assertRejected(verifyTx(ins, outs.updated(0, badFeeEng), hClear), "Solver fee exceeds maxFeeBps")

      // POSITIVE 2: Permissionless Expiry Refund after HEIGHT >= expiryH (0 owner sigs!)
      val expOut = IndexedSeq(new ErgoBoxCandidate(aliceOrd.value, aliceTree, expiryH.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(aliceOrd.id))))
      val (okExp, costExp) = verifyTx(IndexedSeq(aliceOrd), expOut, expiryH.toInt).get
      okExp shouldBe true
      println(f"[Order Expiry Refund]         BlockCost=$costExp%4d (0 sigs)")

      // POSITIVE 3: Owner Unilateral Cancel anytime via proveDlog(alicePk)!
      val (okCan, costCan) = verifyTx(IndexedSeq(aliceOrd), IndexedSeq(new ErgoBoxCandidate(aliceOrd.value, aliceTree, h0 + 2)), h0 + 2, secrets = Seq(alicePk)).get
      okCan shouldBe true
      println(f"[Order Owner Cancel]          BlockCost=$costCan%4d (proveDlog)")
    }
}
