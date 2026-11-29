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

class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long        = 1_000_000L
  private val MinBoxErg: Long        = 1_000_000L
  private val EngineNft: Array[Byte] = Blake2b256.hash("MEV_SHIELD_ENGINE_NFT".getBytes("UTF-8"))
  private val AssetId: Array[Byte]   = Blake2b256.hash("SIGUSD_TOKEN_ID".getBytes("UTF-8"))
  private val DustTok: Array[Byte]   = Blake2b256.hash("DUST_TOKEN_ID".getBytes("UTF-8"))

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

  // =================================================================================================
  // SUITE 1: Expired-Order Zombie Fill, Dead 0-Token Residual Grief, Dust Injection & Bounds
  // =================================================================================================
  "BatchClearingEngine + UniformBatchOrder (8-Gate Hardening)" should
    "block expired-order zombie fills, 0-token dead residual traps, dust-token injection, stale creationHeight, absurd clearPrice, and identity pk cancel" in {
      val (engTree, _) = MevShieldContracts.compileV6(MevShieldContracts.BatchClearingEngineScript, MevShieldContracts.engineEnv(EngineNft))
      val (ordTree, _) = MevShieldContracts.compileV6(MevShieldContracts.UniformBatchOrderScript, MevShieldContracts.orderEnv(EngineNft, AssetId))

      val h0      = 3_000_000
      val expiryH = h0 + 500L
      val clearP  = 80_000_000L
      val feeBps  = 20L

      val alicePk = DLogProverInput.random(); val aliceTree = p2pkTree(); val aliceH = Blake2b256.hash(aliceTree.bytes)
      val carolPk = DLogProverInput.random(); val carolTree = p2pkTree(); val carolH = Blake2b256.hash(carolTree.bytes)
      val solverTree = p2pkTree()

      val engineBox = new ErgoBox(
        MinBoxErg, engTree, Colls.fromItems(tok(EngineNft)),
        Map(R4 -> LongArrayConstant(Array(75_000_000L, 20L, 0L, h0.toLong, 0L))),
        txId("ENG_8G"), 0.toShort, h0
      )
      val aliceOrd = new ErgoBox(
        10_020_000_000L, ordTree, Colls.emptyColl,
        Map(R4 -> LongArrayConstant(Array(0L, 100_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(aliceH), R6 -> GroupElementConstant(CGroupElement(alicePk.publicImage.value))),
        txId("ORD_A_8G"), 0.toShort, h0 + 1
      )
      val carolOrd = new ErgoBox(
        MinBoxErg, ordTree, Colls.fromItems(tok(AssetId, 100L)),
        Map(R4 -> LongArrayConstant(Array(1L, 70_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(carolH), R6 -> GroupElementConstant(CGroupElement(carolPk.publicImage.value))),
        txId("ORD_C_8G"), 1.toShort, h0 + 1
      )

      // 1) GATE 1/7 CRITICAL: Expired-order zombie fill at HEIGHT = expiryH + 100 MUST BE REJECTED!
      val hExpired = (expiryH + 100L).toInt
      val succEngExp = new ErgoBoxCandidate(MinBoxErg, engTree, hExpired, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(clearP, feeBps, 1L, hExpired.toLong, 2L))))
      val aliceExpOut = new ErgoBoxCandidate(2_004_000_000L, aliceTree, hExpired, Colls.fromItems(tok(AssetId, 100L)), Map(R4 -> ByteArrayConstant(aliceOrd.id)))
      val carolExpOut = new ErgoBoxCandidate(7_984_000_000L + MinBoxErg, carolTree, hExpired, Colls.emptyColl, Map(R4 -> ByteArrayConstant(carolOrd.id)))
      val feeExpOut   = new ErgoBoxCandidate(32_000_000L, solverTree, hExpired)
      assertRejected(
        verifyTx(IndexedSeq(engineBox, aliceOrd, carolOrd), IndexedSeq(succEngExp, aliceExpOut, carolExpOut, feeExpOut), hExpired),
        "CRITICAL: expired-order zombie fill after expiryHeight"
      )

      // 2) GATE 4/8 HIGH: SELL order 0-token dead residual traps Carol's carrier ERG instead of returning it!
      val hLive = h0 + 5
      val succEngLive = new ErgoBoxCandidate(MinBoxErg, engTree, hLive, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(clearP, feeBps, 1L, hLive.toLong, 2L))))
      val aliceLiveOut = new ErgoBoxCandidate(2_004_000_000L, aliceTree, hLive, Colls.fromItems(tok(AssetId, 100L)), Map(R4 -> ByteArrayConstant(aliceOrd.id)))
      val carolNoCarry = new ErgoBoxCandidate(7_984_000_000L, carolTree, hLive, Colls.emptyColl, Map(R4 -> ByteArrayConstant(carolOrd.id)))
      val carolDeadRem = new ErgoBoxCandidate(
        MinBoxErg, ordTree, hLive, Colls.emptyColl, // 0 tokens left, traps Carol's carrier ERG!
        carolOrd.additionalRegisters.toMap.updated(R7, ByteArrayConstant(carolOrd.id))
      )
      assertRejected(
        verifyTx(IndexedSeq(engineBox, aliceOrd, carolOrd), IndexedSeq(succEngLive, aliceLiveOut, carolNoCarry, carolDeadRem, new ErgoBoxCandidate(32_000_000L, solverTree, hLive)), hLive),
        "HIGH: 0-token dead SELL residual traps seller carrier ERG"
      )

      // 3) GATE 4 HIGH: Dust token injected into partial-fill SELL residual MUST BE REJECTED!
      val carolBig = new ErgoBox(
        MinBoxErg, ordTree, Colls.fromItems(tok(AssetId, 120L)),
        Map(R4 -> LongArrayConstant(Array(1L, 70_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(carolH), R6 -> GroupElementConstant(CGroupElement(carolPk.publicImage.value))),
        txId("ORD_CBIG_8G"), 2.toShort, h0 + 1
      )
      val carolDustRem = new ErgoBoxCandidate(
        MinBoxErg, ordTree, hLive, Colls.fromItems(tok(AssetId, 20L), tok(DustTok, 1L)),
        carolBig.additionalRegisters.toMap.updated(R7, ByteArrayConstant(carolBig.id))
      )
      val carolBigPay = new ErgoBoxCandidate(7_984_000_000L, carolTree, hLive, Colls.emptyColl, Map(R4 -> ByteArrayConstant(carolBig.id)))
      assertRejected(
        verifyTx(IndexedSeq(engineBox, aliceOrd, carolBig), IndexedSeq(succEngLive, aliceLiveOut, carolBigPay, carolDustRem, new ErgoBoxCandidate(32_000_000L, solverTree, hLive)), hLive),
        "HIGH: dust token injection into SELL residual box"
      )

      // 4) GATE 3: Stale creationHeight == SELF.creationHeight on BatchClearingEngine at h0 + 20 rejected
      val hLate = h0 + 20
      val staleEng = new ErgoBoxCandidate(MinBoxErg, engTree, h0, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(clearP, feeBps, 1L, hLate.toLong, 2L))))
      val carolGood = new ErgoBoxCandidate(7_984_000_000L + MinBoxErg, carolTree, hLate, Colls.emptyColl, Map(R4 -> ByteArrayConstant(carolOrd.id)))
      assertRejected(
        verifyTx(IndexedSeq(engineBox, aliceOrd, carolOrd), IndexedSeq(staleEng, aliceLiveOut, carolGood, new ErgoBoxCandidate(32_000_000L, solverTree, hLate)), hLate),
        "stale creationHeight rent grief on BatchClearingEngine"
      )

      // 5) GATE 1: Identity ownerPk == G^0 cannot cancel order with 0 secrets!
      val idOrd = new ErgoBox(
        10_020_000_000L, ordTree, Colls.emptyColl,
        Map(R4 -> LongArrayConstant(Array(0L, 100_000_000L, expiryH, MinBoxErg)), R5 -> ByteArrayConstant(aliceH), R6 -> GroupElementConstant(CGroupElement(CryptoConstants.dlogGroup.identity))),
        txId("ORD_IDPK"), 3.toShort, h0 + 1
      )
      assertRejected(
        verifyTx(IndexedSeq(idOrd), IndexedSeq(new ErgoBoxCandidate(idOrd.value, aliceTree, h0 + 2)), h0 + 2),
        "identity ownerPk cancel bypass"
      )

      // 6) GATE 1: Absurd clearPrice > 10^17 (exceeds total ERG supply) rejected by BatchClearingEngine
      val absurdEng = new ErgoBoxCandidate(MinBoxErg, engTree, hLive, Colls.fromItems(tok(EngineNft)), Map(R4 -> LongArrayConstant(Array(200_000_000_000_000_000L, feeBps, 1L, hLive.toLong, 2L))))
      assertRejected(
        verifyTx(IndexedSeq(engineBox, aliceOrd, carolOrd), IndexedSeq(absurdEng, aliceLiveOut, carolGood), hLive),
        "absurd clearPrice > 1e17 total ERG supply"
      )
    }

  // =================================================================================================
  // GATE 5: Worst-Case Serialized ErgoBox <= 4,096 B for Every MEV-SHIELD Contract
  // =================================================================================================
  "Gate 5 (Worst-Case ErgoBox Serialization)" should "stay strictly <= 4,096 B for every MEV-SHIELD contract" in {
    val (engTree, engBytes) = MevShieldContracts.compileV6(MevShieldContracts.BatchClearingEngineScript, MevShieldContracts.engineEnv(EngineNft))
    val (ordTree, ordBytes) = MevShieldContracts.compileV6(MevShieldContracts.UniformBatchOrderScript, MevShieldContracts.orderEnv(EngineNft, AssetId))

    val worstEng = new ErgoBox(
      Long.MaxValue / 2L, engTree, Colls.fromItems(tok(EngineNft)),
      Map(R4 -> LongArrayConstant(Array(100_000_000_000_000_000L, 30L, Long.MaxValue - 1L, Int.MaxValue.toLong, Long.MaxValue - 1L))),
      txId("WORST_ENG"), Short.MaxValue, Int.MaxValue
    )
    val worstOrd = new ErgoBox(
      Long.MaxValue / 2L, ordTree, Colls.fromItems(tok(AssetId, Long.MaxValue / 2L)),
      Map(
        R4 -> LongArrayConstant(Array(1L, 100_000_000_000_000_000L, Int.MaxValue.toLong, MinBoxErg)),
        R5 -> ByteArrayConstant(Blake2b256.hash("OWNER_H".getBytes("UTF-8"))),
        R6 -> GroupElementConstant(DLogProverInput.random().publicImage.value),
        R7 -> ByteArrayConstant(Blake2b256.hash("PARENT_ORDER_ID".getBytes("UTF-8")))
      ),
      txId("WORST_ORD"), Short.MaxValue, Int.MaxValue
    )

    val engBoxLen = ErgoBox.sigmaSerializer.toBytes(worstEng).length
    val ordBoxLen = ErgoBox.sigmaSerializer.toBytes(worstOrd).length
    println(f"[Gate 5 MEV] BatchClearingEngine: ErgoTree=${engBytes.length}%4d B | WorstErgoBox=$engBoxLen%4d B (<= 4096)")
    println(f"[Gate 5 MEV] UniformBatchOrder:   ErgoTree=${ordBytes.length}%4d B | WorstErgoBox=$ordBoxLen%4d B (<= 4096)")
    engBoxLen should be <= 4096
    ordBoxLen should be <= 4096
  }
}
