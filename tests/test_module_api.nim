import std/[json, strutils]
import chronos, results, unittest2, metrics
import
  ../src/mix_rln_spam_protection/[module_api, module_transport, types, codec, protobuf]

var testNow: int64

type RawBatchPB {.proto3.} = object
  ## Hand-built coordination payloads, including malformed ones.
  entries {.fieldNumber: 1.}: seq[seq[byte]]
  extra {.fieldNumber: 2.}: seq[seq[byte]]

proc testClock(): int64 {.gcsafe, raises: [].} =
  testNow

proc checkAdapter() {.async.} =
  let config = ModuleRlnConfig(
    registryId: "logos:local:" & "ab".repeat(32),
    rlnIdentifierHex: "cd".repeat(32),
    epochSeconds: 10,
    maxEpochGap: 3,
    metadataTopic: "/mix/1/metadata/proto",
  )
  var generated, verified, published: int
  var generatedTimestamp: uint64
  var verdict = "valid"
  var failure = false
  var returnedEpoch: Epoch
  let call = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    check args[0].getStr() == config.registryId
    check args[1].getStr() == config.rlnIdentifierHex
    await sleepAsync(chronos.milliseconds(1))
    case methodName
    of "get_registry_parameters":
      return ok(%*{"epoch_size_sec": 10, "max_epoch_gap": 3})
    of "generate_proof":
      inc generated
      if failure:
        return ok(%*{"success": false, "error": "budget_exhausted"})
      try:
        generatedTimestamp = uint64(parseUInt(args[3].getStr()))
      except ValueError:
        check false
        return err("Invalid timestamp")
      let epochBytes = toBytesLE(generatedTimestamp div config.epochSeconds)
      for i in 0 ..< 8:
        returnedEpoch[i] = epochBytes[i]
      return ok(
        %*{
          "success": true,
          "value": {
            "proof": "00".repeat(128),
            "root": "01".repeat(32),
            "epoch": returnedEpoch.toHex(),
            "share_x": "02".repeat(32),
            "share_y": "03".repeat(32),
            "nullifier": "04".repeat(32),
          },
        }
      )
    of "validate_proof":
      inc verified
      check args[2].getStr() == "010203"
      check args[4].getStr().contains("share_x")
      return ok(
        %*{
          "success": true,
          "value": {"verdict": verdict, "external_nullifier": "05".repeat(32)},
        }
      )
    else:
      return err("Unexpected method: " & methodName)
  let sp = ModuleRlnProtection.new(config, call).tryGet()
  check (await sp.generateProofAsync(@[1.byte, 2, 3])).isErr
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      check topic == config.metadataTopic
      let decoded = decodeMetadata(payload).tryGet()
      check decoded.malformed == 0
      check decoded.entries.len == 1
      inc published
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  check not sp.precomputeCoverProofs()
  check sp.isProofTokenValid(@[])
  let pending = sp.generateProofAsync(@[1.byte, 2, 3])
  check not pending.finished
  let proof = (await pending).tryGet()
  check proof.proof.len == 301
  check proof.token.len == 0
  check sp.isProofTokenValid(proof.token)
  let base: SpamProtection = sp
  let selectedEpoch = 42'u64
  let explicitProof =
    (await base.generateProofAsync(@[1.byte, 2, 3], selectedEpoch)).tryGet()
  check explicitProof.token.len == 0
  check generatedTimestamp == selectedEpoch * config.epochSeconds
  check (await base.generateProofAsync(@[], high(uint64))).isErr
  check generated == 2

  verdict = "invalid"
  check not (await sp.verifyProofAsync(proof.proof, @[1.byte, 2, 3])).tryGet()
  check published == 0

  let decoded = RateLimitProof.decode(proof.proof).tryGet()
  var frame = ProofMetadataBroadcast(
    nullifier: decoded.nullifier,
    shareX: decoded.shareX,
    shareY: decoded.shareY,
    epoch: decoded.epoch,
  )
  inc frame.shareX[0]
  check sp.handleProofMetadata(MessagingMetadata(entries: @[frame]).toBytes()).isOk
  verdict = "valid"
  check not (await sp.verifyProofAsync(proof.proof, @[1.byte, 2, 3])).tryGet()
  check published == 0

  var accepted = decoded
  inc accepted.nullifier[0]
  check (await sp.verifyProofAsync(accepted.toBytes(), @[1.byte, 2, 3])).tryGet()
  check published == 0
  check not (await sp.verifyProofAsync(accepted.toBytes(), @[1.byte, 2, 3])).tryGet()
  check not (await sp.verifyProofAsync(@[0.byte], @[1.byte, 2, 3])).tryGet()
  check verified == 4
  failure = true
  check (await sp.generateProofAsync(@[1.byte])).isErr
  check generated == 3

proc checkTransport() {.async.} =
  var id: int64
  let requests = RlnRequests.new(
    proc(requestId: int64, methodName, args: string) {.gcsafe, raises: [].} =
      id = requestId
  )
  let first = requests.request("validate_proof", newJArray())
  check not first.finished
  check requests.respond(id, "{\"verdict\":\"valid\"}").isOk
  check requests.respond(id, "{}").isErr
  check (await first).isOk
  check requests.respond(id, "{}").isErr
  let cancelled = requests.request("generate_proof", newJArray())
  await cancelled.cancelAndWait()
  check requests.respond(id, "{}").isErr
  let stopped = requests.request("generate_proof", newJArray())
  requests.cancel()
  check (await stopped).isErr

proc epochField(n: uint64): Epoch =
  let raw = toBytesLE(n)
  for i in 0 ..< raw.len:
    result[i] = raw[i]

proc moduleConfig(): ModuleRlnConfig =
  ModuleRlnConfig(
    registryId: "registry",
    rlnIdentifierHex: "cd".repeat(32),
    epochSeconds: 10,
    maxEpochGap: 3,
    metadataTopic: "metadata",
  )

type Hold = ref object
  on: bool

proc registryCall(
    hold: Hold
): proc(methodName: string, args: JsonNode): Future[Result[JsonNode, string]] {.
  async: (raises: [CancelledError])
.} =
  result = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    if methodName == "get_registry_parameters":
      return ok(%*{"epoch_size_sec": 10, "max_epoch_gap": 3})
    if hold.on:
      await sleepAsync(chronos.milliseconds(5))
    return ok(%*{"verdict": "valid", "external_nullifier": "05".repeat(32)})

template waitUntil(cond: untyped) =
  for _ in 0 ..< 30:
    if cond:
      break
    await sleepAsync(chronos.milliseconds(50))
  check cond

proc checkImmediatePublish() {.async.} =
  check not moduleConfig().disableMetadataBatch
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  var config = moduleConfig()
  config.disableMetadataBatch = true
  let sp = ModuleRlnProtection.new(config, registryCall(Hold(on: false))).tryGet()
  sp.setNowUnix(testClock)
  var payloads: seq[seq[byte]]
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      payloads.add(payload)
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  for i in 0 ..< 2:
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i + 1)
    proof.epoch = epochField(epoch)
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
    waitUntil(payloads.len == i + 1)
    check ProofMetadataBroadcast.decode(payloads[i]).isErr
    let decoded = decodeMetadata(payloads[i]).tryGet()
    check decoded.malformed == 0
    check decoded.entries.len == 1
    check decoded.entries[0].nullifier[0] == byte(i + 1)
  testNow += 10
  await sleepAsync(chronos.milliseconds(250))
  check payloads.len == 2

proc checkEpochBatch() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let sp =
    ModuleRlnProtection.new(moduleConfig(), registryCall(Hold(on: false))).tryGet()
  sp.setNowUnix(testClock)
  var payloads: seq[seq[byte]]
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      payloads.add(payload)
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  for i in 0 ..< 3:
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i + 1)
    proof.epoch = epochField(epoch)
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
  check payloads.len == 0

  mix_rln_metadata_batch_entries.observe(0)
  let batchesBefore = mix_rln_metadata_batch_entries.valueByName(
    "mix_rln_metadata_batch_entries_count", []
  )
  let entriesBefore =
    mix_rln_metadata_batch_entries.valueByName("mix_rln_metadata_batch_entries_sum", [])
  testNow += 10
  waitUntil(payloads.len == 1)
  check payloads.len == 1
  let decoded = decodeMetadata(payloads[0]).tryGet()
  check decoded.malformed == 0
  check decoded.entries.len == 3
  check decoded.entries[0].nullifier[0] == 1
  check decoded.entries[2].nullifier[0] == 3
  when defined(metrics):
    check mix_rln_metadata_batch_entries.valueByName(
      "mix_rln_metadata_batch_entries_count", []
    ) == batchesBefore + 1
    check mix_rln_metadata_batch_entries.valueByName(
      "mix_rln_metadata_batch_entries_sum", []
    ) == entriesBefore + 3

  # The next epoch has nothing to send.
  testNow += 10
  await sleepAsync(chronos.milliseconds(250))
  check payloads.len == 1

proc checkBatchChunks() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let sp =
    ModuleRlnProtection.new(moduleConfig(), registryCall(Hold(on: false))).tryGet()
  sp.setNowUnix(testClock)
  var payloads: seq[seq[byte]]
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      payloads.add(payload)
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  let total = MaxMetadataBatchEntries + 1
  for i in 0 ..< total:
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i)
    proof.nullifier[1] = byte(i shr 8)
    proof.epoch = epochField(epoch)
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
  check payloads.len == 1
  check decodeMetadata(payloads[0]).tryGet().entries.len == MaxMetadataBatchEntries
  testNow += 10
  waitUntil(payloads.len == 2)
  check decodeMetadata(payloads[1]).tryGet().entries.len == 1

proc checkTunedBatchSize() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  var config = moduleConfig()
  check config.maxMetadataBatchEntries == uint64(MaxMetadataBatchEntries)
  var zero = config
  zero.maxMetadataBatchEntries = 0
  check ModuleRlnProtection.new(zero, registryCall(Hold(on: false))).isErr
  config.maxMetadataBatchEntries = 2
  let sp = ModuleRlnProtection.new(config, registryCall(Hold(on: false))).tryGet()
  check sp.config.maxMetadataBatchEntries == 2
  sp.setNowUnix(testClock)
  var payloads: seq[seq[byte]]
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      payloads.add(payload)
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  for i in 0 ..< 3:
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i + 1)
    proof.epoch = epochField(epoch)
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
  check payloads.len == 1
  check decodeMetadata(payloads[0]).tryGet().entries.len == 2
  testNow += 10
  waitUntil(payloads.len == 2)
  check decodeMetadata(payloads[1]).tryGet().entries.len == 1

proc checkPublishFailure() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let hold = Hold(on: false)
  let sp = ModuleRlnProtection.new(moduleConfig(), registryCall(hold)).tryGet()
  sp.setNowUnix(testClock)
  var calls = 0
  var mode = "error"
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      inc calls
      await sleepAsync(chronos.milliseconds(1))
      if mode == "error":
        return err("publisher unavailable")
      raise newException(IOError, "publisher exception")
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  mix_rln_metadata_publication_failures.inc(0, labelValues = ["publish"])
  let failuresBefore = mix_rln_metadata_publication_failures.value(["publish"])
  for i, failureMode in ["error", "exception"]:
    mode = failureMode
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i + 1)
    proof.epoch = epochField(epoch + uint64(i))
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
    testNow += 10
    waitUntil(calls == i + 1)
    await sleepAsync(chronos.milliseconds(50))
  when defined(metrics):
    check mix_rln_metadata_publication_failures.value(["publish"]) == failuresBefore + 2

proc checkStopTimeout() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  var config = moduleConfig()
  config.publishStopTimeoutMs = 50
  let sp = ModuleRlnProtection.new(config, registryCall(Hold(on: false))).tryGet()
  sp.setNowUnix(testClock)
  var cancelled = false
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      try:
        await sleepAsync(chronos.seconds(30))
      except CancelledError:
        cancelled = true
        return err("cancelled")
      return ok()
  )
  check (await sp.start()).isOk
  var proof: RateLimitProof
  proof.nullifier[0] = 1
  proof.epoch = epochField(epoch)
  check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
  mix_rln_metadata_publication_failures.inc(0, labelValues = ["cancelled"])
  let before = mix_rln_metadata_publication_failures.value(["cancelled"])
  let started = Moment.now()
  await sp.stop()
  check Moment.now() - started < chronos.seconds(1)
  check cancelled
  when defined(metrics):
    check mix_rln_metadata_publication_failures.value(["cancelled"]) == before + 1
  await sp.stop()

proc checkStopFlushes() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let hold = Hold(on: false)
  let sp = ModuleRlnProtection.new(moduleConfig(), registryCall(hold)).tryGet()
  sp.setNowUnix(testClock)
  var payloads: seq[seq[byte]]
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      payloads.add(payload)
      return ok()
  )
  check (await sp.start()).isOk
  for i in 0 ..< 2:
    var proof: RateLimitProof
    proof.nullifier[0] = byte(i + 1)
    proof.epoch = epochField(epoch)
    check (await sp.verifyProofAsync(proof.toBytes(), @[])).tryGet()
  check payloads.len == 0
  await sp.stop()
  check payloads.len == 1
  check decodeMetadata(payloads[0]).tryGet().entries.len == 2

  check (await sp.start()).isOk
  defer:
    await sp.stop()
  hold.on = true
  var lateProof: RateLimitProof
  lateProof.nullifier[0] = 99
  lateProof.epoch = epochField(epoch)
  let late = sp.verifyProofAsync(lateProof.toBytes(), @[])
  await sp.stop()
  check (await late).isErr
  check payloads.len == 1

proc checkBatchSpam() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let call = registryCall(Hold(on: false))
  let config = moduleConfig()
  let a = ModuleRlnProtection.new(config, call).tryGet()
  let b = ModuleRlnProtection.new(config, call).tryGet()
  a.setNowUnix(testClock)
  b.setNowUnix(testClock)
  var aPayloads, bPayloads: seq[seq[byte]]
  a.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      aPayloads.add(payload)
      return ok()
  )
  b.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      bPayloads.add(payload)
      return ok()
  )
  check (await a.start()).isOk
  check (await b.start()).isOk
  defer:
    await a.stop()
    await b.stop()

  var proofA, proofB: RateLimitProof
  proofA.epoch = epochField(epoch)
  proofB.epoch = proofA.epoch
  proofA.nullifier[0] = 7
  proofB.nullifier[0] = 7
  proofA.shareX[0] = 1
  proofB.shareX[0] = 2
  check (await a.verifyProofAsync(proofA.toBytes(), @[])).tryGet()
  check (await b.verifyProofAsync(proofB.toBytes(), @[])).tryGet()
  check aPayloads.len == 0
  check bPayloads.len == 0

  testNow += 10
  waitUntil(aPayloads.len == 1)
  waitUntil(bPayloads.len == 1)
  check aPayloads.len == 1
  check bPayloads.len == 1
  check decodeMetadata(aPayloads[0]).tryGet().entries[0].shareX[0] == 1
  check decodeMetadata(bPayloads[0]).tryGet().entries[0].shareX[0] == 2

  let conflictsBefore = mix_rln_metadata_conflicts.value()
  check b.handleProofMetadata(aPayloads[0]).isOk
  check a.handleProofMetadata(bPayloads[0]).isOk
  when defined(metrics):
    check mix_rln_metadata_conflicts.value() == conflictsBefore + 2

proc checkBatchSkips() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let sp =
    ModuleRlnProtection.new(moduleConfig(), registryCall(Hold(on: false))).tryGet()
  sp.setNowUnix(testClock)
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()

  var fresh, stale: ProofMetadataBroadcast
  fresh.nullifier[0] = 11
  fresh.epoch = epochField(epoch)
  fresh.shareX[0] = 1
  stale.nullifier[0] = 12
  stale.epoch = epochField(epoch + 100)
  stale.shareX[0] = 1
  let buf = Protobuf.encode(
    RawBatchPB(entries: @[fresh.toBytes(), @[byte 1, 2, 3], stale.toBytes()])
  )

  mix_rln_metadata_entries_skipped.inc(0, labelValues = ["malformed"])
  mix_rln_metadata_entries_skipped.inc(0, labelValues = ["epoch_gap"])
  let malformedBefore = mix_rln_metadata_entries_skipped.value(["malformed"])
  let gapBefore = mix_rln_metadata_entries_skipped.value(["epoch_gap"])
  check sp.handleProofMetadata(buf).isOk
  when defined(metrics):
    check mix_rln_metadata_entries_skipped.value(["malformed"]) == malformedBefore + 1
    check mix_rln_metadata_entries_skipped.value(["epoch_gap"]) == gapBefore + 1

  var conflict, unseen: RateLimitProof
  conflict.nullifier[0] = 11
  conflict.epoch = fresh.epoch
  conflict.shareX[0] = 9
  unseen.nullifier[0] = 12
  unseen.epoch = stale.epoch
  unseen.shareX[0] = 9
  check not (await sp.verifyProofAsync(conflict.toBytes(), @[])).tryGet()
  check (await sp.verifyProofAsync(unseen.toBytes(), @[])).tryGet()

type FakeMembership = ref object
  reply: JsonNode
  reads: int

proc membershipCall(
    m: FakeMembership
): proc(methodName: string, args: JsonNode): Future[Result[JsonNode, string]] {.
  async: (raises: [CancelledError])
.} =
  result = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    case methodName
    of "get_registry_parameters":
      return ok(%*{"epoch_size_sec": 10, "max_epoch_gap": 3})
    of "get_membership_state":
      inc m.reads
      if m.reply.isNil:
        return err("no answer")
      return ok(m.reply)
    else:
      return err("unexpected call: " & methodName)

proc checkMembership() {.async.} =
  testNow = 1_700_000_000
  var config = moduleConfig()
  config.membershipPollMs = 20
  let fake = FakeMembership(reply: %*{"state": "pending"})
  let sp = ModuleRlnProtection.new(config, membershipCall(fake)).tryGet()
  sp.setNowUnix(testClock)
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      return ok()
  )
  check sp.membership().state == MixMembershipState.Awaiting
  check parseMembership(%*{"state": "failed"}).tryGet().state ==
    MixMembershipState.Unusable

  var seen: seq[MixMembership]
  var epochs: seq[uint64]
  sp.registerOnMembershipChange(
    proc(m: MixMembership) {.gcsafe, raises: [].} =
      seen.add(m)
  )
  sp.registerOnEpochChange(
    proc(epoch: uint64) {.gcsafe, raises: [].} =
      epochs.add(epoch)
  )

  fake.reply = %*{"state": "active", "rate_limit": 20}
  check (await sp.start()).isOk
  # Read before the first epoch is announced.
  check:
    seen == @[MixMembership(state: MixMembershipState.Ready, rateLimit: 20)]
    epochs.len == 1

  # An unanswered read keeps the last membership.
  fake.reply = nil
  let reads = fake.reads
  waitUntil(fake.reads > reads)
  check sp.membership().state == MixMembershipState.Ready

  fake.reply = %*{"state": "grace_period", "rate_limit": 50}
  waitUntil(sp.membership().rateLimit == 50)
  fake.reply = %*{"state": "slashed"}
  waitUntil(sp.membership().state == MixMembershipState.Unusable)
  fake.reply = %*{"state": "something_new"}
  let before = fake.reads
  waitUntil(fake.reads > before)
  # A usable membership without a rate cannot prove: it is not taken.
  fake.reply = %*{"state": "active"}
  let unrated = fake.reads
  waitUntil(fake.reads > unrated)
  check:
    sp.membership().state == MixMembershipState.Unusable
    seen.len == 3

  fake.reply = %*{"state": "active", "rate_limit": 20}
  waitUntil(sp.membership().state == MixMembershipState.Ready)
  await sp.stop()
  check sp.membership().state == MixMembershipState.Awaiting

proc checkMembershipStopDuringStart() {.async.} =
  ## A stop while the first membership read is outstanding ends the start.
  let fake = FakeMembership(reply: %*{"state": "active", "rate_limit": 20})
  var gate = newFuture[void]()
  let slow = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    if methodName == "get_membership_state":
      try:
        await gate
      except CatchableError:
        discard
    return await membershipCall(fake)(methodName, args)
  let sp = ModuleRlnProtection.new(moduleConfig(), slow).tryGet()
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      return ok()
  )
  let starting = sp.start()
  await sleepAsync(chronos.milliseconds(10))
  await sp.stop()
  gate.complete()
  check:
    (await starting).isErr
    sp.membership().state == MixMembershipState.Awaiting

proc checkParameters() {.async.} =
  let config = ModuleRlnConfig(
    registryId: "registry",
    rlnIdentifierHex: "cd".repeat(32),
    epochSeconds: 10,
    maxEpochGap: 3,
    metadataTopic: "metadata",
  )
  var calls = 0
  let countedCall = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    inc calls
    return ok(%*{"epoch_size_sec": 10, "max_epoch_gap": 3})
  let noPublisher = ModuleRlnProtection.new(config, countedCall).tryGet()
  check (await noPublisher.start()).isErr
  check calls == 0

  for params in [
    %*{"epoch_size_sec": 11, "max_epoch_gap": 3},
    %*{"epoch_size_sec": 10},
    %*{"epoch_size_sec": 10, "max_epoch_gap": 2},
    %*{"epoch_size_sec": 10, "max_epoch_gap": "3"},
    %*{"epoch_size_sec": 10, "max_epoch_gap": -1},
  ]:
    let reply = params
    let call = proc(
        methodName: string, args: JsonNode
    ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
      return ok(reply)
    let sp = ModuleRlnProtection.new(config, call).tryGet()
    sp.setPublishCallback(
      proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
        return ok()
    )
    check (await sp.start()).isErr
    check (await sp.generateProofAsync(@[])).isErr
    await sp.stop()

proc checkSaturation() {.async.} =
  let requests = RlnRequests.new(
    proc(id: int64, methodName, args: string) {.gcsafe, raises: [].} =
      discard
  )
  let before = mix_rln_module_request_limit_rejections.value()
  var validations, generations: seq[Future[Result[JsonNode, string]]]
  for i in 0 ..< 32:
    validations.add(requests.request("validate_proof", newJArray()))
  check (await requests.request("validate_proof", newJArray())).isErr
  for i in 0 ..< 32:
    generations.add(requests.request("generate_proof", newJArray()))
  check (await requests.request("generate_proof", newJArray())).isErr
  when defined(metrics):
    check mix_rln_module_request_limit_rejections.value() == before + 2
  check requests.respond(1, "{}").isOk
  check (await validations[0]).isOk
  let next = requests.request("validate_proof", newJArray())
  check not next.finished
  check requests.respond(33, "{}").isOk
  check (await generations[0]).isOk
  let nextGeneration = requests.request("generate_proof", newJArray())
  check not nextGeneration.finished
  requests.cancel()
  for i in 1 ..< validations.len:
    check (await validations[i]).isErr
  for i in 1 ..< generations.len:
    check (await generations[i]).isErr
  check (await next).isErr
  check (await nextGeneration).isErr

proc checkLatency() {.async.} =
  let config = ModuleRlnConfig(
    registryId: "registry",
    rlnIdentifierHex: "cd".repeat(32),
    epochSeconds: 10,
    maxEpochGap: 3,
    metadataTopic: "metadata",
  )
  var mode = "success"
  let call = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    await sleepAsync(chronos.milliseconds(5))
    if mode == "error":
      return err("backend unavailable")
    if mode == "envelope":
      return ok(%*{"success": false, "error": "quota"})
    return ok(%*{"verdict": "valid"})
  let sp = ModuleRlnProtection.new(config, call).tryGet()
  for operation in ["generate_proof", "validate_proof"]:
    for outcome in ["success", "error", "cancelled"]:
      mode = outcome
      mix_rln_module_proof_seconds.observe(0, labelValues = [operation, outcome])
      let before = mix_rln_module_proof_seconds.valueByName(
        "mix_rln_module_proof_seconds_count", [operation, outcome]
      )
      let pending = sp.scopedCall(operation)
      if outcome == "cancelled":
        await pending.cancelAndWait()
      else:
        discard await pending
      when defined(metrics):
        check mix_rln_module_proof_seconds.valueByName(
          "mix_rln_module_proof_seconds_count", [operation, outcome]
        ) == before + 1
    mode = "envelope"
    check (await sp.scopedCall(operation)).isErr

type ReleaseBackend = ref object
  nextId: int
  reservation: bool
  reservedEpochOffset: int
  refuse: bool
  hang: bool
  released: seq[JsonNode]

proc releaseCall(
    b: ReleaseBackend
): proc(methodName: string, args: JsonNode): Future[Result[JsonNode, string]] {.
  async: (raises: [CancelledError])
.} =
  result = proc(
      methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
    case methodName
    of "get_registry_parameters":
      return ok(%*{"epoch_size_sec": 10, "max_epoch_gap": 3})
    of "get_membership_state":
      return ok(%*{"state": "active", "rate_limit": 20})
    of "generate_proof":
      let epoch =
        try:
          parseBiggestUInt(args[3].getStr()) div 10
        except ValueError:
          return err("Invalid timestamp")
      var reply = %*{
        "proof": "00".repeat(128),
        "root": "01".repeat(32),
        "epoch": epochField(epoch).toHex(),
        "share_x": "02".repeat(32),
        "share_y": "03".repeat(32),
        "nullifier": "04".repeat(32),
      }
      if b.reservation:
        reply["reservation"] = %*{
          "registry_id": args[0].getStr(),
          "rln_identifier": args[1].getStr(),
          "membership_hash": "06".repeat(32),
          "epoch": int64(epoch) + b.reservedEpochOffset,
          "message_id": b.nextId,
        }
      inc b.nextId
      return ok(%*{"success": true, "value": reply})
    of "release_message_id":
      if b.hang:
        await sleepAsync(chronos.seconds(30))
      b.released.add(args)
      if b.refuse:
        return ok(%*{"success": false, "error": {"kind": "already_released"}})
      return ok(%*{"success": true, "value": {"released": true}})
    else:
      return err("Unexpected method: " & methodName)

proc releaseCount(outcome: string): float64 =
  mix_rln_module_message_id_releases.inc(0, labelValues = [outcome])
  mix_rln_module_message_id_releases.value([outcome])

proc checkReleases() {.async.} =
  testNow = 1_700_000_000
  let epoch = uint64(testNow) div 10
  let config = moduleConfig()
  let backend = ReleaseBackend(reservation: true)
  let sp = ModuleRlnProtection.new(config, releaseCall(backend)).tryGet()
  sp.setNowUnix(testClock)
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  check not sp.precomputeCoverProofs()

  discard (await sp.generateProofAsync(@[1.byte])).tryGet()
  # A reservation in the reply must not switch precompute on mid-run.
  check not sp.precomputeCoverProofs()
  let proof = (await sp.generateProofAsync(@[2.byte])).tryGet()
  check proof.token.len == 16
  check sp.isProofTokenValid(proof.token)
  let released = releaseCount("released")
  sp.reclaimProofToken(proof.token)
  waitUntil(backend.released.len == 1)
  let args = backend.released[0]
  check args.len == 4
  check args[0].getStr() == config.registryId
  check args[1].getStr() == config.rlnIdentifierHex
  check args[2].kind == JInt and uint64(args[2].getBiggestInt()) == epoch
  check args[3].kind == JInt and args[3].getBiggestInt() == 1
  waitUntil(releaseCount("released") == released + 1)

  backend.refuse = true
  let refused = releaseCount("refused")
  sp.reclaimProofToken(proof.token)
  waitUntil(releaseCount("refused") == refused + 1)
  backend.refuse = false

  sp.reclaimProofToken(@[])
  sp.reclaimProofToken(proof.token[0 ..< 8])
  check not sp.isProofTokenValid(proof.token[0 ..< 8])

  testNow += 10
  check not sp.isProofTokenValid(proof.token)
  let stale = releaseCount("stale_epoch")
  sp.reclaimProofToken(proof.token)
  check releaseCount("stale_epoch") == stale + 1
  await sleepAsync(chronos.milliseconds(20))
  check backend.released.len == 2

  backend.reservation = false
  check (await sp.generateProofAsync(@[3.byte])).tryGet().token.len == 0
  backend.reservation = true
  backend.reservedEpochOffset = 1
  check (await sp.generateProofAsync(@[3.byte])).tryGet().token.len == 0
  backend.reservedEpochOffset = 0

  backend.hang = true
  let pending = (await sp.generateProofAsync(@[4.byte])).tryGet()
  let cancelled = releaseCount("cancelled")
  sp.reclaimProofToken(pending.token)
  await sleepAsync(chronos.milliseconds(10))
  let stopping = Moment.now()
  await sp.stop()
  check Moment.now() - stopping < chronos.seconds(5)
  check releaseCount("cancelled") == cancelled + 1
  sp.reclaimProofToken(pending.token)
  check backend.released.len == 2

proc checkOlderBackend() {.async.} =
  testNow = 1_700_000_000
  let backend = ReleaseBackend(reservation: false)
  let sp = ModuleRlnProtection.new(moduleConfig(), releaseCall(backend)).tryGet()
  sp.setNowUnix(testClock)
  sp.setPublishCallback(
    proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
      return ok()
  )
  check (await sp.start()).isOk
  defer:
    await sp.stop()
  for i in 0 ..< 2:
    check (await sp.generateProofAsync(@[byte(i)])).tryGet().token.len == 0
  check backend.released.len == 0

proc checkPrecomputeOptIn() {.async.} =
  ## Fixed by config, whatever the backend replies, so Mix sees the same
  ## answer when it builds a cover packet and when it sends it.
  testNow = 1_700_000_000
  for reservation in [false, true]:
    var config = moduleConfig()
    config.precomputeCoverProofs = true
    let backend = ReleaseBackend(reservation: reservation)
    let sp = ModuleRlnProtection.new(config, releaseCall(backend)).tryGet()
    sp.setNowUnix(testClock)
    sp.setPublishCallback(
      proc(topic: string, payload: seq[byte]): Future[Result[void, string]] {.async.} =
        return ok()
    )
    check sp.precomputeCoverProofs()
    check (await sp.start()).isOk
    check sp.precomputeCoverProofs()
    let token = (await sp.generateProofAsync(@[1.byte])).tryGet().token
    check token.len == (if reservation: 16 else: 0)
    check sp.precomputeCoverProofs()
    await sp.stop()
    check sp.precomputeCoverProofs()

suite "Shared RLN module adapter":
  test "reclaimed tokens release their message id in the current epoch only":
    waitFor checkReleases()
  test "a backend without reservations gives no token":
    waitFor checkOlderBackend()
  test "cover precompute is a fixed opt-in, independent of reservations":
    waitFor checkPrecomputeOptIn()
  test "metadata batch roundtrip rejects a bare entry":
    var entry: ProofMetadataBroadcast
    entry.nullifier[0] = 1
    entry.shareX[0] = 2
    entry.shareY[0] = 3
    entry.externalNullifier[0] = 4
    entry.epoch[0] = 5
    var second = entry
    second.nullifier[0] = 8
    let batch = MessagingMetadata(entries: @[entry, second])
    check ProofMetadataBroadcast.decode(batch.toBytes()).isErr
    let decoded = decodeMetadata(batch.toBytes()).tryGet()
    check decoded.malformed == 0
    check decoded.entries.len == 2
    check decoded.entries[0].nullifier == entry.nullifier
    check decoded.entries[1].shareX == second.shareX
    check decodeMetadata(entry.toBytes()).isErr
    let one = decodeMetadata(MessagingMetadata(entries: @[entry]).toBytes()).tryGet()
    check one.malformed == 0
    check one.entries.len == 1
    check one.entries[0].nullifier == entry.nullifier
    check decodeMetadata(@[1.byte, 2, 3]).isErr
    let broken = Protobuf.encode(RawBatchPB(entries: @[@[1.byte]], extra: @[@[2.byte]]))
    check decodeMetadata(broken).isErr
    let junk = Protobuf.encode(RawBatchPB(entries: @[@[1.byte, 2, 3], newSeq[byte]()]))
    check decodeMetadata(junk).isErr

  test "one epoch of proofs publishes one batch after the epoch ends":
    waitFor checkEpochBatch()
  test "a batch over 500 entries is published as successive messages":
    waitFor checkBatchChunks()
  test "a tuned batch publishes when full, and the remainder waits for the epoch":
    waitFor checkTunedBatchSize()
  test "conflicts counter exports a single _total suffix":
    when defined(metrics):
      let rendered = $mix_rln_metadata_conflicts
      check "# TYPE mix_rln_metadata_conflicts counter\n" in rendered
      check "total_total" notin rendered
  test "disableMetadataBatch publishes each proof immediately":
    waitFor checkImmediatePublish()
  test "a failed batch publish is counted and dropped":
    waitFor checkPublishFailure()
  test "stop flushes the open batch and does not publish a late verify":
    waitFor checkStopFlushes()
  test "stop cancels an in-flight publish after the timeout":
    waitFor checkStopTimeout()
  test "both nodes flag a nullifier carried in the other node's batch":
    waitFor checkBatchSpam()
  test "a bad batch entry is skipped and the rest is applied":
    waitFor checkBatchSkips()
  test "the membership is read at start, polled and reported on change":
    waitFor checkMembership()
  test "a stop during the first membership read ends the start":
    waitFor checkMembershipStopDuringStart()
  test "startup rejects missing and mismatched epoch parameters":
    waitFor checkParameters()
  test "request saturation is counted and capacity is recovered":
    waitFor checkSaturation()
  test "proof call latency records successes, errors, and cancellation":
    waitFor checkLatency()
  test "asynchronous scoped proofs, quota failure and coordination":
    waitFor checkAdapter()
  test "transport rejects duplicate and late replies, and cancels pending work":
    waitFor checkTransport()
  test "reply envelopes fail closed":
    check parseModuleReply(nil).isErr
    check parseModuleReply(%*{"success": true}).isErr
    check parseModuleReply(%*{"success": false, "error": "not_ready"}).isErr
    check parseModuleReply(%*{"success": true, "value": false}).isErr
    check parseModuleReply(%"not json").isErr
    check parseModuleReply(%*{"error": {"class": "permanent"}}).isErr
    check parseModuleReply(%($(%*{"success": true, "value": {"verdict": "valid"}}))).isOk
