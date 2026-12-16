# SPDX-License-Identifier: Apache-2.0 OR MIT

## Mix wire adapter for the shared RLN Module API. The backend owns credentials,
## membership, allocation and proof verification; this adapter owns coordination.

{.push raises: [].}

import std/[json, times, tables]
import chronos, chronicles, results, metrics
import stew/endians2
from stew/byteutils import hexToSeqByte
import libp2p_mix/spam_protection
import ./[types, constants, codec, nullifier_log]

export spam_protection

declarePublicCounter mix_rln_metadata_publication_failures,
  "Metadata batch publishes that failed", labels = ["reason"]
declarePublicHistogram mix_rln_metadata_batch_entries,
  "Entries in a published coordination batch",
  buckets = [1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 200.0, 500.0]
declarePublicCounter mix_rln_metadata_entries_skipped,
  "Coordination entries not applied", labels = ["reason"]
declarePublicCounter mix_rln_metadata_conflicts,
  "Received entries whose nullifier was already logged with different shares"
declarePublicHistogram mix_rln_module_proof_seconds,
  "Module proof call latency including transport and backend queueing",
  labels = ["operation", "outcome"],
  buckets = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 80.0]
declarePublicCounter mix_rln_module_message_id_releases,
  "Reclaimed proof tokens handed back to the RLN module", labels = ["outcome"]

const MaxMetadataBatchEntries* = 500
  ## One entry is about 173 bytes. 500 stays under Waku's 150 KiB message limit.

const ReleaseTokenSize = 16
  ## Proof token when releases are on: epoch then message_id, both u64 LE.

type
  RlnModuleCall* = proc(
    methodName: string, args: JsonNode
  ): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).}

  ModuleRlnConfig* = object
    registryId*: string
    rlnIdentifierHex*: string
    epochSeconds*: uint64
    maxEpochGap*: uint64
    metadataTopic*: string
    disableMetadataBatch*: bool
      ## False, the zero value, publishes one batch per epoch. True publishes
      ## each verified proof immediately as a one-entry MessagingMetadata.
    maxMetadataBatchEntries*: uint64 = uint64(MaxMetadataBatchEntries)
      ## Entries in one coordination message. The open batch also publishes
      ## when the Mix epoch changes, whichever comes first.
    publishStopTimeoutMs*: uint64
      ## How long stop waits for in-flight metadata publishes. Zero uses
      ## DefaultPublishStopTimeoutMs.
    membershipPollMs*: uint64
      ## How often the membership is read again. Zero uses DefaultMembershipPollMs.
    releaseMessageIds*: bool
      ## True when the host routes `release_message_id` to rln_module 0.20.3 or
      ## later. Mix then hands back the message ids of packets that never left
      ## this node, and cover proofs are made ahead of their send. False, the
      ## zero value, keeps every allocated id spent and proves cover at send.

  ModuleRlnProtection* = ref object of SpamProtection
    config*: ModuleRlnConfig
    call: RlnModuleCall
    publish: PublishCallback
    metadataLog: NullifierLog
    epochLoop: Future[void]
    membershipLoop: Future[void]
    generation: uint64 ## Bumped by stop, so a read that outlives it is dropped.
    running: bool
    nowUnix: proc(): int64 {.gcsafe, raises: [].}
    metadataBatch: seq[ProofMetadataBroadcast]
    inFlight: Table[uint64, Future[void]]
    nextPublishId: uint64
    releases: Table[uint64, Future[void]]
    nextReleaseId: uint64
    missingReservationWarned: bool
    stopTimedOut: bool
    lastMembershipWarning: string
      ## Deduplicates repeated unusable membership warnings until a valid reply arrives.

proc decodeField[N: static int](
    obj: JsonNode, key: string
): Result[array[N, byte], string] =
  if obj.isNil or obj.kind != JObject or not obj.hasKey(key) or
      obj.getOrDefault(key).kind != JString:
    return err("Missing RLN field: " & key)
  try:
    let bytes = hexToSeqByte(obj.getOrDefault(key).getStr())
    if bytes.len != N:
      return err("Invalid RLN field size: " & key)
    var field: array[N, byte]
    for i in 0 ..< N:
      field[i] = bytes[i]
    return ok(field)
  except ValueError:
    return err("Invalid RLN field hex: " & key)

proc parseModuleReply*(reply: JsonNode): Result[JsonNode, string] =
  ## Both RLN method families, including the SDK's JSON-string envelope.
  var value = reply
  try:
    for i in 0 ..< 3:
      if value.isNil or value.kind != JString:
        break
      value = parseJson(value.getStr())
    if value.isNil or value.kind != JObject:
      return err("RLN response must be an object")
    if value.hasKey("success"):
      if value["success"].kind != JBool or not value["success"].getBool():
        return err("RLN request failed: " & $value.getOrDefault("error"))
      value = value.getOrDefault("value")
      if not value.isNil and value.kind == JString:
        value = parseJson(value.getStr())
    if value.isNil or value.kind != JObject:
      return err("RLN response value must be an object")
    if value.hasKey("error"):
      return err("RLN request failed: " & $value["error"])
    return ok(value)
  except JsonParsingError, ValueError, KeyError, IOError, OSError:
    return err("Malformed RLN response")

proc scopedCall*(
    sp: ModuleRlnProtection, methodName: string, tail: JsonNode = newJArray()
): Future[Result[JsonNode, string]] {.async: (raises: [CancelledError]).} =
  var args = %*[sp.config.registryId, sp.config.rlnIdentifierHex]
  for item in tail:
    args.add(item)
  let started = Moment.now()
  var outcome = "cancelled"
  defer:
    if methodName in ["generate_proof", "validate_proof"]:
      mix_rln_module_proof_seconds.observe(
        float((Moment.now() - started).nanoseconds) / 1e9,
        labelValues = [methodName, outcome],
      )
  let reply = await sp.call(methodName, args)
  outcome = "error"
  if reply.isErr:
    return err(reply.error)
  let parsed = parseModuleReply(reply.get())
  if parsed.isOk:
    outcome = "success"
  return parsed

proc unixNow(): int64 {.gcsafe, raises: [].} =
  times.getTime().toUnix()

const DefaultPublishStopTimeoutMs* = 2_000'u64
const DefaultMembershipPollMs* = 30_000'u64

proc new*(
    T: type ModuleRlnProtection, config: ModuleRlnConfig, call: RlnModuleCall
): Result[T, string] =
  if config.registryId.len == 0 or call.isNil:
    return err("RLN module scope and transport are required")
  discard ?decodeField[32](%*{"id": config.rlnIdentifierHex}, "id")
  if config.epochSeconds == 0 or config.epochSeconds > uint64(high(int64)) or
      config.maxEpochGap >= uint64(high(int64)):
    return err("Invalid RLN epoch parameters")
  if config.metadataTopic.len == 0:
    return err("RLN coordination topic is required")
  if config.membershipPollMs > uint64(high(int64)):
    return err("Invalid RLN membership poll interval")
  if config.maxMetadataBatchEntries == 0 or
      config.maxMetadataBatchEntries > uint64(high(int)):
    return err("Invalid RLN metadata batch size")
  var stored = config
  if stored.publishStopTimeoutMs == 0:
    stored.publishStopTimeoutMs = DefaultPublishStopTimeoutMs
  if stored.membershipPollMs == 0:
    stored.membershipPollMs = DefaultMembershipPollMs
  let sp = T(
    config: stored,
    call: call,
    proofSize: RateLimitProofByteSize,
    epochDuration: chronos.seconds(int64(stored.epochSeconds)),
    metadataLog: newNullifierLog(),
    nowUnix: unixNow,
  )
  return ok(sp)

proc setPublishCallback*(sp: ModuleRlnProtection, publish: PublishCallback) =
  sp.publish = publish

proc setNowUnix*(sp: ModuleRlnProtection, clock: proc(): int64 {.gcsafe, raises: [].}) =
  ## Tests advance the epoch without sleeping. Hosts keep the wall clock.
  sp.nowUnix = clock

proc epochNow(sp: ModuleRlnProtection): uint64 =
  uint64(sp.nowUnix()) div sp.config.epochSeconds

proc advanceEpoch(sp: ModuleRlnProtection, epoch: uint64) =
  var encoded: Epoch
  let epochBytes = toBytesLE(epoch)
  for i in 0 ..< epochBytes.len:
    encoded[i] = epochBytes[i]
  sp.metadataLog.prune(encoded, int(sp.config.maxEpochGap))
  sp.notifyEpochChange(epoch)

proc broadcastMetadata(sp: ModuleRlnProtection, data: seq[byte]) {.async: (raises: []).}

proc enqueuePublish(sp: ModuleRlnProtection, payload: seq[byte]) =
  ## Track the future without awaiting it, so cancelling the epoch loop does
  ## not cancel the publish. The future drops itself when it finishes.
  if sp.publish.isNil:
    return
  let id = sp.nextPublishId
  inc sp.nextPublishId
  let broadcast = sp.broadcastMetadata(payload)
  if broadcast.finished:
    return
  sp.inFlight[id] = broadcast
  broadcast.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      var done: Future[void]
      discard sp.inFlight.pop(id, done)
  )

proc metadataBatchLimit(sp: ModuleRlnProtection): int =
  int(sp.config.maxMetadataBatchEntries)

proc publishBatch(sp: ModuleRlnProtection) =
  ## Hand the open batch to the publish callback, in chunks that fit one frame.
  if sp.metadataBatch.len == 0 or sp.publish.isNil:
    return
  let limit = sp.metadataBatchLimit()
  if limit < 1:
    return
  var offset = 0
  while offset < sp.metadataBatch.len:
    let count = min(limit, sp.metadataBatch.len - offset)
    let payload =
      MessagingMetadata(entries: sp.metadataBatch[offset ..< offset + count]).toBytes()
    mix_rln_metadata_batch_entries.observe(float(count))
    sp.enqueuePublish(payload)
    offset += count
  sp.metadataBatch.setLen(0)

proc epochNotifications(sp: ModuleRlnProtection) {.async: (raises: [CancelledError]).} =
  var epoch = sp.epochNow()
  sp.advanceEpoch(epoch)
  while sp.running:
    await sleepAsync(chronos.milliseconds(100))
    let current = sp.epochNow()
    # Only forward: a clock stepped back must not announce a spent epoch again.
    if current > epoch:
      sp.publishBatch()
      epoch = current
      sp.advanceEpoch(epoch)

proc parseMembership*(reply: JsonNode): Result[MixMembership, string] =
  ## The membership in a `get_membership_state` reply.
  if reply.isNil or reply.kind != JObject:
    return err("Invalid membership reply")
  let state =
    case reply{"state"}.getStr("")
    of "active", "grace_period":
      MixMembershipState.Ready
    of "unknown", "pending":
      MixMembershipState.Awaiting
    of "failed", "expired", "erased_awaits_withdrawal", "erased", "slashed":
      MixMembershipState.Unusable
    else:
      return err("Unknown membership state: " & reply{"state"}.getStr(""))
  let rateLimit = reply{"rate_limit"}.getBiggestInt(0)
  # The module grants no proof at rate 0, so a usable membership must carry one.
  if state == MixMembershipState.Ready and rateLimit <= 0:
    return err("Usable membership without a positive rate_limit")
  return ok(MixMembership(state: state, rateLimit: uint64(max(rateLimit, 0))))

proc refreshMembership*(
    sp: ModuleRlnProtection, warnOnNoAnswer = false
) {.async: (raises: [CancelledError]).} =
  ## Reads the membership from the module. An unanswered read keeps the last
  ## known membership: a backend slow once says nothing about the membership.
  let generation = sp.generation
  let reply = (await sp.scopedCall("get_membership_state")).valueOr:
    if warnOnNoAnswer:
      warn "RLN backend did not answer the Mix membership check", error
    else:
      debug "Mix membership read got no answer", error
    return
  if generation != sp.generation:
    return
  let membership = parseMembership(reply).valueOr:
    if sp.lastMembershipWarning != error:
      sp.lastMembershipWarning = error
      warn "Mix membership read gave an unusable answer; keeping the last one", error
    return
  sp.lastMembershipWarning = ""
  sp.setMembership(membership)

proc membershipChecks(sp: ModuleRlnProtection) {.async: (raises: [CancelledError]).} =
  while sp.running:
    await sleepAsync(chronos.milliseconds(int64(sp.config.membershipPollMs)))
    await sp.refreshMembership()

proc start*(
    sp: ModuleRlnProtection
): Future[Result[void, string]] {.async: (raises: [CancelledError]).} =
  if sp.running:
    return ok()
  if sp.publish.isNil:
    return err("RLN coordination publisher is required")
  let params = (await sp.scopedCall("get_registry_parameters")).valueOr:
    return err(error)
  if params.getOrDefault("epoch_size_sec").getBiggestInt(0) !=
      int64(sp.config.epochSeconds):
    return err("RLN module epoch does not match the Mix profile")
  let gap = params.getOrDefault("max_epoch_gap")
  if gap.isNil or gap.kind != JInt or
      gap.getBiggestInt(-1) != int64(sp.config.maxEpochGap):
    return err("RLN module max_epoch_gap is missing or does not match the Mix profile")
  # Read before the first epoch, so cover for a usable membership starts in it.
  let generation = sp.generation
  await sp.refreshMembership(warnOnNoAnswer = true)
  if generation != sp.generation:
    return err("RLN module adapter was stopped while starting")
  sp.running = true
  sp.epochLoop = sp.epochNotifications()
  sp.membershipLoop = sp.membershipChecks()
  return ok()

proc stop*(sp: ModuleRlnProtection) {.async: (raises: []).} =
  sp.running = false
  inc sp.generation
  sp.lastMembershipWarning = ""
  # A stopped adapter proves nothing.
  sp.setMembership(MixMembership(state: MixMembershipState.Awaiting))
  if not sp.epochLoop.isNil:
    await sp.epochLoop.cancelAndWait()
  if not sp.membershipLoop.isNil:
    await sp.membershipLoop.cancelAndWait()
  # A release left unsent only keeps its id spent, as before releases existed.
  var releases = newSeqOfCap[Future[void]](sp.releases.len)
  for release in sp.releases.values:
    releases.add(release)
  sp.releases.clear()
  await cancelAndWait(releases)
  sp.publishBatch()
  var inflight = newSeqOfCap[Future[void]](sp.inFlight.len)
  for broadcast in sp.inFlight.values:
    inflight.add(broadcast)
  sp.inFlight.clear()
  let deadline = Moment.fromNow(milliseconds(int64(sp.config.publishStopTimeoutMs)))
  for broadcast in inflight:
    if broadcast.finished:
      continue
    let left = deadline - Moment.now()
    if left == ZeroDuration:
      break
    # race does not cancel the publish. The deadline has to win before stop
    # marks the rest as timed out, or a publisher error during the wait is
    # counted as a cancellation.
    let alarm = sleepAsync(left)
    var broadcastDone = false
    try:
      let winner = await race(FutureBase(broadcast), FutureBase(alarm))
      broadcastDone = winner == FutureBase(broadcast)
    except CancelledError:
      discard
    if not alarm.finished:
      await alarm.cancelAndWait()
    if not broadcastDone:
      break
  sp.stopTimedOut = true
  await cancelAndWait(inflight)
  sp.stopTimedOut = false

proc releaseToken(
    sp: ModuleRlnProtection, response: JsonNode, epoch: uint64
): seq[byte] =
  ## The `reservation` of a proof reply (rln_module 0.20.3) as a Mix proof
  ## token. Empty when releases are off or the reply has no usable reservation.
  if not sp.config.releaseMessageIds:
    return @[]
  let reservation = response{"reservation"}
  let reservedEpoch = reservation{"epoch"}
  let messageId = reservation{"message_id"}
  if reservedEpoch.isNil or reservedEpoch.kind != JInt or messageId.isNil or
      messageId.kind != JInt or reservedEpoch.getBiggestInt() < 0 or
      uint64(reservedEpoch.getBiggestInt()) != epoch or messageId.getBiggestInt() < 0:
    if not sp.missingReservationWarned:
      sp.missingReservationWarned = true
      warn "RLN module proof reply has no usable reservation; message ids stay spent"
    return @[]
  @(toBytesLE(epoch)) & @(toBytesLE(uint64(messageId.getBiggestInt())))

method generateProofAsync*(
    sp: ModuleRlnProtection, bindingData: seq[byte], epoch: uint64
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  if not sp.running:
    return err("RLN module adapter is not started")
  if epoch > high(uint64) div sp.config.epochSeconds:
    return err("RLN proof epoch is out of range")
  let timestamp = epoch * sp.config.epochSeconds
  let response = (
    await sp.scopedCall("generate_proof", %*[bindingData.toHex(), $timestamp])
  ).valueOr:
    return err(error)
  let proof = RateLimitProof(
    proof: ?decodeField[128](response, "proof"),
    merkleRoot: ?decodeField[32](response, "root"),
    epoch: ?decodeField[32](response, "epoch"),
    shareX: ?decodeField[32](response, "share_x"),
    shareY: ?decodeField[32](response, "share_y"),
    nullifier: ?decodeField[32](response, "nullifier"),
  )
  if uint64.fromBytesLE(proof.epoch.toOpenArray(0, 7)) != epoch:
    return err("RLN backend returned a proof for a different epoch")
  let encoded = proof.toBytes()
  discard RateLimitProof.decode(encoded).valueOr:
    return err("RLN backend returned a malformed proof: " & $error)
  # No token means the id stays spent: Mix then keeps the packet's slot too.
  return ok(ProofResult(proof: encoded, token: sp.releaseToken(response, epoch)))

method generateProofAsync*(
    sp: ModuleRlnProtection, bindingData: seq[byte]
): Future[Result[ProofResult, string]] {.async: (raises: [CancelledError]).} =
  return await sp.generateProofAsync(bindingData, sp.epochNow())

method precomputeCoverProofs*(sp: ModuleRlnProtection): bool {.gcsafe, raises: [].} =
  ## A discarded precomputed cover packet must give its id back.
  sp.config.releaseMessageIds

proc tokenEpoch(token: seq[byte]): uint64 =
  uint64.fromBytesLE(token.toOpenArray(0, 7))

method isProofTokenValid*(
    sp: ModuleRlnProtection, token: seq[byte]
): bool {.gcsafe, raises: [].} =
  token.len == 0 or (
    token.len == ReleaseTokenSize and token.tokenEpoch == sp.epochNow()
  )

proc releaseMessageId(
    sp: ModuleRlnProtection, epoch, messageId: uint64
) {.async: (raises: []).} =
  try:
    let released =
      await sp.scopedCall("release_message_id", %*[int64(epoch), int64(messageId)])
    if released.isOk:
      mix_rln_module_message_id_releases.inc(labelValues = ["released"])
    else:
      # The module refuses a release it cannot prove safe; the id stays spent.
      mix_rln_module_message_id_releases.inc(labelValues = ["refused"])
      debug "RLN module kept a message id spent",
        epoch, messageId, error = released.error
  except CancelledError:
    mix_rln_module_message_id_releases.inc(labelValues = ["cancelled"])

method reclaimProofToken*(
    sp: ModuleRlnProtection, token: seq[byte]
) {.gcsafe, raises: [].} =
  ## Mix calls this only for a packet that never left this node. The module
  ## checks the id again, so a release it refuses only keeps the id spent.
  if not sp.config.releaseMessageIds or not sp.running or token.len != ReleaseTokenSize:
    return
  let epoch = token.tokenEpoch
  if epoch != sp.epochNow():
    # The module releases only in the current epoch.
    mix_rln_module_message_id_releases.inc(labelValues = ["stale_epoch"])
    return
  let messageId = uint64.fromBytesLE(token.toOpenArray(8, 15))
  let id = sp.nextReleaseId
  inc sp.nextReleaseId
  let release = sp.releaseMessageId(epoch, messageId)
  if release.finished:
    return
  sp.releases[id] = release
  release.addCallback(
    proc(udata: pointer) {.gcsafe, raises: [].} =
      var done: Future[void]
      discard sp.releases.pop(id, done)
  )

proc broadcastMetadata(
    sp: ModuleRlnProtection, data: seq[byte]
) {.async: (raises: []).} =
  ## stop sets stopTimedOut before it cancels. The publisher has raises: [],
  ## so it catches CancelledError and returns a result instead of raising.
  try:
    let published = await sp.publish(sp.config.metadataTopic, data)
    if published.isErr:
      mix_rln_metadata_publication_failures.inc(
        labelValues = [if sp.stopTimedOut: "cancelled" else: "publish"]
      )
  except CancelledError:
    mix_rln_metadata_publication_failures.inc(labelValues = ["cancelled"])
  except CatchableError:
    mix_rln_metadata_publication_failures.inc(
      labelValues = [if sp.stopTimedOut: "cancelled" else: "publish"]
    )

method verifyProofAsync*(
    sp: ModuleRlnProtection, encodedProofData, bindingData: seq[byte]
): Future[Result[bool, string]] {.async: (raises: [CancelledError]).} =
  if not sp.running:
    return err("RLN module adapter is not started")
  let proof = RateLimitProof.decode(encodedProofData).valueOr:
    return ok(false)
  let epoch = uint64.fromBytesLE(proof.epoch.toOpenArray(0, 7))
  if epoch > high(uint64) div sp.config.epochSeconds:
    return ok(false)
  let wireProof = %*{
    "proof": proof.proof.toHex(),
    "root": proof.merkleRoot.toHex(),
    "epoch": proof.epoch.toHex(),
    "share_x": proof.shareX.toHex(),
    "share_y": proof.shareY.toHex(),
    "nullifier": proof.nullifier.toHex(),
  }
  let response = (
    await sp.scopedCall(
      "validate_proof",
      %*[bindingData.toHex(), $(epoch * sp.config.epochSeconds), $wireProof],
    )
  ).valueOr:
    return err(error)
  if not sp.running:
    return err("RLN module adapter stopped during verification")
  if response.getOrDefault("verdict").getStr() != "valid":
    return ok(false)
  let ext = ?decodeField[32](response, "external_nullifier")
  try:
    let seen = sp.metadataLog.checkAndInsert(
      ProofMetadata(
        nullifier: proof.nullifier,
        shareX: proof.shareX,
        shareY: proof.shareY,
        epoch: proof.epoch,
        externalNullifier: ext,
      )
    )
    if seen.isSpam or seen.isDuplicate:
      return ok(false)
  except KeyError:
    return err("RLN coordination cache failure")
  let entry = ProofMetadataBroadcast(
    nullifier: proof.nullifier,
    shareX: proof.shareX,
    shareY: proof.shareY,
    externalNullifier: ext,
    epoch: proof.epoch,
  )
  if sp.config.disableMetadataBatch:
    let payload = MessagingMetadata(entries: @[entry]).toBytes()
    mix_rln_metadata_batch_entries.observe(1.0)
    sp.enqueuePublish(payload)
  else:
    sp.metadataBatch.add(entry)
    if sp.metadataBatch.len >= sp.metadataBatchLimit():
      sp.publishBatch()
  return ok(true)

proc applyMetadataEntry(
    sp: ModuleRlnProtection, entry: ProofMetadataBroadcast
): Result[void, string] =
  let epoch = uint64.fromBytesLE(entry.epoch.toOpenArray(0, 7))
  let current = sp.epochNow()
  let gap =
    if current > epoch:
      current - epoch
    else:
      epoch - current
  if gap > sp.config.maxEpochGap:
    mix_rln_metadata_entries_skipped.inc(labelValues = ["epoch_gap"])
    return ok()
  try:
    let seen = sp.metadataLog.handleNetworkMetadata(entry)
    if seen.isSpam:
      mix_rln_metadata_conflicts.inc()
    return ok()
  except KeyError:
    return err("RLN coordination cache failure")

proc handleProofMetadata*(
    sp: ModuleRlnProtection, data: seq[byte]
): Result[void, string] =
  let decoded = decodeMetadata(data).valueOr:
    return err("Invalid RLN metadata: " & $error)
  for _ in 0 ..< decoded.malformed:
    mix_rln_metadata_entries_skipped.inc(labelValues = ["malformed"])
  for entry in decoded.entries:
    let applied = sp.applyMetadataEntry(entry)
    if applied.isErr:
      return applied
  ok()
