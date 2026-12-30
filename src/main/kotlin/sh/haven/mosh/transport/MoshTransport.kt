package sh.haven.mosh.transport

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import com.google.protobuf.ExtensionRegistryLite
import sh.haven.mosh.MoshLogger
import sh.haven.mosh.NoOpLogger
import sh.haven.mosh.crypto.MoshCrypto
import sh.haven.mosh.network.MoshConnection
import sh.haven.mosh.proto.Hostinput
import sh.haven.mosh.proto.Transportinstruction.Instruction as TransportInstruction
import java.io.Closeable

private const val TAG = "MoshTransport"

/**
 * Pure Kotlin mosh transport implementing the State Synchronization Protocol.
 *
 * Replaces the native mosh-client binary. Handles UDP communication,
 * AES-128-OCB encryption, SSP state tracking, and protobuf framing.
 *
 * Terminal output (VT100 sequences from the server) is delivered via
 * [onOutput] and fed directly to connectbot's termlib emulator.
 */
class MoshTransport(
    private val serverIp: String,
    private val port: Int,
    key: String,
    private val onOutput: (ByteArray, Int, Int) -> Unit,
    private val onDisconnect: ((cleanExit: Boolean) -> Unit)? = null,
    private val logger: MoshLogger = NoOpLogger,
    private val initialCols: Int = 80,
    private val initialRows: Int = 24,
    /**
     * Factory for the underlying UDP socket. Defaults to a plain
     * [java.net.DatagramSocket] via [sh.haven.mosh.network.AndroidUdpAdapter],
     * matching pre-#164 behaviour. Tunneled callers (Mosh-over-WireGuard
     * or Mosh-over-Tailscale per #164) pass a provider that yields a
     * tunneled adapter so packets traverse the tunnel rather than the
     * device's default route.
     */
    private val socketProvider: sh.haven.mosh.network.UdpSocketProvider =
        sh.haven.mosh.network.UdpSocketProvider { sh.haven.mosh.network.AndroidUdpAdapter() },
    /**
     * Out-of-band verdict on whether the server-side session still exists,
     * provided by the host app. The transport itself cannot tell a dead
     * network from a dead server — both look like receive silence — so it
     * never gives up on silence alone: it keeps retransmitting and
     * rebinding its socket for IP roaming, like upstream mosh (#92). Once
     * silence has persisted past [DEAD_SESSION_MS] with several rebinds
     * unanswered, the transport consults this callback; only a verified
     * `true` (e.g. the host SSH'd into the server and found the mosh-server
     * process gone) escalates to declaring the session dead. `false` means
     * the session provably still lives — keep waiting. `null` (the default,
     * when the host wires nothing) means unknown — keep waiting, so a
     * transport without a probe never kills a session on silence.
     */
    private val serverSessionDead: (() -> Boolean?)? = null,
) : Closeable {

    private val crypto = MoshCrypto(key)
    private val userStream = UserStream()
    private val extensionRegistry = ExtensionRegistryLite.newInstance().also {
        Hostinput.registerAllExtensions(it)
    }

    // Connection created on IO thread in start() to avoid main-thread network StrictMode
    @Volatile private var connection: MoshConnection? = null

    // SSP state tracking
    private val receiveState = ReceiveState()         // guards client-side state advancement (#73)
    @Volatile private var serverAckedOurNum: Long = 0 // server's ack of our state
    @Volatile private var lastAckSent: Long = 0       // last ack we sent to server
    // #421: set when a diff is skipped because the server is diffing from a
    // state we've already passed; cleared once sendState has put our actual
    // state back on the wire. Only our ack can correct the server's base.
    @Volatile private var ackResendWanted: Boolean = false
    @Volatile private var lastSendTimeMs: Long = 0

    /** Current state number from the server; updated only when a matching-base diff is applied. */
    private val remoteStateNum: Long
        get() = receiveState.num

    // Track whether we have genuinely new data vs just retransmitting
    @Volatile private var lastSentNewNum: Long = 0
    @Volatile private var retransmitCount: Int = 0

    // Diagnostic counters
    @Volatile private var packetsSent: Long = 0
    @Volatile private var packetsReceived: Long = 0
    @Volatile private var firstOutputReceived: Boolean = false

    // Network roaming / stall detection
    @Volatile private var lastReceiveTimeMs: Long = 0
    @Volatile private var lastRebindTimeMs: Long = 0

    /**
     * Socket rebinds attempted since the last packet arrived — reset by any
     * receive. Requiring several before [DEAD_SESSION_MS] can fire means a
     * session is only declared dead after repeated recovery attempts have all
     * gone unanswered, not merely because one rebind landed badly.
     */
    @Volatile private var rebindsSinceReceive: Int = 0

    /**
     * When the remote state last actually advanced, and how many diffs we have
     * rejected since. Together these separate "receiving but stuck" (#421) from
     * "idle": an idle session records no skips.
     */
    @Volatile private var lastProgressTimeMs: Long = 0
    @Volatile private var skipsSinceProgress: Int = 0
    @Volatile private var consecutiveSendErrors: Int = 0

    // Stall age surfaced to the UI when the server has gone silent.
    // null while the connection is healthy or before the first packet
    // arrives; otherwise the seconds since the last server packet. The
    // transport never gives up on silence alone (mosh semantics — the
    // session resumes whenever connectivity returns); it ends only on an
    // announced server shutdown or an explicit [close].
    private val _stallSeconds = MutableStateFlow<Int?>(null)
    val stallSeconds: StateFlow<Int?> = _stallSeconds.asStateFlow()

    // Conflated channel: wakes the send loop immediately when input arrives
    private val inputNotify = Channel<Unit>(Channel.CONFLATED)

    @Volatile private var closed = false
    private var receiveJob: Job? = null
    private var sendJob: Job? = null

    /**
     * hd9.3: which path ended the session. Recorded on the transport itself so
     * the host can name the cause in the death banner instead of guessing from
     * the tail of the log trace (INC-2026-11-15: the trace was EMPTY because
     * the transport had been recreated and died on its first socket call, and
     * the banner fell back to the meaningless "transport declared dead").
     *
     * [START_FAILURE] and [RECEIVE_EXCEPTION] are the two emergency paths that
     * used to kill a live session on a network outage. They are no longer
     * death paths at all (both now retry with backoff — silence never kills,
     * guarantee d21f2c2), but the names stay so an old journal entry or a
     * future re-introduction is still readable.
     */
    enum class DeathCause(val wire: String) {
        START_FAILURE("start-failure"),
        RECEIVE_EXCEPTION("receive-exception"),
        PROBE_DEAD("probe-dead"),
        SKIP_STORM("skip-storm"),
    }

    /** Set exactly once, at the moment a verified verdict ends the session. */
    @Volatile
    var deathCause: DeathCause? = null
        private set

    /**
     * Start the transport: opens UDP socket on IO thread, begins receive and send loops.
     */
    fun start(scope: CoroutineScope) {
        scope.launch(Dispatchers.IO) {
            if (closed) return@launch
            // hd9.3: creating the UDP socket used to be a DEATH path — one
            // failed DatagramSocket (no route, airplane mode, a WAN that died
            // while the process was restarted and the session was being
            // restored) called onDisconnect(false) immediately, before a single
            // log line existed. That is exactly the incident of 2026-11-15: a
            // banner saying "transport declared dead" over an EMPTY trace
            // (INC-2026-11-15 §4, path "a"). Creating a socket is not evidence
            // about the server, so it must never decide the session is over:
            // retry with backoff and let the session wait for the network,
            // like every other silence in this transport (guarantee d21f2c2).
            var attempt = 0
            while (!closed && connection == null) {
                try {
                    connection = MoshConnection(serverIp, port, crypto, socketProvider)
                    logger.d(TAG, "UDP socket connected to $serverIp:$port")
                    // Start the silence clock at connect, not at first packet. The
                    // stall/rebind/escalation block is gated on lastReceiveTimeMs > 0,
                    // so a session that never hears back at all — server gone, port
                    // blocked, wrong host after a move — used to skip it entirely: no
                    // rebinds, no stall age, no escalation, just retransmits forever.
                    // That is the same "stuck retrying" the user reports, in the
                    // never-connected case. Device-verified with mosh-fault-rig.py:
                    // the replacement session sent 50+ retransmits and 0 rebinds.
                    lastReceiveTimeMs = System.currentTimeMillis()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    attempt++
                    logger.e(
                        TAG,
                        "Failed to create UDP connection (attempt $attempt) — retrying, " +
                            "the session stays alive while the network is away",
                        e,
                    )
                    delay(startRetryDelayMs(attempt))
                }
            }
            if (closed || connection == null) return@launch
            // Send initial resize — mosh-server waits for a client state change
            // (newNum > 0) before releasing the child shell process
            userStream.pushResize(initialCols, initialRows)
            logger.d(TAG, "Queued initial resize ${initialCols}x${initialRows}")

            // Only one coroutine sends — no race on nonce counter
            receiveJob = launch { receiveLoop() }
            sendJob = launch { sendLoop() }
        }
    }

    /** Enqueue user keystrokes for delivery to the server. */
    fun sendInput(data: ByteArray) {
        if (closed) return
        val prevSize = userStream.size
        userStream.pushKeystroke(data)
        logger.d(TAG, "sendInput: ${data.size} bytes, userStream ${prevSize}→${userStream.size}")
        inputNotify.trySend(Unit)
    }

    /** Enqueue a terminal resize event. */
    fun resize(cols: Int, rows: Int) {
        if (closed) return
        userStream.pushResize(cols, rows)
        inputNotify.trySend(Unit)
    }

    override fun close() {
        if (closed) return
        closed = true
        receiveJob?.cancel()
        sendJob?.cancel()
        try { connection?.close() } catch (_: Exception) {}
        // Clear the stall countdown so the "No server contact — retrying"
        // banner can't stay frozen on screen after the transport is gone.
        // The value is only refreshed inside the (now-cancelled) send loop,
        // so without this it sticks at its last reading and reads as a
        // reconnect that never happens (#421). A genuinely stalling — but
        // still live — transport keeps updating it and still shows the banner.
        _stallSeconds.value = null
    }

    private suspend fun receiveLoop() {
        // hd9.3: no path out of the receive loop kills the session any more.
        // An exception raised OUTSIDE the inner per-receive catch (a socket
        // that closed under us, a decoder/state bug, an OOM-adjacent failure)
        // used to call onDisconnect(false) — which, during a network outage,
        // ended a session whose server was perfectly alive (INC-2026-11-15 §4,
        // path "b"). A receive error says something about the socket, never
        // about the server; the only server verdict this transport accepts is
        // the out-of-band probe. So: log, back off, keep looping — the session
        // waits for the network (guarantee d21f2c2).
        var consecutiveFailures = 0
        while (!closed) {
            try {
                while (!closed) {
                    val conn = connection
                    if (conn == null) {
                        // Start() is still retrying the socket; nothing to read yet.
                        delay(RECV_TIMEOUT_MS.toLong())
                        continue
                    }
                    val instruction = try {
                        conn.receiveInstruction(RECV_TIMEOUT_MS)
                    } catch (_: CancellationException) {
                        throw CancellationException()
                    } catch (e: Exception) {
                        if (!closed) logger.e(TAG, "Receive error: ${e.message}")
                        // Back off before retrying. receiveInstruction returns null
                        // on a normal timeout, so reaching here means a real socket
                        // error; without a pause a persistently-bad socket becomes a
                        // CPU/log hot-loop (the "Socket is closed" flood in #421),
                        // and delay() is also the loop's only suspension point, so it
                        // is what lets cooperative cancellation actually take effect.
                        delay(RECV_TIMEOUT_MS.toLong())
                        continue
                    }

                    if (instruction == null) continue // timeout
                    consecutiveFailures = 0
                    val prevReceive = lastReceiveTimeMs
                    lastReceiveTimeMs = System.currentTimeMillis()
                    rebindsSinceReceive = 0 // contact restored — start the #421 count over
                    _stallSeconds.value = null
                    // #421: a skip storm is a CONTINUOUS run — a receive gap
                    // longer than STORM_BREAK_MS ends it, so skips from a
                    // previous network episode never combine with the current
                    // one (2026-12-13: morning-network skips + 6.7 h silence +
                    // two afternoon skips falsely escalated to a skip-storm
                    // verdict and killed an overnight session that the
                    // survival contract says must live).
                    skipsSinceProgress =
                        skipsAfterReceiveGap(skipsSinceProgress, lastReceiveTimeMs - prevReceive)
                    processInstruction(instruction)
                }
            } catch (e: CancellationException) {
                throw e // normal shutdown
            } catch (e: Exception) {
                if (closed) break
                consecutiveFailures++
                logger.e(
                    TAG,
                    "Receive loop error (x$consecutiveFailures) — retrying, the session stays alive",
                    e,
                )
                delay(minOf(RECV_RETRY_MAX_MS, RECV_TIMEOUT_MS.toLong() * 4L * consecutiveFailures))
            }
        }
    }

    internal fun processInstruction(inst: TransportInstruction) {
        packetsReceived++

        // Explicit server shutdown: when the shell exits, mosh-server
        // announces it by sending a state numbered -1 (uint64 max) —
        // upstream Transport::start_shutdown(). This replaces the old
        // silence-based SESSION_DEAD_MS heuristic (#92), which couldn't
        // tell a dead shell from a dead network and killed live sessions
        // after 8s offline. We don't ack the shutdown state; the server
        // stops waiting for the ack after ~3s and exits anyway.
        if (inst.newNum == SHUTDOWN_STATE_NUM) {
            if (!closed) {
                logger.d(TAG, "Server announced shutdown (newNum=-1), closing")
                close()
                onDisconnect?.invoke(true)
            }
            return
        }

        // Update server's acknowledgement of our state
        if (inst.ackNum > serverAckedOurNum) {
            val oldAck = serverAckedOurNum
            serverAckedOurNum = inst.ackNum
            retransmitCount = 0 // server got our data, reset backoff
            logger.d(TAG, "Server acked our state: $oldAck → ${inst.ackNum}")
        }

        // Only apply diffs whose base matches our current state. The server's
        // diff is a VT100 rendering sequence computed from oldNum → newNum on
        // the *server's* framebuffer. Feeding those bytes to termlib when it
        // isn't at oldNum produces cumulative display corruption (the exact
        // "cursor below the prompt / freezes after a few Returns" symptom
        // reported on #73).
        //
        // receiveState.tryAdvance mirrors upstream mosh's Transport::recv()
        // semantics: on base mismatch it returns false and leaves the state
        // number alone. We must NOT lie about our state in subsequent acks
        // (the prior implementation advanced the number anyway, which made
        // the server throw away the exact states the client needed).
        if (!receiveState.tryAdvance(inst.oldNum, inst.newNum)) {
            if (inst.newNum > remoteStateNum) {
                logger.d(
                    TAG,
                    "Skipping diff: oldNum=${inst.oldNum} ≠ remoteStateNum=$remoteStateNum " +
                        "(newNum=${inst.newNum}) — waiting for retransmit with matching base",
                )
                // The server is ahead of us but building its diffs from a
                // state we have already passed, so no retransmit can ever
                // match: it has not acted on our ack of the state we're at
                // (dkoppenh's #421 log — server retransmitting base-17 diffs
                // at ~14/s while the client sat at 18 and sent nothing for
                // 4.8s). Only an ack carrying our actual state moves its
                // base, so ask the send loop for one now instead of waiting
                // out the keepalive (3s of frozen screen per storm).
                ackResendWanted = true
                inputNotify.trySend(Unit)
            }
            // Counted so a sustained run of these can be told apart from an
            // idle session by the liveness check (#421).
            skipsSinceProgress++
            return
        }

        lastProgressTimeMs = System.currentTimeMillis()
        skipsSinceProgress = 0

        // Notify the send loop so it can ack the new state promptly.
        // Without this, the send loop sleeps until its next keepalive
        // (up to 3s), during which the server keeps computing diffs from
        // the old acked state — all of which get skipped because the
        // client's base has moved on. The cascade of skips causes
        // terminal state divergence (e.g. DECCKM mode lost → arrow keys
        // fail in Mutt). See #73.
        inputNotify.trySend(Unit)

        // tryAdvance already committed the state number. Render the diff.
        if (inst.hasDiff() && !inst.diff.isEmpty) {
            if (!firstOutputReceived) {
                firstOutputReceived = true
                logger.d(TAG, "First terminal output received (newNum=${inst.newNum}, diffSize=${inst.diff.size()}, packets sent=$packetsSent received=$packetsReceived)")
            }
            try {
                val hostMsg = Hostinput.HostMessage.parseFrom(inst.diff, extensionRegistry)
                for (hi in hostMsg.instructionList) {
                    if (hi.hasExtension(Hostinput.hostbytes)) {
                        val hb = hi.getExtension(Hostinput.hostbytes)
                        val bytes = hb.hoststring.toByteArray()
                        onOutput(bytes, 0, bytes.size)
                    }
                }
            } catch (e: Exception) {
                logger.e(TAG, "Failed to decode HostMessage", e)
            }
        }
    }

    private suspend fun sendLoop() {
        try {
            // Send initial keepalive immediately
            sendState()

            while (!closed) {
                val now = System.currentTimeMillis()
                val elapsed = now - lastSendTimeMs
                val currentNum = userStream.size
                val hasNewInput = currentNum != lastSentNewNum
                val hasNewAck = remoteStateNum > lastAckSent
                val needsRetransmit = currentNum > serverAckedOurNum

                val recvAge = now - lastReceiveTimeMs
                if (lastReceiveTimeMs > 0) {
                    // Surface the stall age once we cross the display
                    // threshold so the UI can show a "no contact for N s"
                    // indicator. There is no client-side give-up: shell
                    // exit is announced explicitly by the server (see
                    // SHUTDOWN_STATE_NUM), so silence only ever means the
                    // network is away — keep retrying until it returns,
                    // like upstream mosh.
                    _stallSeconds.value = if (recvAge > STALL_DISPLAY_MS) {
                        (recvAge / 1000).toInt()
                    } else {
                        null
                    }
                    // Network stall: rebind the socket periodically for IP
                    // roaming recovery. After an interface change (Wi-Fi →
                    // LTE) the old socket may sit on a dead network; a
                    // one-shot rebind can itself land while the network is
                    // still down, so repeat every NETWORK_STALL_MS of
                    // continued silence until packets flow again.
                    //
                    // fix9: NEVER rebind while a skip storm is in progress.
                    // Skips mean packets ARE flowing — the session is not
                    // stalled, the server is just diffing from a stale base.
                    // Each rebind changes our source port, which makes the
                    // server see a "new client" and wheel-burst its whole
                    // retransmit queue at us (dkoppenh's #421 log: ~14/s),
                    // feeding exactly the storm that then hits the death
                    // thresholds. Live case 21.12: 7 rebinds fed 26 skips /
                    // 120s no-progress → skip-storm death at 11:16:23.
                    if (shouldRebind(
                            recvAgeMs = recvAge,
                            skipsSinceProgress = skipsSinceProgress,
                            sinceLastRebindMs = now - lastRebindTimeMs,
                        )
                    ) {
                        logger.d(TAG, "No packets for ${recvAge}ms, rebinding socket")
                        connection?.rebindSocket()
                        lastRebindTimeMs = now
                        rebindsSinceReceive++
                    }
                    // Escalation (#421): rebinding recovers a *roamed* session,
                    // but not one the server side no longer has — and then we
                    // retransmit into the void forever behind a "retrying"
                    // banner that never resolves, while the user's own manual
                    // close-and-reconnect (which starts a fresh mosh-server)
                    // works immediately. But "no packets" alone must never kill
                    // the session: a dead network looks identical to a dead
                    // server, and device connectivity sensors lie during
                    // interface transitions (observed 2026-11-02: Android
                    // reported a VALIDATED network while data to the server was
                    // black-holed for an hour). Only the host's out-of-band
                    // verdict — a probe over the profile's SSH channel that
                    // found the mosh-server process gone — may escalate.
                    // Unknown (SSH unreachable) means keep waiting: the #92
                    // guarantee is now structural, not a guess from a sensor.
                    val noProgressAge = if (lastProgressTimeMs == 0L) 0L else now - lastProgressTimeMs
                    val verdict = deathVerdict(
                        recvAgeMs = recvAge,
                        rebindsSinceReceive = rebindsSinceReceive,
                        serverSessionDead = serverSessionDead,
                        noProgressMs = noProgressAge,
                        skipsSinceProgress = skipsSinceProgress,
                    )
                    if (verdict != null) {
                        // hd9.3: record WHICH path fired on the transport, so the
                        // death banner names it even when the log trace is empty
                        // (the 2026-11-15 banner said only "transport declared
                        // dead" because the trace had no lines at all).
                        deathCause = verdict
                        logger.e(
                            TAG,
                            "Session declared dead (#421): path=${verdict.wire} — " +
                                "no packets for ${recvAge}ms across $rebindsSinceReceive rebinds, " +
                                "skips=$skipsSinceProgress, noProgress=${noProgressAge}ms",
                        )
                        close()
                        onDisconnect?.invoke(false)
                        return
                    }
                }

                when {
                    // New keystrokes: send promptly
                    hasNewInput && elapsed >= SEND_MIN_INTERVAL_MS -> sendState()
                    // New ack to send: send soon
                    hasNewAck && elapsed >= ACK_DELAY_MS -> sendState()
                    // #421: a skipped diff means the server is diffing from a
                    // state we've passed — only our ack can move its base, so
                    // resend it promptly instead of waiting for the next
                    // keepalive (up to 3s of frozen screen per storm).
                    ackResendWanted && elapsed >= ACK_RESEND_MS -> {
                        ackResendWanted = false
                        sendState()
                    }
                    // Retransmit unacked data: back off exponentially
                    needsRetransmit && elapsed >= retransmitInterval() -> sendState()
                    // Keepalive
                    elapsed >= KEEPALIVE_INTERVAL_MS -> sendState()
                    else -> {
                        val wait = when {
                            hasNewInput -> SEND_MIN_INTERVAL_MS - elapsed
                            hasNewAck -> ACK_DELAY_MS - elapsed
                            ackResendWanted -> ACK_RESEND_MS - elapsed
                            needsRetransmit -> retransmitInterval() - elapsed
                            // Idle: sleep until next keepalive, woken early by inputNotify
                            else -> KEEPALIVE_INTERVAL_MS - elapsed
                        }
                        withTimeoutOrNull(maxOf(5L, wait)) { inputNotify.receive() }
                    }
                }
            }
        } catch (_: CancellationException) {
            // normal shutdown
        }
    }

    /** Exponential backoff for retransmissions: 100ms, 200ms, 400ms, capped at 1000ms. */
    private fun retransmitInterval(): Long {
        val base = 100L
        val interval = base shl minOf(retransmitCount, 3) // 100, 200, 400, 800
        return minOf(interval, 1000L)
    }

    private fun sendState() {
        if (closed) return
        try {
            val currentNum = userStream.size
            val diff = userStream.diffFrom(serverAckedOurNum)
            val instruction = TransportInstruction.newBuilder()
                .setProtocolVersion(PROTOCOL_VERSION)
                .setOldNum(serverAckedOurNum)
                .setNewNum(currentNum)
                .setAckNum(remoteStateNum)
                .setThrowawayNum(serverAckedOurNum)
                .setDiff(com.google.protobuf.ByteString.copyFrom(diff))
                .build()
            connection?.sendInstruction(instruction) ?: return
            packetsSent++
            val isRetransmit = currentNum == lastSentNewNum && currentNum > serverAckedOurNum
            // Keepalives carry an empty diff, so the first two conditions hide
            // them entirely after startup. That made a reporter's #421 log
            // unreadable in the way that mattered: 90 seconds with no sendState
            // line at all, which looks exactly like a dead send loop but is
            // equally consistent with healthy keepalives going unlogged. The
            // sampled third condition makes "we were still sending" visible
            // without flooding an hour-long offline session.
            if (packetsSent <= 3L || diff.isNotEmpty() || packetsSent % KEEPALIVE_LOG_EVERY == 0L) {
                logger.d(TAG, "sendState #$packetsSent: oldNum=$serverAckedOurNum newNum=$currentNum ackNum=$remoteStateNum diffSize=${diff.size}${if (isRetransmit) " RETRANSMIT" else ""}")
            }
            lastSendTimeMs = System.currentTimeMillis()
            lastAckSent = remoteStateNum
            ackResendWanted = false

            if (currentNum == lastSentNewNum && currentNum > serverAckedOurNum) {
                retransmitCount++ // same data resent
            } else {
                retransmitCount = 0
            }
            lastSentNewNum = currentNum
            consecutiveSendErrors = 0
        } catch (e: Exception) {
            // While the network is away every keepalive/retransmit throws;
            // log the first failure and then sample, or an hour offline
            // floods logcat and the verbose buffer.
            consecutiveSendErrors++
            if (!closed && (consecutiveSendErrors == 1 || consecutiveSendErrors % 20 == 0)) {
                logger.e(TAG, "Send error (x$consecutiveSendErrors)", e)
            }
        }
    }

    companion object {
        const val PROTOCOL_VERSION = 2
        const val SEND_MIN_INTERVAL_MS = 20L
        const val ACK_DELAY_MS = 20L
        /** Floor between ack resends forced by skipped diffs (#421). */
        const val ACK_RESEND_MS = 100L
        /** Threshold after which the UI sees a non-null stall age — set to
         *  cover two missed keepalives ([KEEPALIVE_INTERVAL_MS] 3s) plus
         *  jitter so a single lost packet doesn't flicker the indicator on
         *  a healthy connection. */
        const val STALL_DISPLAY_MS = 8_000L
        /** Cadence of socket rebinds during a stall (IP roaming recovery). */
        const val NETWORK_STALL_MS = 6_000L
        /**
         * Silence after which the transport starts CONSULTING the host's
         * out-of-band probe instead of assuming a roam is in progress (#421).
         * Generous on purpose: a real roam (Wi-Fi → LTE, VPN flap) recovers
         * within a rebind or two. Silence alone never kills the session —
         * the probe verdict decides (see [serverSessionDead] and #92).
         */
        const val DEAD_SESSION_MS = 45_000L
        /** Rebinds that must go unanswered before [DEAD_SESSION_MS] can fire. */
        const val MIN_REBINDS_BEFORE_DEAD = 3

        /**
         * fix9: whether the socket should be rebound right now. Pure so the
         * policy is testable without driving the send loop. The skip-storm
         * gate is the point: rebinding while skips are accumulating changes
         * our source port, the server answers with a full retransmit wheel,
         * and the storm that follows hits the death thresholds — the rebind
         * that was meant to RESCUE a stalled session ends up KILLING a
         * receiving one (live 21.12.2026: 7 rebinds → 26 skips → skip-storm).
         */
        fun shouldRebind(
            recvAgeMs: Long,
            skipsSinceProgress: Int,
            sinceLastRebindMs: Long,
        ): Boolean = recvAgeMs > NETWORK_STALL_MS &&
            skipsSinceProgress == 0 &&
            sinceLastRebindMs >= NETWORK_STALL_MS

        /**
         * Whether a silent session should be given up on (#421). Silence by
         * itself never decides — [serverSessionDead] is the gate, and only a
         * verified `true` escalates. `false` (session provably alive) or
         * `null` (unknown — probe could not reach the server, e.g. the network
         * is down) keep the session alive; that is the #92 guarantee made
         * structural rather than a guess from a connectivity sensor. The
         * callback is invoked lazily, only once the silence thresholds are
         * already met. Pure so the policy is testable without waiting out
         * [DEAD_SESSION_MS] of real time.
         */
        fun shouldDeclareDead(
            recvAgeMs: Long,
            rebindsSinceReceive: Int,
            serverSessionDead: (() -> Boolean?)? = null,
            noProgressMs: Long = 0L,
            skipsSinceProgress: Int = 0,
        ): Boolean = deathVerdict(
            recvAgeMs = recvAgeMs,
            rebindsSinceReceive = rebindsSinceReceive,
            serverSessionDead = serverSessionDead,
            noProgressMs = noProgressMs,
            skipsSinceProgress = skipsSinceProgress,
        ) != null

        /**
         * hd9.3: the same policy as [shouldDeclareDead], but returning the path
         * that fired instead of a bare boolean. The transport records it as
         * [deathCause] so the host can put the real cause in
         * `SessionDeathInfo` rather than deriving one from the log tail — the
         * 2026-11-15 banner had an empty trace and showed a meaningless
         * placeholder. `null` = keep waiting (never a death on silence alone).
         */
        fun deathVerdict(
            recvAgeMs: Long,
            rebindsSinceReceive: Int,
            serverSessionDead: (() -> Boolean?)? = null,
            noProgressMs: Long = 0L,
            skipsSinceProgress: Int = 0,
        ): DeathCause? = when {
            // (1) Silence + repeated unanswered rebinds + a VERIFIED dead server.
            recvAgeMs > DEAD_SESSION_MS &&
                rebindsSinceReceive >= MIN_REBINDS_BEFORE_DEAD &&
                serverSessionDead?.invoke() == true -> DeathCause.PROBE_DEAD
            // (2) Packets keep ARRIVING but none can be used (see the long note
            //     on the second failure mode below). No probe gates this one:
            //     arriving packets are themselves proof the server lives, so a
            //     wedged session is dead however the network is labelled.
            skipsSinceProgress >= MIN_SKIPS_BEFORE_DEAD &&
                noProgressMs > NO_PROGRESS_DEAD_MS -> DeathCause.SKIP_STORM
            else -> null
        }

        /**
         * hd9.3: backoff for the socket-creation retry in [start]. Starts at
         * 250 ms and doubles to a 10 s ceiling — a phone that comes back from
         * airplane mode should reconnect promptly, while a phone that stays
         * offline for hours must not spin on socket calls.
         */
        fun startRetryDelayMs(attempt: Int): Long =
            minOf(START_RETRY_MAX_MS, 250L shl minOf(maxOf(attempt - 1, 0), 6))

        /** Ceiling for [startRetryDelayMs]. */
        const val START_RETRY_MAX_MS = 10_000L

        /** Ceiling for the receive-loop error backoff (hd9.3). */
        const val RECV_RETRY_MAX_MS = 10_000L
        /**
         * State number mosh-server sends to announce shutdown after the
         * shell exits (uint64 max, i.e. -1). Upstream mosh
         * Transport::start_shutdown().
         */
        const val SHUTDOWN_STATE_NUM = -1L
        const val KEEPALIVE_INTERVAL_MS = 3000L
        const val RECV_TIMEOUT_MS = 250

        /**
         * How long a session may keep receiving diffs it cannot apply before
         * it counts as dead (#421). Longer than [DEAD_SESSION_MS] on purpose:
         * a diff crossing with our ack resolves on the next exchange, so a
         * no-progress wedge usually heals itself and only a sustained one
         * gets the verdict. Silence gets no such grace, but does not need
         * it — its branch is gated on the out-of-band probe instead.
         */
        const val NO_PROGRESS_DEAD_MS = 120_000L

        /**
         * Skips required before [NO_PROGRESS_DEAD_MS] can fire. A couple of
         * skips is ordinary: a diff crossing with our ack resolves itself on
         * the next exchange. A sustained run of them does not.
         */
        const val MIN_SKIPS_BEFORE_DEAD = 10

        /**
         * A receive gap longer than this ends a skip storm (#421): a storm
         * is defined by the server actively talking, and keepalives arrive
         * every ~3 s, so a minute without a packet means the episode is over
         * and its skips must not accumulate against a later one. Observed
         * 2026-12-13: morning-network skips + hours of silence + two
         * afternoon skips falsely escalated to a skip-storm verdict and
         * killed an overnight session the survival contract says must live.
         */
        const val STORM_BREAK_MS = 60_000L

        /**
         * Skips surviving a receive gap: a storm is a continuous run, so a
         * gap longer than [STORM_BREAK_MS] zeroes the accumulated count.
         */
        fun skipsAfterReceiveGap(skipsSinceProgress: Int, gapMs: Long): Int =
            if (gapMs > STORM_BREAK_MS) 0 else skipsSinceProgress

        /**
         * Log one in this many sends even when nothing changed, so an
         * otherwise-silent keepalive stream is still visible in a bug report.
         * At [KEEPALIVE_INTERVAL_MS] that is roughly one line a minute idle.
         */
        const val KEEPALIVE_LOG_EVERY = 20L
    }
}
