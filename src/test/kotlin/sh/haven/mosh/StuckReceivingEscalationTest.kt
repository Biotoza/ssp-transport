package sh.haven.mosh

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import sh.haven.mosh.transport.MoshTransport

/**
 * #421, second failure mode: the session keeps RECEIVING and still goes
 * nowhere.
 *
 * From a reporter's log (v5.86.14). The first stall in that capture was the
 * silence case the existing escalation already handles — rebinds, then
 * "declaring the session dead", then an automatic reconnect. It worked. The
 * replacement session then wedged differently:
 *
 *     09:32:36  Skipping diff: oldNum=52 ≠ remoteStateNum=53 — waiting for retransmit
 *     09:32:51  Skipping diff: oldNum=57 ≠ remoteStateNum=58 — waiting for retransmit
 *     ...
 *     09:34:00  Skipping diff: oldNum=80 ≠ remoteStateNum=81 — waiting for retransmit
 *
 * Ninety seconds of the server talking and the client understanding none of
 * it: every diff is based on a state we do not have, so every one is dropped.
 * The silence-based check cannot see this, because packets are arriving the
 * whole time — `recvAge` never grows. The session is dead in every way the
 * user cares about and reads as perfectly healthy, which is exactly the "no
 * automatic reconnect" in the issue title.
 *
 * Packets arriving are themselves proof that the server-side session is alive,
 * so this branch does not consult the host's out-of-band probe — a wedged
 * session is dead for the user even if the mosh-server process lives. The
 * escalation these pin must not resurrect #92 (a heuristic that killed live
 * sessions whenever the phone went briefly offline), and must not kill an
 * idle session — which is why it is gated on skips rather than on elapsed
 * time alone.
 */
class StuckReceivingEscalationTest {

    private val alive: () -> Boolean? = { false }
    private val unknown: () -> Boolean? = { null }

    /** The reported case: receiving throughout, rejecting everything. */
    @Test
    fun `declares dead when diffs keep arriving but none can be applied`() {
        assertTrue(
            "a session rejecting every diff for longer than the threshold is stuck, " +
                "however healthy its receive stream looks",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0, // packets arriving constantly — silence check blind
                rebindsSinceReceive = 0,
                serverSessionDead = unknown,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS + 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD,
            ),
        )
    }

    /**
     * Even a probe that reached the server and found the process alive must not
     * save a wedged session: diffs keep arriving and none can be applied, so
     * the session is dead for the user either way.
     */
    @Test
    fun `declares dead when wedged even if the probe says the session lives`() {
        assertTrue(
            "a wedged session is dead however alive the server-side process is",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                serverSessionDead = alive,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS + 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD,
            ),
        )
    }

    /**
     * The regression this could easily introduce: a session nobody is using
     * also makes no progress. It must survive, or every mosh session left open
     * overnight dies — which is the point of mosh.
     */
    @Test
    fun `an idle session is never declared dead however long it sits`() {
        assertFalse(
            "an idle session records no skips; only a peer actively sending " +
                "unusable diffs should escalate",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS * 100,
                skipsSinceProgress = 0,
            ),
        )
    }

    /** A diff crossing with our ack resolves itself; don't escalate on a blip. */
    @Test
    fun `a couple of skips is not enough`() {
        assertFalse(
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS + 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD - 1,
            ),
        )
    }

    /** Nor is a sustained run that has not yet lasted long enough. */
    @Test
    fun `skips that have not persisted long enough do not escalate`() {
        assertFalse(
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS - 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD * 10,
            ),
        )
    }

    /**
     * The silence path must NOT escalate on silence alone: with the thresholds
     * met but no dead verdict from the probe, the session keeps waiting.
     */
    @Test
    fun `the silence path requires a dead verdict from the probe`() {
        assertFalse(
            "silence thresholds without a verified dead verdict must not escalate",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = MoshTransport.DEAD_SESSION_MS + 1,
                rebindsSinceReceive = MoshTransport.MIN_REBINDS_BEFORE_DEAD,
                serverSessionDead = unknown,
            ),
        )
    }

    /**
     * A storm is a CONTINUOUS run of skips. The 2026-12-13 overnight kill:
     * morning-network skips accumulated, then 6.7 h of total silence, then
     * two more skips pushed the lifetime counter over the threshold and the
     * session was executed the moment the path healed. A receive gap longer
     * than [MoshTransport.STORM_BREAK_MS] must zero the accumulated guilt.
     */
    @Test
    fun `a receive gap longer than the storm break ends the storm`() {
        assertTrue(
            "skips from a previous network episode must not survive a long gap",
            MoshTransport.skipsAfterReceiveGap(
                skipsSinceProgress = 8,
                gapMs = MoshTransport.STORM_BREAK_MS + 1,
            ) == 0,
        )
    }

    /** The gap must EXCEED the break: exactly at the boundary the storm stands. */
    @Test
    fun `a receive gap within the storm break keeps the storm`() {
        assertTrue(
            "skips closer together than the break are one continuous storm",
            MoshTransport.skipsAfterReceiveGap(
                skipsSinceProgress = 8,
                gapMs = MoshTransport.STORM_BREAK_MS - 1,
            ) == 8,
        )
        assertTrue(
            "a gap exactly at the break does not end the storm",
            MoshTransport.skipsAfterReceiveGap(
                skipsSinceProgress = 8,
                gapMs = MoshTransport.STORM_BREAK_MS,
            ) == 8,
        )
    }

    /**
     * The incident end-to-end: 8 morning skips + 6.7 h of silence (storm
     * broken) + 2 afternoon skips. The verdict must be "keep waiting" — the
     * session just survived an outage and its acks will rebase the server
     * now that the path is back.
     */
    @Test
    fun `skips separated by a long silence do not escalate to a verdict`() {
        val afterSilence = MoshTransport.skipsAfterReceiveGap(8, gapMs = 6 * 3_600_000L + 43 * 60_000L)
        val afternoonSkips = afterSilence + 2
        assertFalse(
            "skips from before the silence must not combine with new ones",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                noProgressMs = 6 * 3_600_000L + 43 * 60_000L,
                skipsSinceProgress = afternoonSkips,
            ),
        )
    }

    /**
     * The fix must not blunt the detector: a DENSE fresh storm after a gap —
     * the server actively hammering us with unusable diffs — still escalates.
     */
    @Test
    fun `a dense fresh storm after a gap still declares dead`() {
        assertTrue(
            "a continuous post-gap storm is a real wedge and must escalate",
            MoshTransport.shouldDeclareDead(
                recvAgeMs = 0,
                rebindsSinceReceive = 0,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS + 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD,
            ),
        )
    }
}
