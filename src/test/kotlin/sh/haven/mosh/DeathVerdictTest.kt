package sh.haven.mosh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import sh.haven.mosh.transport.MoshTransport

/**
 * hd9.3: [MoshTransport.deathVerdict] is the same policy as
 * [MoshTransport.shouldDeclareDead], but it names the path that fired. The
 * host writes that name into `SessionDeathInfo`, so a death banner can state
 * the cause even when the transport left no log trace at all — exactly the
 * 2026-11-15 case, where the banner showed only "transport declared dead"
 * because the recreated transport died on its first socket call
 * (INC-2026-11-15 §4).
 */
class DeathVerdictTest {

    private val dead: () -> Boolean? = { true }
    private val unknown: () -> Boolean? = { null }

    @Test
    fun `silence with a verified dead server is reported as probe-dead`() {
        assertEquals(
            MoshTransport.DeathCause.PROBE_DEAD,
            MoshTransport.deathVerdict(
                recvAgeMs = MoshTransport.DEAD_SESSION_MS + 1,
                rebindsSinceReceive = MoshTransport.MIN_REBINDS_BEFORE_DEAD,
                serverSessionDead = dead,
            ),
        )
    }

    @Test
    fun `a skipped-diff storm is reported as skip-storm`() {
        assertEquals(
            MoshTransport.DeathCause.SKIP_STORM,
            MoshTransport.deathVerdict(
                recvAgeMs = 0L,
                rebindsSinceReceive = 0,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS + 1,
                skipsSinceProgress = MoshTransport.MIN_SKIPS_BEFORE_DEAD,
            ),
        )
    }

    /**
     * The #92 guarantee: an unreachable probe (the network is simply away) is
     * not a verdict. No path may be reported, so the transport keeps waiting.
     */
    @Test
    fun `unknown probe over a long silence yields no verdict`() {
        assertNull(
            "an unreachable probe must never produce a death path",
            MoshTransport.deathVerdict(
                recvAgeMs = MoshTransport.DEAD_SESSION_MS * 100,
                rebindsSinceReceive = MoshTransport.MIN_REBINDS_BEFORE_DEAD * 10,
                serverSessionDead = unknown,
            ),
        )
    }

    /** An idle session makes no progress but records no skips — it must wait. */
    @Test
    fun `an idle session with no skips yields no verdict`() {
        assertNull(
            MoshTransport.deathVerdict(
                recvAgeMs = MoshTransport.DEAD_SESSION_MS * 10,
                rebindsSinceReceive = MoshTransport.MIN_REBINDS_BEFORE_DEAD * 5,
                serverSessionDead = unknown,
                noProgressMs = MoshTransport.NO_PROGRESS_DEAD_MS * 10,
                skipsSinceProgress = 0,
            ),
        )
    }

    /** hd9.3 backoff: starts short so a returning network reconnects promptly. */
    @Test
    fun `socket retry backoff starts short and is capped`() {
        assertEquals(250L, MoshTransport.startRetryDelayMs(1))
        assertEquals(500L, MoshTransport.startRetryDelayMs(2))
        assertEquals(
            MoshTransport.START_RETRY_MAX_MS,
            MoshTransport.startRetryDelayMs(50),
        )
    }
}
