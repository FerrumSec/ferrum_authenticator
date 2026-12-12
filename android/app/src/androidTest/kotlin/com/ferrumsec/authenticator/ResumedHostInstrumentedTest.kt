package com.ferrumsec.authenticator

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [awaitResumed]: the wait an unlock makes immediately before it asks for a system prompt,
 * because a prompt asked of an Activity that is not in front is dropped without a callback and
 * leaves the Lock screen disabled (see that function, and `VaultSessionInstrumentedTest` for the
 * unlock that uses it).
 *
 * Against a real `LifecycleRegistry`, moved on the main thread the way the system moves an
 * Activity's.
 */
@RunWith(AndroidJUnit4::class)
class ResumedHostInstrumentedTest {

    private fun onMain(block: () -> Unit) = InstrumentationRegistry.getInstrumentation().runOnMainSync(block)

    private inner class Host : LifecycleOwner {
        lateinit var registry: LifecycleRegistry
        override val lifecycle: Lifecycle get() = registry

        init {
            onMain { registry = LifecycleRegistry(this) }
        }

        fun moveTo(state: Lifecycle.State) = onMain { registry.currentState = state }

        val observers: Int
            get() {
                var count = -1
                onMain { count = registry.observerCount }
                return count
            }
    }

    @Test
    fun anActivityAlreadyInFront_isNotWaitedFor_andNothingIsRegistered() = runBlocking {
        val host = Host()
        host.moveTo(Lifecycle.State.RESUMED)
        withTimeout(2_000) { withContext(Dispatchers.Main) { host.lifecycle.awaitResumed() } }
        assertEquals(0, host.observers)
    }

    @Test
    fun created_started_andPaused_areAllWaitedThrough_untilARealResume() = runBlocking {
        val host = Host()
        host.moveTo(Lifecycle.State.CREATED)
        val waiting = async(Dispatchers.Main) { host.lifecycle.awaitResumed() }

        delay(200)
        assertFalse("created", waiting.isCompleted)
        host.moveTo(Lifecycle.State.STARTED) // visible, not in front
        delay(200)
        assertFalse("started is not resumed", waiting.isCompleted)
        host.moveTo(Lifecycle.State.CREATED) // stopped again
        delay(200)
        assertFalse(waiting.isCompleted)

        host.moveTo(Lifecycle.State.RESUMED)
        withTimeout(2_000) { waiting.await() }
        assertEquals(0, host.observers)
    }

    @Test
    fun aResumeThatIsOverBeforeTheWaiterRuns_doesNotCount() = runBlocking {
        // ON_RESUME says the Activity was resumed, not that it still is when the coroutine
        // that was told so gets to run: it is resumed by a dispatch. Here the Activity is
        // resumed and paused again inside one turn of the main thread, so the waiter can only
        // run afterwards — and must find that it has to go on waiting.
        val host = Host()
        host.moveTo(Lifecycle.State.STARTED)
        val waiting = async(Dispatchers.Main) { host.lifecycle.awaitResumed() }
        delay(200)
        assertEquals(1, host.observers)

        onMain {
            host.registry.currentState = Lifecycle.State.RESUMED
            host.registry.currentState = Lifecycle.State.STARTED
        }
        delay(400)
        assertFalse("it was told of a resume that had already ended", waiting.isCompleted)
        assertEquals("and is watching again", 1, host.observers)

        host.moveTo(Lifecycle.State.RESUMED)
        withTimeout(2_000) { waiting.await() }
        assertEquals(Lifecycle.State.RESUMED, host.registry.currentState)
        assertEquals(0, host.observers)
    }

    @Test
    fun aWaitThatIsGivenUp_leavesNoObserverBehind_whicheverThreadGivesItUp() = runBlocking {
        val host = Host()
        host.moveTo(Lifecycle.State.STARTED)

        // Given up from the main thread: the composition that started it went away.
        val first = async(Dispatchers.Main) { host.lifecycle.awaitResumed() }
        delay(200)
        assertEquals(1, host.observers)
        withContext(Dispatchers.Main) { first.cancel() }
        withTimeout(2_000) { first.join() }
        assertTrue(first.isCancelled)
        assertEquals(0, host.observers)

        // Given up from another thread: a lifecycle's observers may only be touched on the
        // main one, so the removal has to find its own way there.
        val second = async(Dispatchers.Main) { host.lifecycle.awaitResumed() }
        delay(200)
        assertEquals(1, host.observers)
        withContext(Dispatchers.Default) { second.cancel() }
        withTimeout(2_000) { second.join() }
        delay(200) // the removal is posted to the main thread
        assertEquals(0, host.observers)

        // A later resume wakes nobody and breaks nothing.
        host.moveTo(Lifecycle.State.RESUMED)
        assertEquals(0, host.observers)
    }
}
