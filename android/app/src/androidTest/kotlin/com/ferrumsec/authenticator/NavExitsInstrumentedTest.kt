package com.ferrumsec.authenticator

import android.content.Context
import androidx.lifecycle.Lifecycle
import androidx.navigation.NavBackStackEntry
import androidx.navigation.NavHostController
import androidx.navigation.compose.ComposeNavigator
import androidx.navigation.compose.DialogNavigator
import androidx.navigation.compose.composable
import androidx.navigation.createGraph
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.ferrumsec.authenticator.ui.leave
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * `NavController.leave(entry)` — a screen's exit pops its own destination, once.
 *
 * The bug it replaces, reported from a real device: delete an account on Entry detail and the app
 * "shows the updated list for a moment, then moves to the clean white screen". Entry detail asked
 * to go back twice (the delete handler, then its "my entry is gone" effect a tick later, still
 * running during the exit animation), each request was a bare `popBackStack()`, and the second
 * one popped the code list.
 *
 * These run against a real [NavHostController] with the same [ComposeNavigator] the app's
 * `NavHost` uses — built by hand, on the main thread, with a three-destination graph shaped like
 * the app's (list → detail, plus something that can be pushed on top). No `NavHost` composable is
 * needed: the back stack is the controller's, and that is all `leave` touches.
 */
@RunWith(AndroidJUnit4::class)
class NavExitsInstrumentedTest {

    private fun <T> onMain(block: () -> T): T {
        var result: Result<T>? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync { result = runCatching(block) }
        return result!!.getOrThrow()
    }

    /** A controller sitting on `detail`, opened from `list` — and the `detail` entry itself. */
    private fun controllerOnDetail(): Pair<NavHostController, NavBackStackEntry> = onMain {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller = NavHostController(context)
        controller.navigatorProvider.addNavigator(ComposeNavigator())
        controller.navigatorProvider.addNavigator(DialogNavigator())
        controller.graph = controller.createGraph(startDestination = LIST) {
            composable(LIST) { }
            composable(DETAIL) { }
            composable(CONFIRM) { }
        }
        controller.navigate(DETAIL)
        controller to controller.currentBackStackEntry!!
    }

    private fun NavHostController.currentRoute(): String? = currentBackStackEntry?.destination?.route

    @Test
    fun fixture_startsOnDetail_aboveTheList() {
        val (controller, detail) = controllerOnDetail()
        onMain {
            assertEquals(DETAIL, detail.destination.route)
            assertEquals(DETAIL, controller.currentRoute())
            assertEquals(LIST, controller.previousBackStackEntry?.destination?.route)
        }
    }

    @Test
    fun leavingTwice_fromTheSameDestination_popsItOnce_andStaysOnTheList() {
        val (controller, detail) = controllerOnDetail()
        onMain {
            // Entry detail after a delete: the delete handler leaves...
            assertTrue("the first exit must pop the destination", controller.leave(detail))
            // ...and a tick later, still composed for its exit animation, so does the
            // "this entry no longer exists" effect.
            assertFalse("the second exit has nothing of its own left to pop", controller.leave(detail))

            assertEquals(
                "two exits from the detail screen must end on the list, not under it",
                LIST,
                controller.currentRoute(),
            )
        }
    }

    @Test
    fun twoBarePops_fromTheDetailScreen_emptyTheBackStack_whichIsTheBlankScreen() {
        // The contrast case, documenting the bug: what both of Entry detail's exits used to call.
        val (controller, _) = controllerOnDetail()
        onMain {
            controller.popBackStack()
            assertEquals(LIST, controller.currentRoute())
            controller.popBackStack()

            assertNull(
                "a bare popBackStack() pops whatever is on top — the second one takes the list, " +
                    "and a navigation host with no entry draws nothing",
                controller.currentBackStackEntry,
            )
        }
    }

    @Test
    fun aThirdAndFourthExit_stillDoNothing() {
        // A back arrow tapped repeatedly while the screen animates away.
        val (controller, detail) = controllerOnDetail()
        onMain {
            controller.leave(detail)
            repeat(3) { assertFalse(controller.leave(detail)) }
            assertEquals(LIST, controller.currentRoute())
        }
    }

    @Test
    fun leave_doesNothing_whileAnotherDestinationIsOnTop() {
        // An otpauth:// link arrives while Entry detail is open: Confirm entry is pushed above
        // it. If Entry detail's entry then vanishes, its exit must not pop Confirm entry.
        val (controller, detail) = controllerOnDetail()
        onMain {
            controller.navigate(CONFIRM)

            assertFalse(controller.leave(detail))
            assertEquals("the screen on top is not this destination's to close", CONFIRM, controller.currentRoute())
            assertEquals(DETAIL, controller.previousBackStackEntry?.destination?.route)
        }
    }

    @Test
    fun leave_popsADestinationThatIsNotResumed() {
        // The identity check is deliberately not a lifecycle check. The delete's exit runs right
        // after a BiometricPrompt, when the destination may not be RESUMED again yet; an exit
        // gated on RESUMED would be dropped there, stranding the user on a deleted account.
        // This controller has no lifecycle owner at all, so its entries never reach RESUMED.
        val (controller, detail) = controllerOnDetail()
        onMain {
            assertNotEquals(Lifecycle.State.RESUMED, detail.lifecycle.currentState)

            assertTrue(controller.leave(detail))
            assertEquals(LIST, controller.currentRoute())
        }
    }

    @Test
    fun leavingTheStartDestination_isAllowed_once() {
        // Not a flow the app has (the code list has no back arrow), but the helper's contract:
        // a destination may always close itself, whatever is or isn't underneath.
        val (controller, detail) = controllerOnDetail()
        onMain {
            controller.leave(detail)
            val list = controller.currentBackStackEntry!!

            assertTrue(controller.leave(list))
            assertNull(controller.currentBackStackEntry)
            assertFalse("and with nothing on the stack there is nothing to leave", controller.leave(list))
        }
    }

    private companion object {
        const val LIST = "list"
        const val DETAIL = "detail"
        const val CONFIRM = "confirm"
    }
}
