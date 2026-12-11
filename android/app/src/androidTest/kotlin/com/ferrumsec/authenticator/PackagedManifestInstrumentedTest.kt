package com.ferrumsec.authenticator

import android.content.ComponentName
import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.view.WindowManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.xmlpull.v1.XmlPullParser

/**
 * What the *installed package* declares — the merged manifest, as the system reads it, not the
 * module's source file. A dependency can add a permission or change an attribute without a line
 * of this repository changing; these tests are where that shows up.
 *
 * Read-only: nothing here starts the app or touches its data.
 */
@RunWith(AndroidJUnit4::class)
class PackagedManifestInstrumentedTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val packageManager: PackageManager = context.packageManager

    @Test
    fun i1_theAppRequestsNoNetworkPermission_andNothingBeyondWhatItUses() {
        val requested = packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
            .requestedPermissions.orEmpty().toSet()

        assertFalse("I1: no INTERNET permission, from this module or any dependency", "android.permission.INTERNET" in requested)
        assertFalse("android.permission.ACCESS_NETWORK_STATE" in requested)
        // The whole list, so that a permission arriving with a dependency is a failing test and
        // a decision, not a surprise in the store listing.
        assertEquals(
            setOf(
                "android.permission.CAMERA",
                "android.permission.USE_BIOMETRIC",
                "android.permission.USE_FINGERPRINT",
                "${context.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
            ),
            requested,
        )
    }

    @Test
    fun theApp_targetsAndroid16_andRunsFromAndroid11() {
        val info = context.applicationInfo

        assertEquals(36, info.targetSdkVersion)
        assertEquals(30, info.minSdkVersion)
    }

    @Test
    fun osBackups_areOff() {
        assertEquals(
            "allowBackup must stay false: seeds never ride an OS backup",
            0,
            context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP,
        )
    }

    @Test
    fun theBackupRules_excludeEveryStorageDomain_forBothMechanisms() {
        // allowBackup="false" does not stop a device-to-device transfer on Android 12+, so the
        // rules files have to exclude everything themselves.
        val everyDomain = setOf(
            "root", "file", "database", "sharedpref", "external",
            "device_root", "device_file", "device_database", "device_sharedpref",
        )

        val extraction = excludedDomainsBySection(R.xml.data_extraction_rules)
        assertEquals(setOf("cloud-backup", "device-transfer"), extraction.keys)
        assertEquals(everyDomain, extraction["cloud-backup"])
        assertEquals(everyDomain, extraction["device-transfer"])

        val fullBackup = excludedDomainsBySection(R.xml.backup_rules)
        assertEquals(setOf("full-backup-content"), fullBackup.keys)
        assertEquals(everyDomain, fullBackup["full-backup-content"])
    }

    @Test
    fun theBackupRules_areTheOnesTheManifestNames() {
        val attributes = applicationAttributes()

        assertEquals("@" + R.xml.data_extraction_rules, attributes["dataExtractionRules"])
        assertEquals("@" + R.xml.backup_rules, attributes["fullBackupContent"])
    }

    @Test
    @Suppress("DEPRECATION") // the constant is deprecated for use in code; the manifest value is what is read here
    fun theActivity_takesTheKeyboardAsAnInset_andIsOneTask() {
        val activity = packageManager.getActivityInfo(ComponentName(context, MainActivity::class.java), 0)

        // Edge-to-edge: the keyboard has to arrive as an inset for FerrumApp to keep the
        // content above it. Unspecified, the window is panned instead.
        assertEquals(
            WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE,
            activity.softInputMode and WindowManager.LayoutParams.SOFT_INPUT_MASK_ADJUST,
        )
        assertEquals(ActivityInfo.LAUNCH_SINGLE_TASK, activity.launchMode)
        assertTrue(activity.exported)
    }

    /** `<exclude domain>` values of [xmlResource], grouped by the element they sit in. */
    private fun excludedDomainsBySection(xmlResource: Int): Map<String, Set<String>> {
        val sections = LinkedHashMap<String, MutableSet<String>>()
        val parser = context.resources.getXml(xmlResource)
        var section: String? = null
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG) {
                when (parser.name) {
                    "cloud-backup", "device-transfer", "full-backup-content" -> {
                        section = parser.name
                        sections.getOrPut(parser.name) { LinkedHashSet() }
                    }
                    "exclude" -> {
                        assertEquals("every exclusion covers its whole domain", ".", parser.getAttributeValue(null, "path"))
                        sections.getValue(section!!) += parser.getAttributeValue(null, "domain")
                    }
                    "include" -> throw AssertionError("nothing may be included in a backup or transfer")
                }
            }
            event = parser.next()
        }
        return sections
    }

    /** The `<application>` element's attributes in the packaged manifest, by name. */
    private fun applicationAttributes(): Map<String, String> {
        val parser = context.assets.openXmlResourceParser("AndroidManifest.xml")
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && parser.name == "application") {
                return (0 until parser.attributeCount).associate { parser.getAttributeName(it) to parser.getAttributeValue(it) }
            }
            event = parser.next()
        }
        throw AssertionError("no <application> element in the packaged manifest")
    }
}
