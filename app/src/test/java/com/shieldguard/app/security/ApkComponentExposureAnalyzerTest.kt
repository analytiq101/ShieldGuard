package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkComponentExposureAnalyzerTest {
    @Test
    fun ignoresNonExportedComponents() {
        val report = ApkComponentExposureAnalyzer.analyze(
            listOf(
                ApkComponentDescriptor(ApkComponentKind.ACTIVITY, exported = false, permissionProtected = false),
                ApkComponentDescriptor(ApkComponentKind.SERVICE, exported = false, permissionProtected = false)
            )
        )
        assertEquals(0, report.exportedActivityCount)
        assertEquals(0, report.exportedServiceCount)
        assertTrue(report.findings.isEmpty())
    }

    @Test
    fun reportsUnprotectedExportedActivitiesServicesAndReceivers() {
        val report = ApkComponentExposureAnalyzer.analyze(
            listOf(
                ApkComponentDescriptor(ApkComponentKind.ACTIVITY, true, false),
                ApkComponentDescriptor(ApkComponentKind.SERVICE, true, false),
                ApkComponentDescriptor(ApkComponentKind.RECEIVER, true, false),
                ApkComponentDescriptor(ApkComponentKind.RECEIVER, true, true)
            )
        )
        assertEquals(1, report.exportedActivityCount)
        assertEquals(1, report.unprotectedActivityCount)
        assertEquals(1, report.unprotectedServiceCount)
        assertEquals(2, report.exportedReceiverCount)
        assertEquals(1, report.unprotectedReceiverCount)
        assertEquals(3, report.findings.size)
    }

    @Test
    fun evaluatesProviderReadAndWriteProtectionSeparately() {
        val report = ApkComponentExposureAnalyzer.analyze(
            listOf(
                ApkComponentDescriptor(
                    kind = ApkComponentKind.PROVIDER,
                    exported = true,
                    permissionProtected = false,
                    providerReadPermissionProtected = true,
                    providerWritePermissionProtected = false
                ),
                ApkComponentDescriptor(
                    kind = ApkComponentKind.PROVIDER,
                    exported = true,
                    permissionProtected = false,
                    providerReadPermissionProtected = false,
                    providerWritePermissionProtected = false
                )
            )
        )
        assertEquals(2, report.exportedProviderCount)
        assertEquals(1, report.unprotectedProviderReadCount)
        assertEquals(2, report.unprotectedProviderWriteCount)
        assertEquals(2, report.findings.size)
    }

    @Test
    fun doesNotFlagExportedComponentsWithDeclaredPermissionProtection() {
        val report = ApkComponentExposureAnalyzer.analyze(
            listOf(
                ApkComponentDescriptor(ApkComponentKind.ACTIVITY, true, true),
                ApkComponentDescriptor(ApkComponentKind.SERVICE, true, true),
                ApkComponentDescriptor(
                    ApkComponentKind.PROVIDER, true, true,
                    providerReadPermissionProtected = true,
                    providerWritePermissionProtected = true
                )
            )
        )
        assertTrue(report.findings.isEmpty())
        assertEquals(0, report.unprotectedActivityCount)
        assertEquals(0, report.unprotectedServiceCount)
        assertEquals(0, report.unprotectedProviderReadCount)
        assertEquals(0, report.unprotectedProviderWriteCount)
    }

    @Test
    fun emptyComponentListProducesZeroCounts() {
        val report = ApkComponentExposureAnalyzer.analyze(emptyList())
        assertEquals(0, report.exportedActivityCount)
        assertEquals(0, report.exportedServiceCount)
        assertEquals(0, report.exportedReceiverCount)
        assertEquals(0, report.exportedProviderCount)
        assertTrue(report.findings.isEmpty())
    }
}
