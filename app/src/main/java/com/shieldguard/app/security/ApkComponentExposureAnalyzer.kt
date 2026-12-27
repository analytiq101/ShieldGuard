package com.shieldguard.app.security

enum class ApkComponentKind { ACTIVITY, SERVICE, RECEIVER, PROVIDER }

/**
 * Minimal manifest-derived component facts. Permission booleans represent declared
 * protection only; they do not prove the permission is correctly designed or safe.
 */
data class ApkComponentDescriptor(
    val kind: ApkComponentKind,
    val exported: Boolean,
    val permissionProtected: Boolean,
    val providerReadPermissionProtected: Boolean = permissionProtected,
    val providerWritePermissionProtected: Boolean = permissionProtected
)

data class ApkComponentExposureReport(
    val exportedActivityCount: Int,
    val unprotectedActivityCount: Int,
    val exportedServiceCount: Int,
    val unprotectedServiceCount: Int,
    val exportedReceiverCount: Int,
    val unprotectedReceiverCount: Int,
    val exportedProviderCount: Int,
    val unprotectedProviderReadCount: Int,
    val unprotectedProviderWriteCount: Int,
    val findings: List<String>
)

object ApkComponentExposureAnalyzer {
    fun analyze(components: Collection<ApkComponentDescriptor>): ApkComponentExposureReport {
        val exported = components.filter { it.exported }
        fun count(kind: ApkComponentKind) = exported.count { it.kind == kind }
        fun unprotected(kind: ApkComponentKind) =
            exported.count { it.kind == kind && !it.permissionProtected }

        val exportedProviders = exported.filter { it.kind == ApkComponentKind.PROVIDER }
        val unprotectedProviderReads = exportedProviders.count { !it.providerReadPermissionProtected }
        val unprotectedProviderWrites = exportedProviders.count { !it.providerWritePermissionProtected }

        val activities = count(ApkComponentKind.ACTIVITY)
        val services = count(ApkComponentKind.SERVICE)
        val receivers = count(ApkComponentKind.RECEIVER)
        val providers = exportedProviders.size
        val unprotectedActivities = unprotected(ApkComponentKind.ACTIVITY)
        val unprotectedServices = unprotected(ApkComponentKind.SERVICE)
        val unprotectedReceivers = unprotected(ApkComponentKind.RECEIVER)

        val findings = buildList {
            if (unprotectedActivities > 0) add(
                "$unprotectedActivities exported activity component(s) have no declared permission protection."
            )
            if (unprotectedServices > 0) add(
                "$unprotectedServices exported service component(s) have no declared permission protection."
            )
            if (unprotectedReceivers > 0) add(
                "$unprotectedReceivers exported receiver component(s) have no declared permission protection."
            )
            if (unprotectedProviderReads > 0) add(
                "$unprotectedProviderReads exported content provider(s) have no declared read-permission protection."
            )
            if (unprotectedProviderWrites > 0) add(
                "$unprotectedProviderWrites exported content provider(s) have no declared write-permission protection."
            )
        }

        return ApkComponentExposureReport(
            exportedActivityCount = activities,
            unprotectedActivityCount = unprotectedActivities,
            exportedServiceCount = services,
            unprotectedServiceCount = unprotectedServices,
            exportedReceiverCount = receivers,
            unprotectedReceiverCount = unprotectedReceivers,
            exportedProviderCount = providers,
            unprotectedProviderReadCount = unprotectedProviderReads,
            unprotectedProviderWriteCount = unprotectedProviderWrites,
            findings = findings
        )
    }
}
