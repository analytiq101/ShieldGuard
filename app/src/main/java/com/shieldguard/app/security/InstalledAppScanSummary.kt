package com.shieldguard.app.security

data class InstalledAppScanSummary(
    val packageCount: Int,
    val signerMetadataUnavailableCount: Int,
    val accessibilityStatusUnavailableCount: Int,
    val specialAccessStatusUnknownCount: Int,
    val completedAtEpochMillis: Long
) {
    companion object {
        fun from(
            apps: List<InstalledApp>,
            completedAtEpochMillis: Long = System.currentTimeMillis()
        ): InstalledAppScanSummary {
            require(completedAtEpochMillis >= 0L) { "Completion timestamp must be non-negative." }
            return InstalledAppScanSummary(
                packageCount = apps.size,
                signerMetadataUnavailableCount = apps.count { !it.signerMetadataAvailable },
                accessibilityStatusUnavailableCount = apps.count { it.accessibilityServiceEnabled == null },
                specialAccessStatusUnknownCount = apps.sumOf { app ->
                    app.permissionAssessments.count {
                        it.grantState == PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
                    }
                },
                completedAtEpochMillis = completedAtEpochMillis
            )
        }
    }
}
