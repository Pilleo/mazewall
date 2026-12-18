import org.gradle.api.cache.Cleanup

beforeSettings {
    caches {
        cleanup.set(Cleanup.ALWAYS)
        releasedWrappers.setRemoveUnusedEntriesAfterDays(7)
        snapshotWrappers.setRemoveUnusedEntriesAfterDays(3)
        downloadedResources.setRemoveUnusedEntriesAfterDays(14)
        createdResources.setRemoveUnusedEntriesAfterDays(3)
        buildCache.setRemoveUnusedEntriesAfterDays(1)
        daemonLogs.setRemoveUnusedEntriesAfterDays(1)
    }
}
