package com.fluxlock.app

import java.io.File
import java.util.UUID

/** Exact private backup locations, including catalog vaults. */
internal object BackupPaths {
    fun allows(source: File, dataDir: File): Boolean {
        val src = source.canonicalFile
        if (!src.isFile || src.extension != "svbackup") return false
        // Resolve the platform root (/data/data may alias /data/user/0), but
        // never resolve an expected child directory into an outside symlink.
        val root = File(dataDir.canonicalFile, "SecureVault")
        val parent = src.parentFile ?: return false
        if (parent == File(root, "backups")) return true
        if (parent.name != "backups") return false
        val vault = parent.parentFile ?: return false
        if (vault.parentFile != File(root, "vaults")) return false
        return try {
            UUID.fromString(vault.name).toString() == vault.name
        } catch (e: IllegalArgumentException) {
            false
        }
    }
}
