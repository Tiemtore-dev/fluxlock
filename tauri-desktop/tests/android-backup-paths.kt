package com.fluxlock.app

import java.io.File
import java.nio.file.Files

/** Run with Kotlin 1.9.25 and BackupPaths.kt; no Android bridge is mocked. */
fun main() {
    val temp = Files.createTempDirectory("fluxlock-backup-paths-").toFile()
    var checked = 0
    try {
        val data = File(temp, "app-data").apply { mkdirs() }
        val vaultId = "66d8a102-6822-4f48-a905-95ef8d580619"
        fun file(path: String): File = File(data, path).apply {
            parentFile.mkdirs()
            writeText("synthetic archive bytes")
        }
        fun expect(name: String, src: File, allowed: Boolean) {
            check(BackupPaths.allows(src, data) == allowed) { name }
            checked++
            println("PASS $name")
        }
        val legacy = file("SecureVault/backups/legacy.svbackup")
        val modern = file("SecureVault/vaults/$vaultId/backups/new.svbackup")
        expect("legacy", legacy, true)
        expect("catalog vault", modern, true)
        expect("canonical normalized source", File(modern.parentFile, "../backups/new.svbackup"), true)
        expect("not a backup", file("SecureVault/vaults/$vaultId/backups/sv.db"), false)
        expect("invalid vault id", file("SecureVault/vaults/not-a-uuid/backups/x.svbackup"), false)
        expect("noncanonical short uuid", file("SecureVault/vaults/1-1-1-1-1/backups/x.svbackup"), false)
        expect("nested child", file("SecureVault/vaults/$vaultId/backups/child/x.svbackup"), false)
        expect("wrong vault level", file("SecureVault/vaults/backups/x.svbackup"), false)
        expect("outside root", file("elsewhere/x.svbackup"), false)
        expect("missing file", File(legacy.parentFile, "missing.svbackup"), false)
        expect("directory", File(legacy.parentFile, "dir.svbackup").apply { mkdirs() }, false)
        val outside = file("outside/hidden.svbackup")
        val link = File(modern.parentFile, "link.svbackup")
        Files.createSymbolicLink(link.toPath(), outside.toPath())
        expect("file symlink escape", link, false)
        val otherId = "cc1ef907-a80a-4dbd-944c-b3d721b30b1e"
        val vaultLink = File(data, "SecureVault/vaults/$otherId")
        val externalVault = File(data, "outside-vault")
        File(externalVault, "backups").mkdirs()
        File(externalVault, "backups/x.svbackup").writeText("synthetic")
        Files.createSymbolicLink(vaultLink.toPath(), externalVault.toPath())
        expect("vault symlink escape", File(vaultLink, "backups/x.svbackup"), false)
        check(legacy.delete())
        check(File(legacy.parentFile, "dir.svbackup").delete())
        check(legacy.parentFile.delete())
        Files.createSymbolicLink(legacy.parentFile.toPath(), outside.parentFile.toPath())
        expect("legacy directory symlink escape", File(legacy.parentFile, outside.name), false)
        // The platform dataDir may itself be a legitimate system alias.
        val alias = File(temp, "data-alias")
        Files.createSymbolicLink(alias.toPath(), data.toPath())
        check(BackupPaths.allows(modern, alias))
        checked++
        println("PASS system dataDir alias")
        println("$checked backup source checks passed")
    } finally {
        temp.deleteRecursively()
    }
}
