//! Direct ingestion of provider archives. Archive members are read into bounded
//! memory; no archive-controlled pathname is ever used for filesystem writes.
use super::import_json::{ArchiveFile, Converted};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::HashSet,
    io::{Cursor, Read},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) const MAX_ARCHIVE: usize = 32 * 1024 * 1024;
const MAX_EXPANDED: usize = 64 * 1024 * 1024;
const MAX_MEMBERS: usize = 10_000;

pub(super) fn decode_base64(value: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err("Archive trop volumineuse".into());
    }
    let bytes = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|_| "Archive Base64 invalide")?,
    );
    if bytes.len() > limit {
        return Err("Archive trop volumineuse".into());
    }
    Ok(bytes)
}

fn read_zip(bytes: &[u8]) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>, String> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "Archive ZIP invalide")?;
    if archive.len() > MAX_MEMBERS
        || archive.has_duplicate_names()
        || archive
            .has_overlapping_entries()
            .map_err(|_| "Structure ZIP invalide")?
    {
        return Err("Archive trop volumineuse, entrées répétées ou recouvrantes".into());
    }
    let mut result = Vec::new();
    let mut names = HashSet::new();
    let mut total = 0usize;
    for index in 0..archive.len() {
        let entry = archive
            .by_index_data(index)
            .map_err(|_| "Entrée ZIP invalide")?;
        let name = entry.name().map_err(|_| "Nom ZIP invalide")?.into_owned();
        let path = name.trim_end_matches('/');
        if entry.enclosed_name().is_none()
            || name.contains(['\\', ':'])
            || path.is_empty()
            || path.split('/').any(|part| {
                part.is_empty() || part == "." || part == ".." || part.chars().any(char::is_control)
            })
            || entry.is_symlink()
            || entry.encrypted()
            || !names.insert(name.clone())
        {
            return Err("Chemin, lien, chiffrement ZIP ou entrée répétée incompatible".into());
        }
        if entry.is_dir() {
            continue;
        }
        if !matches!(
            entry.compression(),
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        ) {
            return Err("Méthode de compression ZIP incompatible".into());
        }
        let size = usize::try_from(entry.size()).map_err(|_| "Taille ZIP invalide")?;
        if size > MAX_ARCHIVE || total.checked_add(size).is_none_or(|n| n > MAX_EXPANDED) {
            return Err("Archive décompressée trop volumineuse".into());
        }
        let mut data = Zeroizing::new(Vec::new());
        archive
            .by_index(index)
            .map_err(|_| "Entrée ZIP illisible")?
            .take(size as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| "Intégrité ZIP invalide")?;
        if data.len() != size {
            return Err("Taille ZIP incohérente".into());
        }
        total += size;
        result.push((name, data));
    }
    Ok(result)
}

/// A PGP export is decrypted by the installed GnuPG implementation. Only the
/// ciphertext is placed in a private temporary file; the password and decrypted
/// JSON travel through pipes, with bounded output and execution time.
#[cfg(desktop)]
async fn decrypt_pgp(data: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if passphrase.contains(['\n', '\r', '\0']) || passphrase.len() > 4096 {
        return Err("Passphrase PGP incompatible".into());
    }
    #[cfg(target_os = "windows")]
    let paths = [
        r"C:\Program Files (x86)\GnuPG\bin\gpg.exe",
        r"C:\Program Files\GnuPG\bin\gpg.exe",
    ];
    #[cfg(not(target_os = "windows"))]
    let paths = [
        "/opt/homebrew/bin/gpg",
        "/usr/local/bin/gpg",
        "/usr/bin/gpg",
    ];
    let program = paths
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .ok_or("GnuPG absent ; installez GnuPG pour ouvrir les exports PGP")?;
    let scratch = crate::sensitive_temp::SensitiveDir::new_in(&std::env::temp_dir())
        .map_err(|_| "Répertoire PGP indisponible")?;
    let source = scratch.path().join("source.pgp");
    std::fs::write(&source, data).map_err(|_| "Archive PGP inaccessible")?;
    let mut command = tokio::process::Command::new(program);
    command
        .arg("--no-options")
        .arg("--homedir")
        .arg(scratch.path())
        .args([
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--no-symkey-cache",
            "--passphrase-fd",
            "0",
            "--status-fd",
            "2",
            "--max-output",
            "33554432",
            "--output",
            "-",
            "--decrypt",
        ])
        .arg(&source)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|_| "GnuPG indisponible")?;
    let mut input = child.stdin.take().ok_or("Entrée GnuPG indisponible")?;
    let output = child.stdout.take().ok_or("Sortie GnuPG indisponible")?;
    let status_output = child.stderr.take().ok_or("Statut GnuPG indisponible")?;
    let task = async {
        input
            .write_all(passphrase.as_bytes())
            .await
            .map_err(|_| "Passphrase GnuPG inaccessible")?;
        input
            .write_all(b"\n")
            .await
            .map_err(|_| "Passphrase GnuPG inaccessible")?;
        drop(input);
        let mut clear = Zeroizing::new(Vec::new());
        let mut diagnostics = Zeroizing::new(Vec::new());
        let mut output = output.take(MAX_ARCHIVE as u64 + 1);
        let mut status_output = status_output.take(65_537);
        tokio::try_join!(
            output.read_to_end(&mut clear),
            status_output.read_to_end(&mut diagnostics)
        )
        .map_err(|_| "Déchiffrement PGP interrompu")?;
        if clear.len() > MAX_ARCHIVE || diagnostics.len() > 65_536 {
            return Err("Export PGP décompressé trop volumineux".into());
        }
        let status = child
            .wait()
            .await
            .map_err(|_| "Déchiffrement PGP interrompu")?;
        let diagnostics = String::from_utf8_lossy(&diagnostics);
        let verified = diagnostics.lines().any(|line| line == "[GNUPG:] GOODMDC")
            || diagnostics
                .lines()
                .filter_map(|line| line.strip_prefix("[GNUPG:] DECRYPTION_INFO "))
                .any(|line| {
                    line.split_ascii_whitespace()
                        .nth(2)
                        .is_some_and(|aead| aead != "0")
                });
        let decrypted = diagnostics
            .lines()
            .any(|line| line == "[GNUPG:] DECRYPTION_OKAY");
        if !status.success() || !decrypted || !verified {
            return Err("Export PGP non authentifié, altéré ou passphrase incorrecte".into());
        }
        Ok(clear)
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), task)
        .await
        .map_err(|_| "Délai de déchiffrement PGP dépassé")?
}
#[cfg(not(desktop))]
async fn decrypt_pgp(_: &[u8], _: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    Err("Le déchiffrement PGP nécessite GnuPG sur ordinateur".into())
}

/// Match only unambiguous references supplied by a provider's manifest.
fn archive_owners(text: &str, entries: &[(String, Zeroizing<Vec<u8>>)]) -> Result<std::collections::HashMap<String, usize>, String> {
    use super::import_json::{list, text as value_text};
    let root = crate::sync_portable::SecretValue(serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| "JSON d’archive invalide")?);
    let mut candidates = std::collections::HashMap::<String, Option<usize>>::new();
    let mut add = |path: String, row: usize| {
        candidates.entry(path).and_modify(|existing| { if *existing != Some(row) { *existing = None; } }).or_insert(Some(row));
    };
    if let Some(items) = root.0["items"].as_array() {
        // Bitwarden's native ZIP uses sanitized item names. Duplicate title
        // suffixes do not identify an item reliably because only items with
        // attachments participate in the provider's naming pass.
        let mut title_rows = std::collections::HashMap::<String,Vec<usize>>::new();
        let mut id_rows = std::collections::HashMap::<&str,Vec<usize>>::new();
        for (row,item) in items.iter().enumerate() {
            let mut sanitized=String::new();
            for c in value_text(&item["name"]).chars(){
                let c=if "/\\><:\"|?*".contains(c){'_'}else{c};
                if c!='_'||!sanitized.ends_with('_'){sanitized.push(c);}
            }
            title_rows.entry(sanitized).or_default().push(row);
            if let Some(id)=item["id"].as_str().filter(|s|!s.is_empty()){id_rows.entry(id).or_default().push(row);}
        }
        for (path,_) in entries {
            let parts:Vec<_>=path.split('/').collect();
            if parts.len()!=3||parts[0]!="attachments"{continue}
            let folder=parts[1];
            let ambiguous_suffix=folder.rsplit_once('_').is_some_and(|(base,n)|n.parse::<usize>().ok().is_some_and(|n| n>0 && title_rows.get(base).is_some_and(|rows| rows.len()>n)));
            if ambiguous_suffix{continue}
            let rows=title_rows.get(folder).into_iter().flatten().chain(id_rows.get(folder).into_iter().flatten()).copied().collect::<HashSet<_>>();
            if rows.len()==1 {add(path.clone(),*rows.iter().next().ok_or("Référence de pièce jointe invalide")?);}
        }
    } else if let Some(accounts) = root.0["accounts"].as_array() {
        let mut row=0;
        for account in accounts { for vault in list(&account["vaults"]) { for item in list(&vault["items"]) {
            let mut pending=vec![item];
            while let Some(value)=pending.pop() {
                if let Some(obj)=value.as_object() {
                    if let Some(path)=obj.get("path").and_then(|v|v.as_str()).filter(|v|v.starts_with("files/")) {
                        if entries.iter().any(|(name,_)|name==path) {add(path.to_owned(),row);}
                    }
                    if let Some(id)=obj.get("documentId").and_then(|v|v.as_str()).filter(|s|!s.is_empty() && !s.contains('/')) {
                        let prefix=format!("files/{id}___");
                        for (path,_) in entries { if path.starts_with(&prefix) { add(path.clone(),row); } }
                    }
                    pending.extend(obj.values());
                } else if let Some(arr)=value.as_array(){ pending.extend(arr); }
            }
            row+=1;
        }}}
    } else if let Some(vaults)=root.0["vaults"].as_object() {
        let mut row=0;
        for vault in vaults.values() { for item in list(&vault["items"]) {
            for file in list(&item["files"]) { if let Some(name)=file.as_str() {
                let name=name.replace(['/', '\\'],"_");
                add(format!("Proton Pass/files/{}",name.trim()),row);
            }}
            row+=1;
        }}
    }
    Ok(candidates.into_iter().filter_map(|(path,row)| row.map(|row|(path,row))).collect())
}

pub(super) async fn convert(
    bytes: &[u8],
    source_password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<Converted, String> {
    if bytes.len() > MAX_ARCHIVE {
        return Err("Archive trop volumineuse".into());
    }
    if bytes.starts_with(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]) {
        return super::import_formats::keepass::kdbx(bytes, source_password, keyfile);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let text = text.trim_start_matches('\u{feff}').trim_start();
        if super::import_formats::dash_encrypted::is_dash(text) {
            let text=Zeroizing::new(text.to_owned());
            let password=Zeroizing::new(source_password.ok_or("Mot de passe DASH requis")?.to_owned());
            return tokio::task::spawn_blocking(move || super::import_formats::dash_encrypted::convert(&text,&password)).await.map_err(|_| "Lecture DASH interrompue".to_owned())?;
        }
        if text.starts_with('{') {
            // Directory picker packs only selected OPVault members into memory.
            let value = crate::sync_portable::SecretValue(serde_json::from_str(text).map_err(|_| "JSON invalide")?);
            if let Some(members) = value.0["opvaultMembers"].as_array() {
                if members.len() > MAX_MEMBERS { return Err("Trop de fichiers OPVault".into()); }
                let mut total = 0usize;
                let mut seen = HashSet::new();
                let mut entries = Vec::new();
                for member in members {
                    let name = member["path"].as_str().ok_or("Chemin OPVault invalide")?;
                    if name.contains(['\\', ':']) || name.split('/').any(|part| part.is_empty() || part=="." || part==".." || part.chars().any(char::is_control)) || !seen.insert(name) { return Err("Chemin OPVault invalide ou répété".into()); }
                    let data = decode_base64(member["data"].as_str().ok_or("Fichier OPVault invalide")?, MAX_ARCHIVE)?;
                    total = total.checked_add(data.len()).filter(|n| *n<=MAX_ARCHIVE).ok_or("OPVault trop volumineux")?;
                    entries.push((name.to_owned(),data));
                }
                let password = Zeroizing::new(source_password.ok_or("Mot de passe OPVault requis")?.to_owned());
                return tokio::task::spawn_blocking(move || super::import_formats::opvault::convert(&entries,&password)).await.map_err(|_| "Lecture OPVault interrompue".to_owned())?;
            }
            drop(value);
            let text = Zeroizing::new(text.to_owned());
            let password = Zeroizing::new(source_password.unwrap_or_default().to_owned());
            return tokio::task::spawn_blocking(move || super::import_formats::bitwarden_encrypted::convert(&text, &password))
                .await.map_err(|_| "Lecture JSON interrompue".to_owned())?;
        }
    }
    if !bytes.starts_with(b"PK\x03\x04") && !bytes.starts_with(b"PK\x05\x06") {
        let clear = decrypt_pgp(
            bytes,
            source_password.ok_or("Passphrase de l’export PGP requise")?,
        )
        .await?;
        let text = std::str::from_utf8(&clear).map_err(|_| "JSON PGP invalide")?;
        let mut result = super::import_json::convert(text)?;
        if result.label != "Proton Pass JSON" {
            return Err("Le document PGP n’est pas un export Proton Pass".into());
        }
        result.label = "Proton Pass PGP";
        return Ok(result);
    }
    let entries = read_zip(bytes)?;
    if entries.iter().any(|(name,_)|name=="default/profile.js"||name.ends_with("/default/profile.js")) {
        let password=Zeroizing::new(source_password.ok_or("Mot de passe OPVault requis")?.to_owned());
        return tokio::task::spawn_blocking(move ||super::import_formats::opvault::convert(&entries,&password)).await.map_err(|_| "Lecture OPVault interrompue".to_owned())?;
    }
    let metadata = entries
        .iter()
        .filter(|(name, _)| {
            matches!(
                name.as_str(),
                "export.data" | "data.json" | "Proton Pass/data.json" | "Proton Pass/data.pgp"
            )
        })
        .collect::<Vec<_>>();
    if metadata.len() > 1 {
        return Err("Plusieurs métadonnées de coffre dans la même archive".into());
    }
    let mut owner_rows = std::collections::HashMap::new();
    let mut converted = if let Some((name, data)) = metadata.first() {
        let clear = if name.ends_with(".pgp") {
            decrypt_pgp(
                data,
                source_password.ok_or("Passphrase de l’export Proton Pass requise")?,
            )
            .await?
        } else {
            Zeroizing::new(data.to_vec())
        };
        let text = std::str::from_utf8(&clear).map_err(|_| "JSON d’archive invalide")?;
        owner_rows = archive_owners(text, &entries)?;
        let mut result = super::import_json::convert(text)?;
        if name.ends_with(".pgp") && result.label != "Proton Pass JSON" {
            return Err("Le document PGP n’est pas un export Proton Pass".into());
        }
        result.label = match result.label {
            "Bitwarden JSON" => "Bitwarden ZIP",
            "1Password 1PUX (export.data)" => "1Password 1PUX",
            "Proton Pass JSON" if name.ends_with(".pgp") => "Proton Pass ZIP chiffré",
            "Proton Pass JSON" => "Proton Pass ZIP",
            _ => return Err("Archive fournisseur incompatible".into()),
        };
        result
    } else if entries.iter().any(|(name, _)| {
        matches!(
            name.rsplit('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "credentials.csv" | "securenotes.csv" | "secure_notes.csv"
        )
    }) {
        super::import_formats::dashlane::archive(&entries)?
    } else {
        return Err("Archive ZIP de fournisseur non reconnue".into());
    };
    // Archive path preserves the provenance of external attachments even
    // where the source item has no compatible native attachment relation.
    for (name, bytes) in entries {
        let parts = name.split('/').collect::<Vec<_>>();
        let prefix = if parts.first() == Some(&"attachments") || parts.first() == Some(&"files") {
            1
        } else if parts.starts_with(&["Proton Pass", "files"]) {
            2
        } else {
            continue;
        };
        if parts.len() <= prefix {
            continue;
        }
        let filename = parts.last().copied().unwrap_or("");
        let filename = if converted.label == "1Password 1PUX" && owner_rows.contains_key(&name) {filename.split_once("___").map(|(_,name)|name).unwrap_or(filename)} else {filename};
        if !crate::commands::files::valid_export_name(filename) {
            converted
                .warnings
                .push("Nom de pièce jointe incompatible".into());
            continue;
        }
        let mut folders = vec![
            "Pièces jointes importées".to_owned(),
            converted.label.to_owned(),
        ];
        folders.extend(
            parts[prefix..parts.len() - 1]
                .iter()
                .map(|s| (*s).to_owned()),
        );
        converted.files.push(ArchiveFile {
            owner_row: owner_rows.get(&name).copied(),
            name: filename.to_owned(),
            folders,
            bytes,
        });
    }
    let unmatched=converted.files.iter().filter(|f|f.owner_row.is_none()).count();
    if unmatched>0 { converted.warnings.push(format!("{unmatched} fichier(s) sans référence source certaine, conservés dans Pièces jointes importées")); }
    Ok(converted)
}

pub(super) async fn import_files(
    db: &crate::database::Database,
    key: &crate::secure_key::SecureKey,
    user: i64,
    dir: &Path,
    files: Vec<ArchiveFile>,
    owners: &std::collections::HashMap<usize, crate::imported_attachments::Owner>,
    report: &mut super::csv_io::ImportCsvResponse,
) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    crate::vault::private_directory(dir)?;
    let mut catalog = {
        let mut conn = db.pool.acquire().await.map_err(|_| "Coffre indisponible")?;
        crate::folder_store::load(&mut conn, key, user).await?
    };
    // Files are processed transactionally one by one. The existing authenticated
    // file metadata and plaintext digest identify duplicates within their folder.
    let mut existing = db
        .get_secure_files(user)
        .await
        .map_err(|_| "Fichiers indisponibles")?;
    for (index, file) in files.into_iter().enumerate() {
        let owner = file.owner_row.and_then(|row| owners.get(&row).copied());
        if file.owner_row.is_some() && owner.is_none() { report.incompatibilities.push(format!("Fichier {} : fiche source ignorée ou incompatible", index+1)); }
        let checkpoint = catalog.len();
        let result = async {
            let mut tx = db.pool.begin().await.map_err(|_| "Coffre indisponible")?;
            let path = file.folders.iter().map(String::as_str).collect::<Vec<_>>();
            let folder = crate::folder_store::ensure_path_cached(&mut tx, key, user, &path, &mut catalog).await?;
            let folder = folder.filter(|id| id != crate::folder_store::DEFAULT_FOLDER);
            let hash = hex::encode(Sha256::digest(file.bytes.as_slice()));
            for candidate in &existing {
                if candidate.file_size != file.bytes.len() as i64 { continue; }
                if crate::file_catalog::read_metadata(candidate, key)?.filename != file.name { continue; }
                if crate::folder_store::membership(&mut tx, key, user, "secure_files", candidate.id).await? != folder { continue; }
                let raw = serde_json::to_value(candidate).map_err(|_| "Fichier invalide")?;
                let (actual, _) = crate::sync_blobs::native_hash(&raw, key, dir, Default::default())?;
                if actual == hash {
                    if let Some(owner) = owner { crate::imported_attachments::link(&mut tx,key,user,candidate.id,owner).await?; crate::file_catalog::bind_in_transaction(&mut tx,key,candidate.id,user,&file.name).await?; }
                    tx.commit().await.map_err(|_| "Coffre indisponible")?;
                    return Ok::<_, String>(None);
                }
            }
            let output = dir.join(format!("import-{}.senc", uuid::Uuid::new_v4()));
            let (size, integrity) = super::files::publish_new_file(&output, |writer| {
                crate::crypto::encrypt_file_stream_with_hash(key, &mut Cursor::new(file.bytes.as_slice()), writer, 0).map_err(|_| "Chiffrement du fichier impossible".into())
            })?;
            let mut staged = crate::sync_blobs::Prepared { path: output.clone(), committed: false };
            let id = sqlx::query("INSERT INTO secure_files(user_id,filename,file_path,file_size,mime_type,integrity_hash) VALUES(?,'',?,?,NULL,?)")
                .bind(user).bind(output.to_str().ok_or("Chemin invalide")?).bind(i64::try_from(size).map_err(|_| "Taille invalide")?).bind(integrity)
                .execute(&mut *tx).await.map_err(|_| "Enregistrement du fichier impossible")?.last_insert_rowid();
            crate::file_catalog::bind_in_transaction(&mut tx, key, id, user, &file.name).await?;
            crate::folder_store::assign(&mut tx, key, user, "secure_files", id, folder.as_deref()).await?;
            if let Some(owner) = owner { crate::imported_attachments::link(&mut tx,key,user,id,owner).await?; crate::file_catalog::bind_in_transaction(&mut tx,key,id,user,&file.name).await?; }
            let row: crate::database::SecureFile = sqlx::query_as("SELECT * FROM secure_files WHERE id=? AND user_id=?").bind(id).bind(user).fetch_one(&mut *tx).await.map_err(|_| "Fichier introuvable")?;
            #[cfg(unix)]
            std::fs::File::open(dir).and_then(|file| file.sync_all()).map_err(|_| "Publication du fichier impossible")?;
            staged.committed = true;
            tx.commit().await.map_err(|_| "Coffre indisponible")?;
            Ok(Some(row))
        }.await;
        match result {
            Ok(Some(row)) => {
                existing.push(row);
                report.imported_files += 1;
            }
            Ok(None) => report.duplicate_files += 1,
            Err(error) => {
                catalog.truncate(checkpoint);
                report.error_count += 1;
                report
                    .errors
                    .push(format!("Fichier {} : {error}", index + 1));
            }
        }
    }
    crate::commands::notes::recover_files(db, dir).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in entries {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    const PROTON: &str = r#"{"version":"1.44.1","vaults":{"v":{"name":"Vault","folders":[{"folderId":"parent","parentFolderId":null,"name":"Work"},{"folderId":"child","parentFolderId":"parent","name":"Project"}],"items":[{"folderId":"child","data":{"metadata":{"name":"Synthetic Proton","note":"test"},"type":"login","content":{"itemUsername":"alice","password":"fixture-only","totpUri":"JBSWY3DPEHPK3PXP","urls":["https://example.test"]}},"files":["document.txt"]}]}}}"#;

    #[tokio::test]
    async fn direct_zip_provider_detection_preserves_metadata_and_binary_files() {
        let one = br#"{"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[{"categoryUuid":"001","overview":{"title":"Fixture"},"details":{"loginFields":[{"designation":"username","value":"a"},{"designation":"password","value":"synthetic"}]}}]}]}]}"#;
        let result = convert(
            &zip_fixture(&[
                ("export.data", one),
                ("files/document.txt", b"file fixture"),
            ]),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.label, "1Password 1PUX");
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].bytes.as_slice(), b"file fixture");
        let credentials = b"title,username,password,url,notes,category,otp\nDashlane,a,synthetic,https://example.test,note,Work,JBSWY3DPEHPK3PXP";
        let notes = b"title,note\nSecure note,private fixture";
        let result = convert(
            &zip_fixture(&[
                ("credentials.csv", credentials),
                ("securenotes.csv", notes),
                ("ids.csv", b"title\nfixture"),
            ]),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.label, "Dashlane ZIP");
        assert!(result.csv.contains("JBSWY3DPEHPK3PXP"));
        assert!(result.csv.contains("Secure note"));
        assert_eq!(result.warnings.len(), 1);
        let result = convert(
            &zip_fixture(&[
                ("Proton Pass/data.json", PROTON.as_bytes()),
                ("Proton Pass/files/document.txt", b"document"),
            ]),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.label, "Proton Pass ZIP");
        assert!(result
            .folders
            .iter()
            .any(|p| p == &["Vault", "Work", "Project"]));
        assert!(result.csv.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(result.files[0].bytes.as_slice(), b"document");
        assert!(read_zip(&zip_fixture(&[("../outside", b"invalid")])).is_err());
        let mut repeated = zip_fixture(&[("data.json", b"a"), ("datu.json", b"b")]);
        for i in 0..repeated.len().saturating_sub(9) {
            if &repeated[i..i + 9] == b"datu.json" {
                repeated[i + 3] = b'a';
            }
        }
        assert!(read_zip(&repeated).is_err());
    }

    #[tokio::test]
    async fn public_keepass_databases_open_with_password_and_keyfile_and_reject_tampering() {
        const KDBX3: &[u8] =
            include_bytes!("../../../tests/fixtures/keepass/test_db_kdbx3_with_attachments.kdbx");
        const KDBX4: &[u8] = include_bytes!(
            "../../../tests/fixtures/keepass/test_db_kdbx4_with_password_argon2id.kdbx"
        );
        const KDBX41: &[u8] =
            include_bytes!("../../../tests/fixtures/keepass/test_db_kdbx41_features.kdbx");
        const KEY_DATABASE: &[u8] =
            include_bytes!("../../../tests/fixtures/keepass/test_db_kdbx4_with_keyfile_v2.kdbx");
        const KEY: &[u8] =
            include_bytes!("../../../tests/fixtures/keepass/test_db_kdbx4_with_keyfile_v2.keyx");
        let result = convert(KDBX3, Some("demopass"), None).await.unwrap();
        assert!(result
            .files
            .iter()
            .any(|f| f.name == "a.txt" && f.bytes.as_slice() == b"alpha"));
        assert!(!convert(KDBX4, Some("demopass"), None)
            .await
            .unwrap()
            .folders
            .is_empty());
        assert!(convert(KDBX41, Some("demopass"), None).await.is_ok());
        assert!(convert(KEY_DATABASE, Some("demopass"), Some(KEY))
            .await
            .is_ok());
        assert!(convert(KEY_DATABASE, Some("demopass"), None).await.is_err());
        assert!(convert(KDBX4, Some("wrong"), None).await.is_err());
        assert!(convert(&KDBX4[..KDBX4.len() - 1], Some("demopass"), None)
            .await
            .is_err());
        let mut tampered = KDBX4.to_vec();
        let index = tampered.len() / 2;
        tampered[index] ^= 1;
        assert!(convert(&tampered, Some("demopass"), None).await.is_err());
        // An undersized numeric header field must be rejected before any
        // byteorder integer read or cryptographic key derivation.
        let mut malformed = KDBX4[..12].to_vec();
        malformed.extend_from_slice(&[3, 1, 0, 0, 0, 0]);
        assert!(convert(&malformed, Some("demopass"), None).await.is_err());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "Requires an installed GnuPG executable; run on a qualified desktop"]
    async fn real_gnupg_symmetric_archive_requires_valid_passphrase_and_integrity() {
        let program = [
            "/opt/homebrew/bin/gpg",
            "/usr/local/bin/gpg",
            "/usr/bin/gpg",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("GnuPG required for this integration test");
        let scratch = crate::sensitive_temp::SensitiveDir::new_in(&std::env::temp_dir()).unwrap();
        let source = scratch.path().join("fixture.json");
        let encrypted = scratch.path().join("fixture.pgp");
        std::fs::write(&source, PROTON).unwrap();
        let status = std::process::Command::new(program)
            .arg("--no-options")
            .arg("--homedir")
            .arg(scratch.path())
            .args([
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "synthetic-source-password",
                "--cipher-algo",
                "AES256",
                "--no-symkey-cache",
                "--output",
            ])
            .arg(&encrypted)
            .arg("--symmetric")
            .arg(&source)
            .output()
            .unwrap();
        assert!(status.status.success());
        let pgp = std::fs::read(encrypted).unwrap();
        let zip = zip_fixture(&[("Proton Pass/data.pgp", &pgp)]);
        let result = convert(&zip, Some("synthetic-source-password"), None)
            .await
            .unwrap();
        assert_eq!(result.label, "Proton Pass ZIP chiffré");
        assert!(result.csv.contains("Synthetic Proton"));
        assert!(convert(&zip, Some("wrong"), None).await.is_err());
    }
}

#[cfg(test)]
mod encrypted_provider_tests {
    use super::*;
    #[tokio::test]
    async fn account_restricted_and_tampering_are_handled() {
        let raw=include_bytes!("../../../tests/fixtures/encrypted-imports/synthetic-account-restricted.json");
        let key=STANDARD.encode((0u8..64).collect::<Vec<_>>());
        let result=convert(raw,Some(&key),None).await.unwrap();
        assert!(result.csv.contains("restricted synthetic password"));
        assert_eq!(result.label,"Bitwarden JSON lié au compte");
        let mut tampered:serde_json::Value=serde_json::from_slice(raw).unwrap();
        tampered["items"][0]["login"]["password"]="2.invalid|invalid|invalid".into();
        assert!(convert(&serde_json::to_vec(&tampered).unwrap(),Some(&key),None).await.is_err());
        let mut excess:serde_json::Value=serde_json::from_slice(include_bytes!("../../../tests/fixtures/encrypted-imports/bitwarden_encrypted_argon2id_export.json")).unwrap();
        excess["kdfMemory"]=99999.into();
        assert!(convert(&serde_json::to_vec(&excess).unwrap(),Some("a"),None).await.is_err());
    }

    #[tokio::test]
    async fn encrypted_provider_reference_fixtures_open_and_wrong_passwords_fail() {
        for (bytes, label) in [
            (include_bytes!("../../../tests/fixtures/encrypted-imports/bitwarden_encrypted_export.json").as_slice(),"Bitwarden JSON chiffré"),
            (include_bytes!("../../../tests/fixtures/encrypted-imports/bitwarden_encrypted_argon2id_export.json").as_slice(),"Bitwarden JSON chiffré"),
            (include_bytes!("../../../tests/fixtures/encrypted-imports/keepassxc-opvault.zip").as_slice(),"1Password OPVault"),
            (include_bytes!("../../../tests/fixtures/encrypted-imports/synthetic-argon2d.dash").as_slice(),"Dashlane DASH"),
            (include_bytes!("../../../tests/fixtures/encrypted-imports/synthetic-pbkdf2.dash").as_slice(),"Dashlane DASH"),
        ] {
            let result=convert(bytes,Some("a"),None).await.unwrap_or_else(|e|panic!("{label}: {e}"));
            assert_eq!(result.label,label);
            assert!(result.csv.lines().count()>1);
            assert!(convert(bytes,Some("wrong"),None).await.is_err());
            if label=="1Password OPVault" {assert!(result.csv.contains("KeePassXC"));assert!(result.csv.contains("opvault"));assert!(!result.files.is_empty());assert!(result.files.iter().all(|f|f.owner_row.is_some()));assert!(result.files.iter().any(|f|f.bytes.as_slice()==b"attachment"));}
            if label=="Dashlane DASH" {assert!(result.csv.contains("synth&secret"));assert!(result.csv.contains("a & b"));assert!(result.folders.iter().any(|p|p==&["Work"]));}
        }
    }
}

#[cfg(test)]
mod attachment_mapping_tests {
    use super::*;
    #[test]
    fn external_attachment_reference_mapping_is_unambiguous() {
        let members=[("attachments/Unique/a.txt".to_owned(),Zeroizing::new(vec![1])),("attachments/Collision/b.txt".to_owned(),Zeroizing::new(vec![2])),("attachments/Collision_1/c.txt".to_owned(),Zeroizing::new(vec![3]))];
        let result=archive_owners(r#"{"items":[{"name":"Unique"},{"name":"Collision"},{"name":"Collision"},{"name":"Collision_1"}]}"#,&members).unwrap();
        assert_eq!(result.len(),1);assert_eq!(result["attachments/Unique/a.txt"],0);
        let members=[("files/abcd___scan.pdf".to_owned(),Zeroizing::new(vec![1]))];
        assert_eq!(archive_owners(r#"{"accounts":[{"vaults":[{"items":[{"details":{"documentAttributes":{"documentId":"abcd"}}}]}]}]}"#,&members).unwrap()["files/abcd___scan.pdf"],0);
        let members=[("Proton Pass/files/document.123.pdf".to_owned(),Zeroizing::new(vec![1]))];
        assert_eq!(archive_owners(r#"{"vaults":{"v":{"items":[{"files":["document.123.pdf"]}]}}}"#,&members).unwrap()["Proton Pass/files/document.123.pdf"],0);
    }
}
