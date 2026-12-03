//! Human presentation of the already authorized response. Never fetches data or
//! changes the native reveal policy. JSON remains a separate, lossless protocol.
use super::model::Reply;
use serde_json::Value;
use std::io::{self, Write};
use unicode_width::UnicodeWidthStr;
use zeroize::Zeroizing;

// Untrusted vault names, fields and errors must never emit terminal commands,
// forged lines or invisible direction changes. No heap copy of secret strings.
fn text(out: &mut impl Write, value: &str) -> io::Result<()> {
    for ch in value.chars() {
        match ch {
            '\n' => out.write_all(b"\\n")?,
            '\r' => out.write_all(b"\\r")?,
            '\t' => out.write_all(b"\\t")?,
            '\\' => out.write_all(b"\\\\")?,
            ch if ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}') =>
            {
                write!(out, "\\u{{{:x}}}", ch as u32)?;
            }
            ch => {
                let mut bytes = [0; 4];
                out.write_all(ch.encode_utf8(&mut bytes).as_bytes())?;
            }
        }
    }
    Ok(())
}

fn label(key: &str) -> &str {
    match key {
        "id" => "Identifiant",
        "name" | "vault_name" | "key_name" | "file_name" => "Nom",
        "title" => "Titre",
        "username" | "user_name" => "Utilisateur",
        "email" => "E-mail",
        "url" => "Adresse",
        "category" => "Catégorie",
        "password" => "Mot de passe",
        "body" => "Contenu",
        "notes" => "Notes",
        "items" => "Éléments",
        "vaults" => "Coffres",
        "total" => "Total",
        "count" => "Nombre",
        "selected" | "active" => "Sélectionné",
        "selected_vault_id" | "active_vault_id" | "active_vault" => "Coffre actif",
        "vault_id" => "Coffre",
        "context" => "Contexte",
        "generation" => "Génération",
        "authenticated" => "Authentifié",
        "locked" => "Verrouillé",
        "deleted" => "Supprimé",
        "enabled" => "Activé",
        "running" => "En cours",
        "session_on_disk" => "Session sur disque",
        "scope" => "Portée",
        "created_at" => "Créé le",
        "updated_at" | "modified_at" => "Modifié le",
        "expires_at" => "Expiration",
        "remaining_seconds" | "seconds_remaining" => "Secondes restantes",
        "revision" => "Révision",
        "kind" | "key_type" => "Type",
        "algorithm" => "Algorithme",
        "code" => "Code",
        "issuer" => "Émetteur",
        "account" => "Compte",
        "period" => "Période (s)",
        "digits" => "Chiffres",
        "secret_uri" | "totp_secret" => "Secret TOTP",
        "card_number" => "Numéro de carte",
        "cardholder_name" | "card_holder" => "Titulaire",
        "cvv" => "CVV",
        "document_number" => "Numéro de document",
        "key_data" | "private_key" => "Clé privée",
        "public_key" | "openssh" => "Clé publique",
        "fingerprint" => "Empreinte",
        "keys" => "Clés",
        "endpoint" => "Point d’accès",
        "pending" | "requests" => "Demandes en attente",
        "max_signatures" => "Budget de signatures",
        "signatures_remaining" => "Signatures restantes",
        "without_confirmation" => "Sans confirmation",
        "ssh" => "Usage SSH",
        "git" => "Usage Git",
        "backup_path" => "Sauvegarde",
        "path" | "file_path" => "Chemin",
        "size" | "file_size" => "Taille (octets)",
        "attachment" => "Pièce jointe",
        "csv_content" => "Contenu CSV",
        "peers" => "Appareils",
        "conflicts" => "Conflits",
        "versions" => "Versions",
        "status" => "État",
        "error" => "Erreur",
        "message" => "Message",
        "repository" => "Dépôt",
        "command" => "commande",
        _ => key,
    }
}

fn indent(out: &mut impl Write, depth: usize) -> io::Result<()> {
    for _ in 0..depth {
        out.write_all(b"  ")?;
    }
    Ok(())
}

fn scalar(out: &mut impl Write, value: &Value) -> io::Result<()> {
    match value {
        Value::Null => out.write_all("—".as_bytes()),
        Value::Bool(value) => out.write_all(if *value { b"oui" } else { b"non" }),
        Value::Number(value) => write!(out, "{value}"),
        Value::String(value) if value.is_empty() => out.write_all("(vide)".as_bytes()),
        Value::String(value) => text(out, value),
        _ => unreachable!("scalar only"),
    }
}

// Only flat record lists become tables. Detailed/nested records keep their
// existing layout, and the authorized Reply remains the only data source.
fn table<W: Write>(out: &mut W, items: &[Value], depth: usize) -> io::Result<bool> {
    if items.is_empty()
        || !items.iter().all(|item| {
            item.as_object().is_some_and(|fields| {
                !fields.is_empty() && fields.values().all(|v| !v.is_object() && !v.is_array())
            })
        })
    {
        return Ok(false);
    }
    let priority = [
        "id", "title", "name", "key_name", "username", "category", "url",
    ];
    let keys: std::collections::BTreeSet<&str> = items
        .iter()
        .flat_map(|item| item.as_object().unwrap().keys().map(String::as_str))
        .collect();
    let keys: Vec<&str> = priority
        .iter()
        .copied()
        .filter(|key| keys.contains(key))
        .chain(keys.iter().copied().filter(|key| !priority.contains(key)))
        .collect();
    let cell = |value: &Value| -> io::Result<Zeroizing<String>> {
        let mut bytes = Zeroizing::new(Vec::new());
        scalar(&mut *bytes, value)?;
        Ok(Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *bytes))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        ))
    };
    let mut headers = Zeroizing::new(Vec::new());
    for key in &keys {
        let mut bytes = Vec::new();
        text(&mut bytes, label(key))?;
        headers.push(
            String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
    }
    let mut widths: Vec<usize> = headers.iter().map(|s| s.width().min(48)).collect();
    for item in items {
        for (index, key) in keys.iter().enumerate() {
            widths[index] = widths[index].max(cell(&item[key])?.width().min(48));
        }
    }
    let print_row = |out: &mut W, cells: &[String]| -> io::Result<()> {
        indent(out, depth)?;
        out.write_all(b"|")?;
        for (value, width) in cells.iter().zip(&widths) {
            out.write_all(b" ")?;
            let mut end = value.len();
            if value.width() > *width || value.len() > 512 {
                end = 0;
                // Also bound invisible combining marks and prefix width work.
                for (start, ch) in value.char_indices().take(256) {
                    let next = start + ch.len_utf8();
                    if next > 512 || value[..next].width() + 1 > *width {
                        break;
                    }
                    end = next;
                }
            }
            out.write_all(value[..end].as_bytes())?;
            let clipped = end < value.len();
            if clipped {
                out.write_all("…".as_bytes())?;
            }
            for _ in value[..end].width() + usize::from(clipped)..*width {
                out.write_all(b" ")?;
            }
            out.write_all(b" |")?;
        }
        out.write_all(b"\n")
    };
    print_row(out, &headers)?;
    indent(out, depth)?;
    out.write_all(b"+")?;
    for width in &widths {
        for _ in 0..width + 2 {
            out.write_all(b"-")?;
        }
        out.write_all(b"+")?;
    }
    out.write_all(b"\n")?;
    for item in items {
        let mut cells = Zeroizing::new(Vec::new());
        for key in &keys {
            cells.push(std::mem::take(&mut *cell(&item[key])?));
        }
        print_row(out, &cells)?;
    }
    Ok(true)
}

fn value(out: &mut impl Write, data: &Value, depth: usize) -> io::Result<()> {
    match data {
        Value::Object(fields) if !fields.is_empty() => {
            // Put identity first so long records remain easy to scan.
            let first = ["id", "title", "name", "key_name"];
            for key in first
                .iter()
                .copied()
                .filter(|key| fields.contains_key(*key))
                .chain(
                    fields
                        .keys()
                        .map(String::as_str)
                        .filter(|key| !first.contains(key)),
                )
            {
                let item = &fields[key];
                indent(out, depth)?;
                text(out, label(key))?;
                out.write_all(b" :")?;
                if (item.is_object() || item.is_array())
                    && !item.as_object().is_some_and(|o| o.is_empty())
                    && !item.as_array().is_some_and(|a| a.is_empty())
                {
                    out.write_all(b"\n")?;
                    value(out, item, depth + 1)?;
                } else {
                    out.write_all(b" ")?;
                    if item.is_array() || item.is_object() {
                        out.write_all("Aucun élément.\n".as_bytes())?;
                    } else {
                        scalar(out, item)?;
                        out.write_all(b"\n")?;
                    }
                }
            }
            Ok(())
        }
        Value::Array(items) if !items.is_empty() => {
            if table(out, items, depth)? {
                return Ok(());
            }
            for (index, item) in items.iter().enumerate() {
                indent(out, depth)?;
                if item.is_object() || item.is_array() {
                    writeln!(out, "[{}]", index + 1)?;
                    value(out, item, depth + 1)?;
                } else {
                    out.write_all(b"- ")?;
                    scalar(out, item)?;
                    out.write_all(b"\n")?;
                }
            }
            Ok(())
        }
        Value::Object(_) | Value::Array(_) => {
            indent(out, depth)?;
            out.write_all("Aucun élément.\n".as_bytes())
        }
        data => {
            indent(out, depth)?;
            scalar(out, data)?;
            out.write_all(b"\n")
        }
    }
}

pub(super) fn human(out: &mut impl Write, reply: &Reply) -> io::Result<()> {
    if let Some(error) = &reply.error {
        write!(out, "Erreur ({}) : ", error.code)?;
        text(out, &error.message)?;
        return out.write_all(b"\n");
    }
    if reply.data.is_null() {
        out.write_all("Opération réussie.\n".as_bytes())
    } else {
        value(out, &reply.data, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flat_lists_are_tables_with_french_columns_and_a_total() {
        let reply = Reply::result(Ok(json!({"items":[
            {"id":2,"title":"Test","category":null,"url":null,"username":null},
            {"id":8,"title":"Exemple","category":"Email","url":"https://example.test/","username":"synthetic@example.test"}
        ],"total":179})));
        let mut out = Vec::new();
        human(&mut out, &reply).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("| Identifiant |"), "{rendered}");
        assert!(rendered.contains("Catégorie"));
        assert!(rendered
            .lines()
            .any(|l| l.contains("| 2 ") && l.contains("Test") && l.contains('—')));
        assert!(rendered
            .lines()
            .any(|l| l.contains("| 8 ") && l.contains("synthetic@example.test")));
        assert!(rendered.contains("Total : 179"));
        assert!(!rendered.contains("[1]"));
    }

    #[test]
    fn tables_keep_later_columns_and_do_not_emit_terminal_commands() {
        let reply = Reply::result(Ok(json!([
            {"id":1,"title":"📥 Transfert"},
            {"id":2,"title":"漢字","username":"e\u{301}xemple","category":"\u{1b}]52;c;bad\u{7}\nforged"},
            {"id":3,"title":"x".repeat(1000)}
        ])));
        let original = reply.encode().unwrap();
        let mut out = Vec::new();
        human(&mut out, &reply).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Utilisateur") && rendered.contains("e\u{301}xemple"));
        assert!(rendered.contains('…'));
        assert!(!rendered.contains(['\u{1b}', '\u{7}']));
        assert!(rendered.lines().filter(|l| l.starts_with('|')).count() >= 4);
        let widths: Vec<_> = rendered.lines().map(UnicodeWidthStr::width).collect();
        assert!(widths.iter().all(|w| *w == widths[0]), "{rendered}");
        assert_eq!(*original, *reply.encode().unwrap());
    }

    #[test]
    fn table_cells_bound_invisible_combining_input_and_report_broken_pipes() {
        let reply = Reply::result(Ok(json!([{"title":"\u{301}".repeat(60_000)}])));
        let mut out = Vec::new();
        human(&mut out, &reply).unwrap();
        assert!(
            out.len() < 2048,
            "combining input expanded to {} bytes",
            out.len()
        );
        assert!(String::from_utf8(out).unwrap().contains('…'));
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(human(&mut Broken, &reply).is_err());
    }

    #[test]
    fn human_renders_records_lists_empty_values_and_success_without_json_envelope() {
        let reply = Reply::result(Ok(
            json!({"items":[{"id":7,"title":"Exemple","enabled":true,"attachment":{"name":"a.txt"}}],"total":1}),
        ));
        let mut out = Vec::new();
        human(&mut out, &reply).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Identifiant : 7\n"));
        assert!(text.contains("Titre : Exemple\n"));
        assert!(text.contains("Activé : oui\n"));
        assert!(text.contains("Pièce jointe :\n"));
        assert!(!text.contains("\"ok\"") && !text.contains('{'));
        for (data, expected) in [
            (json!([]), "Aucun élément."),
            (Value::Null, "Opération réussie."),
        ] {
            let mut out = Vec::new();
            human(&mut out, &Reply::result(Ok(data))).unwrap();
            assert!(String::from_utf8(out).unwrap().contains(expected));
        }
    }

    #[test]
    fn untrusted_keys_values_and_errors_cannot_control_the_terminal() {
        let attack = "\x1b]52;c;payload\x07\r\n\t\u{202e}\u{009b}";
        for reply in [
            Reply::result(Ok(json!({attack:attack}))),
            Reply::result(Err(super::super::model::Failure {
                code: 3,
                message: attack.into(),
            })),
        ] {
            let mut out = Vec::new();
            human(&mut out, &reply).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains(['\x1b', '\x07', '\r', '\t', '\u{202e}', '\u{009b}']));
            assert!(text.contains("\\u{1b}") && text.contains("\\n"));
        }
    }

    #[test]
    fn human_does_not_mutate_authorized_data_or_json_and_propagates_broken_pipe() {
        let reply = Reply::result(Ok(json!({"password":"synthetic\\path\nonly"})));
        let before = reply.encode().unwrap();
        let mut out = Vec::new();
        human(&mut out, &reply).unwrap();
        assert_eq!(*before, *reply.encode().unwrap());
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("synthetic\\\\path\\nonly"));
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(human(&mut Broken, &reply).is_err());
    }
}
