//! Dashlane Secured Export, flexible encryption version 1.
use super::super::import_json::{encode_csv, write_header, Converted};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use quick_xml::{events::Event, Reader};
use ring::{hmac, pbkdf2};
use sha2::{Digest, Sha512};
use std::{collections::HashMap, io::Read, num::NonZeroU32};
use zeroize::Zeroizing;
const INVALID: &str = "Archive DASH invalide, altérée ou mot de passe incorrect";
fn marker(line: &str, words: &[&str]) -> bool {
    let line = line.trim();
    line.starts_with("----")
        && line.ends_with("----")
        && line
            .trim_matches('-')
            .split_whitespace()
            .eq(words.iter().copied())
}

pub(in crate::commands) fn is_dash(input: &str) -> bool {
    input
        .lines()
        .next()
        .is_some_and(|line| marker(line, &["Dashlane", "Secured", "Export"]))
}

fn part<'a>(input: &mut &'a [u8]) -> Result<&'a str, String> {
    let n = input
        .iter()
        .take(128)
        .position(|&b| b == b'$')
        .ok_or(INVALID)?;
    let s = std::str::from_utf8(&input[..n]).map_err(|_| INVALID)?;
    *input = &input[n + 1..];
    Ok(s)
}
fn number(input: &mut &[u8], max: u32) -> Result<u32, String> {
    part(input)?
        .parse::<u32>()
        .ok()
        .filter(|&n| n > 0 && n <= max)
        .ok_or_else(|| INVALID.into())
}
fn decrypt(input: &str, password: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut lines = input.lines().map(str::trim);
    if !lines
        .next()
        .is_some_and(|line| marker(line, &["Dashlane", "Secured", "Export"]))
    {
        return Err(INVALID.into());
    }
    let mut encoded = Zeroizing::new(String::new());
    let mut found = false;
    let mut ended = false;
    for line in lines {
        if marker(line, &["Data", "BEGIN"]) {
            if found {
                return Err(INVALID.into());
            }
            found = true;
            continue;
        }
        if marker(line, &["Data", "END"]) {
            if !found || ended {
                return Err(INVALID.into());
            }
            ended = true;
            continue;
        }
        if found && !ended {
            encoded.push_str(line);
        }
    }
    if !found || !ended {
        return Err(INVALID.into());
    }
    let raw = super::super::import_archive::decode_base64(&encoded, 32 * 1024 * 1024)?;
    let mut data = raw.as_slice();
    if part(&mut data)? != "" || part(&mut data)? != "1" {
        return Err(INVALID.into());
    }
    let algo = part(&mut data)?;
    let salt_len = number(&mut data, 128)? as usize;
    if salt_len < 8 {
        return Err(INVALID.into());
    }
    let iterations = number(&mut data, 5_000_000)?;
    let mut memory = 0;
    let mut lanes = 0;
    let mut hash = "";
    match algo {
        "argon2d" => {
            memory = number(&mut data, 256 * 1024)?;
            lanes = number(&mut data, 8)?;
            if u64::from(memory) * u64::from(iterations) > 2 * 1024 * 1024 {
                return Err("KDF DASH excessif".into());
            }
        }
        "pbkdf2" => hash = part(&mut data)?,
        _ => return Err(INVALID.into()),
    }
    if part(&mut data)? != "aes256"
        || part(&mut data)? != "cbchmac"
        || number(&mut data, 16)? != 16
        || data.len() < salt_len + 64
    {
        return Err(INVALID.into());
    }
    let (salt, data) = data.split_at(salt_len);
    let (iv, data) = data.split_at(16);
    let (mac, cipher) = data.split_at(32);
    if cipher.is_empty() || cipher.len() % 16 != 0 {
        return Err(INVALID.into());
    }
    let mut key = Zeroizing::new([0; 32]);
    if algo == "argon2d" {
        let params = Params::new(memory, iterations, lanes, Some(32)).map_err(|_| INVALID)?;
        Argon2::new(Algorithm::Argon2d, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), salt, &mut *key)
            .map_err(|_| INVALID)?;
    } else {
        let algorithm = match hash {
            "sha1" => pbkdf2::PBKDF2_HMAC_SHA1,
            "sha256" => pbkdf2::PBKDF2_HMAC_SHA256,
            "sha512" => pbkdf2::PBKDF2_HMAC_SHA512,
            _ => return Err(INVALID.into()),
        };
        pbkdf2::derive(
            algorithm,
            NonZeroU32::new(iterations).ok_or(INVALID)?,
            salt,
            password.as_bytes(),
            &mut *key,
        );
    }
    let keys = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(&*key)));
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &keys[32..]);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(iv);
    ctx.update(cipher);
    use subtle::ConstantTimeEq;
    if !bool::from(ctx.sign().as_ref().ct_eq(mac)) {
        return Err(INVALID.into());
    }
    let mut clear = Zeroizing::new(cipher.to_vec());
    let len = cbc::Decryptor::<aes::Aes256>::new_from_slices(&keys[..32], iv)
        .map_err(|_| INVALID)?
        .decrypt_padded_mut::<Pkcs7>(&mut clear)
        .map_err(|_| INVALID)?
        .len();
    clear.truncate(len);
    let compressed = clear.get(4..).ok_or(INVALID)?;
    let mut xml = Zeroizing::new(Vec::new());
    flate2::read::ZlibDecoder::new(compressed)
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut xml)
        .map_err(|_| INVALID)?;
    if xml.len() > 64 * 1024 * 1024 {
        return Err("DASH décompressé trop volumineux".into());
    }
    Ok(xml)
}

struct Record {
    kind: String,
    fields: HashMap<String, Zeroizing<String>>,
    members: Vec<String>,
}
fn records(xml: &[u8]) -> Result<Vec<Record>, String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    let mut active: Option<(usize, Record)> = None;
    let mut field: Option<(usize, String, Zeroizing<String>)> = None;
    let mut out = Vec::new();
    let mut root = false;
    let mut events = 0;
    loop {
        events += 1;
        if events > 500_000 {
            return Err(INVALID.into());
        }
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(e) => {
                depth += 1;
                if depth > 64 {
                    return Err(INVALID.into());
                }
                let tag = e.name();
                let tag = tag.as_ref();
                if depth == 1 {
                    if tag != "root" || root {
                        return Err(INVALID.into());
                    }
                    root = true;
                }
                if active.is_none()
                    && tag.starts_with("KW")
                    && !matches!(tag, "KWDataList" | "KWDataItem" | "KWDataCollection")
                {
                    active = Some((
                        depth,
                        Record {
                            kind: tag.to_owned(),
                            fields: HashMap::new(),
                            members: Vec::new(),
                        },
                    ));
                }
                if active.is_some() && tag == "KWDataItem" {
                    if field.is_some() {
                        return Err(INVALID.into());
                    }
                    let attr = e
                        .try_get_attribute("key")
                        .map_err(|_| INVALID)?
                        .ok_or(INVALID)?;
                    let key = attr
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| INVALID)?
                        .into_owned();
                    field = Some((depth, key, Zeroizing::new(String::new())));
                }
            }
            Event::Text(e) => {
                if let Some((_, _, v)) = &mut field {
                    v.push_str(e.as_ref());
                }
            }
            Event::CData(e) => {
                if let Some((_, _, v)) = &mut field {
                    v.push_str(e.as_ref());
                }
            }
            Event::GeneralRef(e) => {
                if let Some((_, _, v)) = &mut field {
                    let name = e.as_ref();
                    let c = match name {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => e.resolve_char_ref().map_err(|_| INVALID)?.ok_or(INVALID)?,
                    };
                    v.push(c);
                }
            }
            Event::End(_) => {
                if field.as_ref().is_some_and(|(d, _, _)| *d == depth) {
                    let (_, key, value) = field.take().ok_or(INVALID)?;
                    let (base, record) = active.as_mut().ok_or(INVALID)?;
                    if depth == *base + 1 {
                        if record.fields.insert(key, value).is_some() {
                            return Err(INVALID.into());
                        }
                    } else if record.kind == "KWCollection" && key == "Id" {
                        record.members.push(value.to_string());
                    }
                }
                if active.as_ref().is_some_and(|(d, _)| *d == depth) {
                    out.push(active.take().ok_or(INVALID)?.1);
                    if out.len() > 10_000 {
                        return Err(INVALID.into());
                    }
                }
                depth = depth.checked_sub(1).ok_or(INVALID)?;
            }
            Event::DocType(_) => return Err(INVALID.into()),
            Event::Eof => break,
            _ => {}
        }
    }
    if !root || depth != 0 {
        return Err(INVALID.into());
    }
    Ok(out)
}
fn get<'a>(r: &'a Record, k: &str) -> &'a str {
    r.fields.get(k).map(|v| v.as_str()).unwrap_or("")
}
pub(in crate::commands) fn convert(input: &str, password: &str) -> Result<Converted, String> {
    let xml = decrypt(input, password)?;
    let records = records(&xml)?;
    let mut groups: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut folders = Zeroizing::new(Vec::new());

    for r in &records {
        if matches!(
            r.kind.as_str(),
            "KWCollection" | "KWAuthCategory" | "KWSecureNoteCategory"
        ) {
            let name = r
                .fields
                .get("Name")
                .or_else(|| r.fields.get("CategoryName"))
                .map(|s| s.as_str())
                .unwrap_or("");
            if !name.is_empty() {
                folders.push(vec![name.to_owned()]);
                for id in &r.members {
                    groups.entry(id).or_default().push(name);
                }
                if r.kind != "KWCollection" {
                    groups.entry(get(r, "Id")).or_default().push(name);
                }
            }
        }
    }
    let mut output = Zeroizing::new(Vec::new());
    let mut writer = csv::Writer::from_writer(&mut *output);
    write_header(&mut writer)?;
    let mut warnings = Vec::new();
    for r in &records {
        let kind = match r.kind.as_str() {
            "KWAuthentifiant" => "login",
            "KWSecureNote" => "note",
            "KWCollection" | "KWAuthCategory" | "KWSecureNoteCategory" => continue,
            _ => "incompatible",
        };
        let mut names = groups.get(get(r, "Id")).cloned().unwrap_or_default();
        if let Some(more) = groups.get(get(r, "Category")) {
            names.extend(more);
        }
        names.sort_unstable();
        names.dedup();
        let folder = names.first().copied().unwrap_or("");
        let path = Zeroizing::new(
            serde_json::to_string(&if folder.is_empty() {
                vec![]
            } else {
                vec![folder]
            })
            .map_err(|_| INVALID)?,
        );
        let mut fields = Zeroizing::new(String::new());
        for (key, value) in &r.fields {
            if matches!(
                key.as_str(),
                "Title"
                    | "Password"
                    | "Login"
                    | "Url"
                    | "Note"
                    | "Content"
                    | "OtpSecret"
                    | "OtpUrl"
            ) || value.is_empty()
            {
                continue;
            }
            fields.push_str(key);
            fields.push_str(": ");
            fields.push_str(value);
            fields.push('\n');
        }
        if names.len() > 1 {
            fields.push_str(&format!("Collections : {}", names.join(", ")));
        }
        let user = if get(r, "Login").is_empty() {
            get(r, "Email")
        } else {
            get(r, "Login")
        };
        let title = [get(r, "Title"), get(r, "Url"), user, "Entrée Dashlane"]
            .into_iter()
            .find(|s| !s.is_empty())
            .ok_or(INVALID)?;
        let otp = if get(r, "OtpUrl").is_empty() {
            get(r, "OtpSecret")
        } else {
            get(r, "OtpUrl")
        };
        let note = if kind == "note" {
            get(r, "Content")
        } else {
            get(r, "Note")
        };
        writer
            .write_record([
                folder,
                kind,
                title,
                note,
                fields.as_str(),
                get(r, "Url"),
                user,
                get(r, "Password"),
                otp,
                path.as_str(),
            ])
            .map_err(|_| INVALID)?;
        if kind == "incompatible" {
            warnings.push("Type de fiche DASH non convertible".into());
        }
    }
    writer.flush().map_err(|_| INVALID)?;
    drop(writer);
    Ok(Converted {
        csv: encode_csv(output)?,
        label: "Dashlane DASH",
        warnings,
        folders,
        files: Vec::new(),
    })
}
