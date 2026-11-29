//! Exact browser-origin policy; never use substring, suffix or confusable matching.
pub fn canonical(value: &str) -> Result<String, String> {
    if value.len() > 4096 || value.chars().any(|c| c.is_control()) || value.contains('\\') {
        return Err("URL refusée".into());
    }
    let url = url::Url::parse(value).map_err(|_| "URL invalide")?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err("Une origine HTTPS sans identifiants est requise".into());
    }
    let host = url.host_str().ok_or("Hôte absent")?;
    if !host.is_ascii() || host.ends_with('.') || host.is_empty() {
        return Err("Hôte non canonique".into());
    }
    Ok(url.origin().ascii_serialization())
}

/// Extract up to 16 deduplicated canonical HTTPS origins from a stored multi-line or comma-separated URL field.
pub fn all_canonical(stored: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in stored.split(['\n', '\r', ',']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(origin) = canonical(trimmed) {
            if !out.contains(&origin) {
                out.push(origin);
                if out.len() >= 16 {
                    break;
                }
            }
        }
    }
    out
}

/// Registrable HTTPS domain (eTLD+1) using the Public Suffix List, never matching bare public suffixes or IPs.
pub fn registrable_domain(origin_or_url: &str) -> Option<String> {
    let canon = canonical(origin_or_url).ok()?;
    secure_vault_crypto::webauthn::registrable_https_domain(&canon)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_origins_reject_homographs_aliases_ports_and_ambiguous_urls() {
        assert_eq!(
            canonical("https://PAYPAL.COM:443/login").unwrap(),
            "https://paypal.com"
        );
        for wrong in [
            "https://paypal.com.evil.test",
            "https://www.paypal.com",
            "https://paypal.com:8443",
            "https://pаypal.com",
        ] {
            assert_ne!(
                canonical(wrong).unwrap(),
                canonical("https://paypal.com").unwrap()
            );
        }
        assert_eq!(
            canonical("https://bücher.de").unwrap(),
            "https://xn--bcher-kva.de"
        );
        assert_ne!(
            canonical("https://faß.de").unwrap(),
            canonical("https://fass.de").unwrap()
        );
        for wrong in [
            "http://paypal.com",
            "https://user@paypal.com",
            "https://paypal.com.",
            "https://paypal.com\\@evil.test",
            "data:text/html,x",
        ] {
            assert!(canonical(wrong).is_err());
        }
        assert_eq!(
            all_canonical("https://example.com/login\nhttps://www.example.com/\nhttps://example.com/other"),
            vec!["https://example.com".to_string(), "https://www.example.com".to_string()]
        );
        assert_eq!(
            registrable_domain("https://auth.example.com"),
            registrable_domain("https://www.example.com")
        );
        assert_ne!(
            registrable_domain("https://a.github.io"),
            registrable_domain("https://b.github.io")
        );
    }
}
