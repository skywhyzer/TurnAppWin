use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;
use uuid::Uuid;

use crate::models::{
    WdttServer, DEFAULT_DTLS_PORT, DEFAULT_LISTEN_PORT, DEFAULT_WORKERS_PER_HASH,
};

pub const DEFAULT_SUBSCRIPTION_NAME: &str = "Импорт";
const MAX_BASE64_DEPTH: usize = 2;

#[derive(Debug, Clone)]
pub struct ParsedImport {
    pub name: String,
    pub servers: Vec<WdttServer>,
}

/// Deterministic UUID v5 so re-importing the same server or refreshing a subscription merges cleanly.
fn stable_id(kind: &str, seed: &str) -> String {
    let input = format!("{kind}:{seed}");
    Uuid::new_v5(&Uuid::NAMESPACE_OID, input.as_bytes()).to_string()
}

/// Main entry point: auto-detects JSON, single link, URI list, or Base64-wrapped payload (up to 2 levels).
pub fn parse_import_content(content: &str) -> Result<ParsedImport, String> {
    parse_internal(content, 0)
}

fn parse_internal(content: &str, depth: usize) -> Result<ParsedImport, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Получено пустое содержимое подписки".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype") || lower.starts_with("<html") {
        return Err("Получена HTML-страница вместо данных подписки".to_string());
    }

    // 1. JSON object or array
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_subscription(trimmed);
    }

    // 2. Single link or multi-line list of links
    if trimmed.contains("://") || lower.starts_with("qwdtt:config") {
        return parse_uri_list(trimmed);
    }

    // 3. Base64 wrapper (up to 2 levels)
    if depth < MAX_BASE64_DEPTH && looks_like_base64(trimmed) {
        if let Some(decoded) = try_decode_base64(trimmed) {
            if decoded.trim() != trimmed {
                return parse_internal(&decoded, depth + 1);
            }
        }
    }

    Err(
        "Не удалось распознать формат (ожидались qwdtt://, wdtt://, JSON или Base64-подписка)"
            .to_string(),
    )
}

// ---------------------------------------------------------------------------
// JSON parser (object with profiles/servers, single object, or root array)
// ---------------------------------------------------------------------------

fn parse_json_subscription(trimmed: &str) -> Result<ParsedImport, String> {
    let root: Value = serde_json::from_str(trimmed)
        .map_err(|_| "Некорректный JSON подписки: не удалось разобрать структуру".to_string())?;

    if let Some(obj) = root.as_object() {
        let profiles_opt = obj
            .get("profiles")
            .and_then(Value::as_array)
            .or_else(|| obj.get("servers").and_then(Value::as_array));

        if let Some(profiles) = profiles_opt {
            let servers = collect_wdtt_servers(profiles);
            if servers.is_empty() {
                return Err(
                    "В JSON-подписке нет серверов (список пуст или отсутствует peer)".to_string(),
                );
            }
            let name = first_non_empty_str(
                obj,
                &[
                    "profile-title",
                    "profileTitle",
                    "profile_title",
                    "subscriptionName",
                    "groupName",
                ],
            )
            .map(|s| clean_profile_title(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SUBSCRIPTION_NAME.to_string());

            return Ok(ParsedImport { name, servers });
        }

        // Single JSON server object
        if let Some(server) = wdtt_server_from_json_object(obj) {
            let name = if server.name.is_empty() {
                DEFAULT_SUBSCRIPTION_NAME.to_string()
            } else {
                server.name.clone()
            };
            return Ok(ParsedImport {
                name,
                servers: vec![server],
            });
        }

        return Err("В JSON-объекте не найден список профилей (profiles/servers) или поле peer"
            .to_string());
    }

    if let Some(arr) = root.as_array() {
        let group_name = arr
            .first()
            .and_then(Value::as_object)
            .and_then(|o| first_non_empty_str(o, &["groupName", "subscriptionName"]))
            .unwrap_or_else(|| DEFAULT_SUBSCRIPTION_NAME.to_string());

        let servers = collect_wdtt_servers(arr);
        if servers.is_empty() {
            return Err("В JSON-массиве нет серверов с указанным peer".to_string());
        }
        return Ok(ParsedImport {
            name: group_name,
            servers,
        });
    }

    Err("Неожиданный корневой тип JSON подписки".to_string())
}

fn collect_wdtt_servers(arr: &[Value]) -> Vec<WdttServer> {
    let mut out = Vec::new();
    for item in arr {
        if let Some(obj) = item.as_object() {
            if let Some(server) = wdtt_server_from_json_object(obj) {
                out.push(server);
            }
        }
    }
    out
}

fn wdtt_server_from_json_object(obj: &serde_json::Map<String, Value>) -> Option<WdttServer> {
    let peer_raw = first_non_empty_str(obj, &["peer"])?;
    let dtls_port = first_u16(obj, &["dtls_port", "server_port"]).unwrap_or(DEFAULT_DTLS_PORT);
    let peer = ensure_peer_port(&peer_raw, dtls_port);

    let workers = first_u16(obj, &["workersPerHash", "workers"])
        .map(|w| w.clamp(1, 27) as u8)
        .unwrap_or(DEFAULT_WORKERS_PER_HASH);

    let listen_port = first_u16(obj, &["listenPort", "port"])
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_LISTEN_PORT);

    let password = first_non_empty_str(obj, &["password", "pass"]).unwrap_or_default();
    let diag_key = first_non_empty_str(obj, &["diagKey", "dk"]).unwrap_or_default();
    let raw_port = first_u16(obj, &["rawPort", "raw"]).unwrap_or(0);
    let direct_port = first_u16(obj, &["directPort", "direct"]).unwrap_or(0);
    let no_dtls = first_bool(obj, &["noDtls", "no_dtls", "notls"]).unwrap_or(false);

    let fallback_host = peer_raw.split(':').next().unwrap_or(&peer_raw);
    let name = first_non_empty_str(obj, &["name"])
        .unwrap_or_else(|| format!("WDTT {fallback_host}"));

    let explicit_cc = first_non_empty_str(obj, &["countryCode", "country_code", "country"])
        .unwrap_or_default();
    let country_code = resolve_country_code(&explicit_cc, &name);

    // Note: hashes/vkHashes are intentionally ignored at runtime, included only if present in legacy seed
    let seed = format!("{peer}|{workers}|{listen_port}|{password}|{diag_key}");
    let id = stable_id("wdtt-json", &seed);

    Some(WdttServer {
        id,
        name,
        peer,
        workers_per_hash: workers,
        listen_port,
        password,
        diag_key,
        raw_port,
        direct_port,
        no_dtls,
        subscription_id: None,
        latency_ms: None,
        last_error: None,
        country_code,
    })
}

// ---------------------------------------------------------------------------
// URI list & qwdtt:// / wdtt:// parsers
// ---------------------------------------------------------------------------

fn parse_uri_list(text: &str) -> Result<ParsedImport, String> {
    let mut sub_name = String::new();
    let mut servers = Vec::new();

    for raw_line in text.split(&['\n', '\r'][..]) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("#subscribe") && sub_name.is_empty() {
                let label = line["#subscribe".len()..]
                    .trim_start_matches(&[':', '=', ' ', '\t'][..])
                    .trim();
                if !label.is_empty() {
                    sub_name = clean_profile_title(label);
                }
            } else if sub_name.is_empty() {
                if let Some(title) = extract_profile_title_line(line) {
                    sub_name = title;
                }
            }
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if lower.starts_with("qwdtt://config")
            || lower.starts_with("qwdtt:config")
            || lower.starts_with("wdtt://")
        {
            if let Ok(server) = parse_qwdtt_uri(line) {
                servers.push(server);
            }
        }
    }

    if servers.is_empty() {
        return Err(
            "В тексте не найдено поддерживаемых ссылок (ожидались qwdtt://config?... или wdtt://...)"
                .to_string(),
        );
    }

    if sub_name.is_empty() {
        if servers.len() == 1 {
            sub_name = servers[0].name.clone();
        } else {
            sub_name = DEFAULT_SUBSCRIPTION_NAME.to_string();
        }
    }

    Ok(ParsedImport {
        name: sub_name,
        servers,
    })
}

pub fn parse_qwdtt_uri(uri: &str) -> Result<WdttServer, String> {
    let raw = uri.trim();
    if raw.is_empty() {
        return Err("Пустая ссылка qwdtt://".to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("wdtt://") {
        parse_legacy_wdtt_uri(raw)
    } else if lower.starts_with("qwdtt://config") {
        parse_qwdtt_config_uri(raw)
    } else if lower.starts_with("qwdtt:config") {
        let normalized = format!("qwdtt://config{}", &raw["qwdtt:config".len()..]);
        parse_qwdtt_config_uri(&normalized)
    } else {
        Err(
            "Ожидалась ссылка qwdtt://config?... или legacy wdtt://ip:dtls:wg:порт:пароль:хеш"
                .to_string(),
        )
    }
}

fn parse_qwdtt_config_uri(raw: &str) -> Result<WdttServer, String> {
    let query_str = raw
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q))
        .unwrap_or("");
    let query = parse_query_params(query_str);

    let peer_raw = query
        .get("peer")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ссылке qwdtt://config не указан адрес сервера (peer=)".to_string())?;

    let dtls_port = match query.get("dtls_port").or_else(|| query.get("server_port")) {
        Some(raw_p) if !raw_p.trim().is_empty() => {
            let p = raw_p
                .trim()
                .parse::<u16>()
                .map_err(|_| "Некорректный DTLS-порт сервера (dtls_port)".to_string())?;
            if p == 0 {
                return Err("DTLS-порт должен быть в диапазоне 1..65535".to_string());
            }
            p
        }
        _ => DEFAULT_DTLS_PORT,
    };

    let password = query
        .get("pass")
        .filter(|s| !s.is_empty())
        .or_else(|| query.get("password").filter(|s| !s.is_empty()))
        .cloned()
        .ok_or_else(|| "В ссылке qwdtt://config не указан пароль (pass=)".to_string())?;

    let workers_per_hash = match query.get("workers") {
        Some(w) if !w.trim().is_empty() => w
            .trim()
            .parse::<u16>()
            .map(|v| v.clamp(1, 27) as u8)
            .unwrap_or(DEFAULT_WORKERS_PER_HASH),
        _ => DEFAULT_WORKERS_PER_HASH,
    };

    let listen_port = query_port(&query, "port", DEFAULT_LISTEN_PORT)?;
    let raw_port = query_port(&query, "raw", 0)?;
    let direct_port = query_port(&query, "direct", 0)?;

    let no_dtls = query
        .get("notls")
        .or_else(|| query.get("no_dtls"))
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let diag_key = query
        .get("dk")
        .or_else(|| query.get("diagKey"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let peer = ensure_peer_port(peer_raw, dtls_port);
    let fallback_host = peer_raw.split(':').next().unwrap_or(peer_raw);
    let name = query
        .get("name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("WDTT {fallback_host}"));

    let explicit_cc = query
        .get("cc")
        .or_else(|| query.get("country"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let country_code = resolve_country_code(explicit_cc, &name);

    // Stable id ignores hashes so removing/changing old VK hashes does not duplicate the server
    let seed = format!("{peer}|{workers_per_hash}|{listen_port}|{password}|{diag_key}");
    let id = stable_id("wdtt", &seed);

    Ok(WdttServer {
        id,
        name,
        peer,
        workers_per_hash,
        listen_port,
        password,
        diag_key,
        raw_port,
        direct_port,
        no_dtls,
        subscription_id: None,
        latency_ms: None,
        last_error: None,
        country_code,
    })
}

/// Legacy format: `wdtt://ip:dtls:wg:local:pass:hash` (6+ fields separated by `:`).
fn parse_legacy_wdtt_uri(raw: &str) -> Result<WdttServer, String> {
    let body = raw
        .split_once("://")
        .map(|(_, b)| b)
        .unwrap_or("");
    let fields: Vec<&str> = body.split(':').collect();
    if fields.len() < 6 {
        return Err(
            "Некорректная legacy-ссылка wdtt:// (ожидается wdtt://ip:dtls:wg:порт:пароль:хеш)"
                .to_string(),
        );
    }

    let ip = fields[0].trim();
    if ip.is_empty() {
        return Err("В legacy-ссылке wdtt:// не указан адрес сервера".to_string());
    }
    let dtls_port = fields[1]
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_DTLS_PORT);
    let listen_port = fields[3]
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_LISTEN_PORT);
    let password = fields[4].to_string();
    if password.is_empty() {
        return Err("В legacy-ссылке wdtt:// не указан пароль".to_string());
    }

    let peer = format!("{ip}:{dtls_port}");
    let name = format!("WDTT {ip}");
    let seed = format!("{peer}|{DEFAULT_WORKERS_PER_HASH}|{listen_port}|{password}|");

    Ok(WdttServer {
        id: stable_id("wdtt-legacy", &seed),
        name,
        peer,
        workers_per_hash: DEFAULT_WORKERS_PER_HASH,
        listen_port,
        password,
        diag_key: String::new(),
        raw_port: 0,
        direct_port: 0,
        no_dtls: false,
        subscription_id: None,
        latency_ms: None,
        last_error: None,
        country_code: String::new(),
    })
}

// ---------------------------------------------------------------------------
// Profile title extraction (header + body, base64: prefix supported)
// ---------------------------------------------------------------------------

pub fn resolve_profile_title(header_value: Option<&str>, body: &str) -> String {
    if let Some(h) = header_value {
        let cleaned = clean_profile_title(h);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    extract_profile_title_from_body(body)
}

fn extract_profile_title_from_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('{') {
        if let Ok(Value::Object(root)) = serde_json::from_str::<Value>(trimmed) {
            let keys = ["profile-title", "profileTitle", "profile_title"];
            if let Some(s) = first_non_empty_str(&root, &keys) {
                let cleaned = clean_profile_title(&s);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
            if let Some(meta) = root.get("meta").and_then(Value::as_object) {
                if let Some(s) = first_non_empty_str(meta, &keys) {
                    let cleaned = clean_profile_title(&s);
                    if !cleaned.is_empty() {
                        return cleaned;
                    }
                }
            }
            if let Some(profile) = root.get("profile").and_then(Value::as_object) {
                if let Some(s) = first_non_empty_str(
                    profile,
                    &["profile-title", "profileTitle", "profile_title", "title"],
                ) {
                    let cleaned = clean_profile_title(&s);
                    if !cleaned.is_empty() {
                        return cleaned;
                    }
                }
            }
        }
    }

    for line in body.lines() {
        if let Some(title) = extract_profile_title_line(line) {
            return title;
        }
    }
    String::new()
}

fn extract_profile_title_line(line: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:[#;/!]+\s*)?profile[-_ ]?title\s*[:=]\s*(.*)$").unwrap()
    });
    let caps = re.captures(line)?;
    let raw = caps.get(1)?.as_str();
    let cleaned = clean_profile_title(raw);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn clean_profile_title(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("base64:") {
        let payload = trimmed["base64:".len()..].trim();
        return try_decode_base64(payload)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
    }
    trimmed.to_string()
}

// ---------------------------------------------------------------------------
// Country code detection (flag emoji, Russian/English names & cities, ISO-2)
// ---------------------------------------------------------------------------

pub fn resolve_country_code(explicit: &str, name: &str) -> String {
    if let Some(cc) = normalize_iso2(explicit) {
        return cc;
    }
    detect_country_code(name)
}

pub fn detect_country_code(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // 1. Check Regional Indicator flag emoji anywhere in name (e.g. "🇩🇪 Германия #1")
    let chars: Vec<char> = trimmed.chars().collect();
    for pair in chars.windows(2) {
        let a = pair[0] as u32;
        let b = pair[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = (b'A' + (a - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (b - 0x1F1E6) as u8) as char;
            let code = format!("{c1}{c2}");
            if let Some(valid) = normalize_iso2(&code) {
                return valid;
            }
        }
    }

    // 2. Tokenize words (lowercase, unicode alphanumeric)
    let lower = trimmed.to_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();

    // Multi-word phrases first
    let joined = tokens.join(" ");
    for &(phrase, cc) in MULTI_WORD_HINTS {
        if joined.contains(phrase) {
            return cc.to_string();
        }
    }

    // Single-word country / city hints
    for &tok in &tokens {
        for &(hint, cc) in SINGLE_WORD_HINTS {
            if tok == hint {
                return cc.to_string();
            }
        }
    }

    // 3. Explicit 2-letter ISO code token (e.g. "[DE]", "NL-1", "FI #2")
    for &tok in &tokens {
        if tok.len() == 2 && tok.is_ascii() {
            if let Some(valid) = normalize_iso2(tok) {
                return valid;
            }
        }
    }

    String::new()
}

fn normalize_iso2(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.len() != 2 {
        return None;
    }
    let mapped = match upper.as_str() {
        "UK" => "GB",
        "EL" => "GR",
        other => other,
    };
    if ISO_ALPHA2.contains(&mapped) {
        Some(mapped.to_string())
    } else {
        None
    }
}

const MULTI_WORD_HINTS: &[(&str, &str)] = &[
    ("united states", "US"),
    ("united kingdom", "GB"),
    ("czech republic", "CZ"),
    ("united arab emirates", "AE"),
    ("saudi arabia", "SA"),
    ("саудовская аравия", "SA"),
    ("new york", "US"),
    ("los angeles", "US"),
    ("san jose", "US"),
    ("hong kong", "HK"),
    ("гонконг", "HK"),
    ("south korea", "KR"),
    ("южная корея", "KR"),
    ("new zealand", "NZ"),
    ("новая зеландия", "NZ"),
];

const SINGLE_WORD_HINTS: &[(&str, &str)] = &[
    // Germany
    ("германия", "DE"),
    ("germany", "DE"),
    ("deutschland", "DE"),
    ("frankfurt", "DE"),
    ("франкфурт", "DE"),
    ("berlin", "DE"),
    ("берлин", "DE"),
    ("munich", "DE"),
    ("nuremberg", "DE"),
    ("falkenstein", "DE"),
    // Netherlands
    ("нидерланды", "NL"),
    ("голландия", "NL"),
    ("netherlands", "NL"),
    ("holland", "NL"),
    ("amsterdam", "NL"),
    ("амстердам", "NL"),
    ("rotterdam", "NL"),
    // Finland
    ("финляндия", "FI"),
    ("finland", "FI"),
    ("suomi", "FI"),
    ("helsinki", "FI"),
    ("хельсинки", "FI"),
    // USA
    ("сша", "US"),
    ("америка", "US"),
    ("usa", "US"),
    ("america", "US"),
    ("miami", "US"),
    ("dallas", "US"),
    ("chicago", "US"),
    ("seattle", "US"),
    ("ashburn", "US"),
    // UK
    ("великобритания", "GB"),
    ("англия", "GB"),
    ("британия", "GB"),
    ("britain", "GB"),
    ("england", "GB"),
    ("london", "GB"),
    ("лондон", "GB"),
    // France
    ("франция", "FR"),
    ("france", "FR"),
    ("paris", "FR"),
    ("париж", "FR"),
    ("marseille", "FR"),
    // Poland
    ("польша", "PL"),
    ("poland", "PL"),
    ("polska", "PL"),
    ("warsaw", "PL"),
    ("варшава", "PL"),
    // Turkey
    ("турция", "TR"),
    ("turkey", "TR"),
    ("turkiye", "TR"),
    ("türkiye", "TR"),
    ("istanbul", "TR"),
    ("стамбул", "TR"),
    // Sweden
    ("швеция", "SE"),
    ("sweden", "SE"),
    ("sverige", "SE"),
    ("stockholm", "SE"),
    ("стокгольм", "SE"),
    // Kazakhstan
    ("казахстан", "KZ"),
    ("kazakhstan", "KZ"),
    ("almaty", "KZ"),
    ("алматы", "KZ"),
    ("astana", "KZ"),
    // Austria
    ("австрия", "AT"),
    ("austria", "AT"),
    ("vienna", "AT"),
    ("вена", "AT"),
    // Switzerland
    ("швейцария", "CH"),
    ("switzerland", "CH"),
    ("zurich", "CH"),
    ("цюрих", "CH"),
    // Czechia
    ("чехия", "CZ"),
    ("czechia", "CZ"),
    ("czech", "CZ"),
    ("prague", "CZ"),
    ("прага", "CZ"),
    // Italy
    ("италия", "IT"),
    ("italy", "IT"),
    ("italia", "IT"),
    ("milan", "IT"),
    ("милан", "IT"),
    ("rome", "IT"),
    // Spain
    ("испания", "ES"),
    ("spain", "ES"),
    ("madrid", "ES"),
    ("мадрид", "ES"),
    ("barcelona", "ES"),
    // Baltics
    ("эстония", "EE"),
    ("estonia", "EE"),
    ("tallinn", "EE"),
    ("таллин", "EE"),
    ("латвия", "LV"),
    ("latvia", "LV"),
    ("riga", "LV"),
    ("рига", "LV"),
    ("литва", "LT"),
    ("lithuania", "LT"),
    ("vilnius", "LT"),
    // Nordics
    ("норвегия", "NO"),
    ("norway", "NO"),
    ("oslo", "NO"),
    ("дания", "DK"),
    ("denmark", "DK"),
    ("copenhagen", "DK"),
    ("исландия", "IS"),
    ("iceland", "IS"),
    // Other Europe
    ("бельгия", "BE"),
    ("belgium", "BE"),
    ("brussels", "BE"),
    ("ирландия", "IE"),
    ("ireland", "IE"),
    ("dublin", "IE"),
    ("португалия", "PT"),
    ("portugal", "PT"),
    ("греция", "GR"),
    ("greece", "GR"),
    ("венгрия", "HU"),
    ("hungary", "HU"),
    ("budapest", "HU"),
    ("румыния", "RO"),
    ("romania", "RO"),
    ("bucharest", "RO"),
    ("болгария", "BG"),
    ("bulgaria", "BG"),
    ("sofia", "BG"),
    ("сербия", "RS"),
    ("serbia", "RS"),
    ("belgrade", "RS"),
    ("словакия", "SK"),
    ("slovakia", "SK"),
    ("хорватия", "HR"),
    ("croatia", "HR"),
    ("молдова", "MD"),
    ("молдавия", "MD"),
    ("moldova", "MD"),
    ("украина", "UA"),
    ("ukraine", "UA"),
    ("россия", "RU"),
    ("russia", "RU"),
    ("moscow", "RU"),
    ("москва", "RU"),
    ("беларусь", "BY"),
    ("belarus", "BY"),
    // Asia / Middle East / Americas
    ("сингапур", "SG"),
    ("singapore", "SG"),
    ("япония", "JP"),
    ("japan", "JP"),
    ("tokyo", "JP"),
    ("токио", "JP"),
    ("корея", "KR"),
    ("korea", "KR"),
    ("seoul", "KR"),
    ("индия", "IN"),
    ("india", "IN"),
    ("канада", "CA"),
    ("canada", "CA"),
    ("toronto", "CA"),
    ("бразилия", "BR"),
    ("brazil", "BR"),
    ("австралия", "AU"),
    ("australia", "AU"),
    ("sydney", "AU"),
    ("оаэ", "AE"),
    ("эмираты", "AE"),
    ("uae", "AE"),
    ("dubai", "AE"),
    ("дубай", "AE"),
    ("израиль", "IL"),
    ("israel", "IL"),
    ("армения", "AM"),
    ("armenia", "AM"),
    ("грузия", "GE"),
    ("georgia", "GE"),
    ("узбекистан", "UZ"),
    ("uzbekistan", "UZ"),
    ("кипр", "CY"),
    ("cyprus", "CY"),
];

const ISO_ALPHA2: &[&str] = &[
    "AE", "AL", "AM", "AR", "AT", "AU", "AZ", "BA", "BE", "BG", "BR", "BY", "CA", "CH", "CL",
    "CN", "CO", "CY", "CZ", "DE", "DK", "EE", "EG", "ES", "FI", "FR", "GB", "GE", "GR", "HK",
    "HR", "HU", "ID", "IE", "IL", "IN", "IS", "IT", "JP", "KG", "KR", "KZ", "LT", "LU", "LV",
    "MD", "ME", "MK", "MX", "MY", "NL", "NO", "NZ", "PH", "PL", "PT", "QA", "RO", "RS", "RU",
    "SA", "SE", "SG", "SI", "SK", "TH", "TR", "TW", "UA", "US", "UZ", "VN", "ZA",
];

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = decode_percent(k_raw).trim().to_string();
        if !key.is_empty() {
            // Note: '+' is NOT converted to space because passwords/keys may contain '+'
            map.insert(key, decode_percent(v_raw).trim().to_string());
        }
    }
    map
}

fn decode_percent(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_port(query: &HashMap<String, String>, key: &str, default: u16) -> Result<u16, String> {
    match query.get(key) {
        Some(v) if !v.trim().is_empty() => {
            let p = v
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("Некорректный порт в параметре \"{key}\""))?;
            if p == 0 {
                return Err(format!("Порт в параметре \"{key}\" вне диапазона 1..65535"));
            }
            Ok(p)
        }
        _ => Ok(default),
    }
}

pub fn ensure_peer_port(peer: &str, default_port: u16) -> String {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if has_explicit_port(trimmed) {
        return trimmed.to_string();
    }
    with_peer_port(trimmed, default_port)
}

pub fn has_explicit_port(peer: &str) -> bool {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('[') {
        if let Some(close) = trimmed.find(']') {
            return trimmed[close + 1..].starts_with(':');
        }
        return false;
    }
    if let Some(colon) = trimmed.rfind(':') {
        if colon == 0 {
            return false;
        }
        let port_part = &trimmed[colon + 1..];
        return !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit());
    }
    false
}

pub fn with_peer_port(peer: &str, port: u16) -> String {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !has_explicit_port(trimmed) {
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            return format!("{trimmed}:{port}");
        }
        if trimmed.contains(':') {
            return format!("[{trimmed}]:{port}");
        }
        return format!("{trimmed}:{port}");
    }
    if trimmed.starts_with('[') {
        if let Some(close) = trimmed.find(']') {
            return format!("[{}]:{port}", &trimmed[1..close]);
        }
    }
    if let Some(colon) = trimmed.rfind(':') {
        return format!("{}:{port}", &trimmed[..colon]);
    }
    format!("{trimmed}:{port}")
}

fn looks_like_base64(text: &str) -> bool {
    let mut len = 0usize;
    for c in text.chars() {
        if c.is_whitespace() {
            continue;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')) {
            return false;
        }
        len += 1;
    }
    len >= 8
}

fn try_decode_base64(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn first_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = obj.get(key) {
            if val.is_null() {
                continue;
            }
            let s = match val {
                Value::String(s) => s.trim().to_string(),
                other => other.to_string().trim().to_string(),
            };
            if !s.is_empty() && s != "null" {
                return Some(s);
            }
        }
    }
    None
}

fn first_u16(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u16> {
    for &key in keys {
        if let Some(val) = obj.get(key) {
            if let Some(n) = val.as_u64() {
                if let Ok(v) = u16::try_from(n) {
                    return Some(v);
                }
            }
            if let Some(s) = val.as_str() {
                if let Ok(v) = s.trim().parse::<u16>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn first_bool(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for &key in keys {
        if let Some(val) = obj.get(key) {
            if let Some(b) = val.as_bool() {
                return Some(b);
            }
            if let Some(n) = val.as_u64() {
                return Some(n != 0);
            }
            if let Some(s) = val.as_str() {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => return Some(true),
                    "false" | "0" | "no" => return Some(false),
                    _ => {}
                }
            }
        }
    }
    None
}
