use std::fs;
use std::path::Path;

const SECRET_KEYS: [&str; 7] = [
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "token",
    "aws_access_key_id",
];

const SKIPPED_DIRS: [&str; 4] = [".git", "target", ".idea", "node_modules"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn json(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub secret_type: &'static str,
    pub severity: Severity,
}

fn is_placeholder(value: &str) -> bool {
    let value = value
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_lowercase();

    value.is_empty()
        || value == "null"
        || value == "changeme"
        || value.starts_with("your_")
        || value.starts_with("your-")
        || value.starts_with("example")
        || value.starts_with('<')
        || value.starts_with("${")
}

fn has_prefixed_token(line: &str, prefix: &str, min_length: usize) -> bool {
    let Some(start) = line.find(prefix) else {
        return false;
    };

    let rest = &line[start + prefix.len()..];
    let token_length = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .count();

    token_length >= min_length
}

fn has_aws_access_key(line: &str) -> bool {
    let Some(start) = line.find("AKIA") else {
        return false;
    };

    let rest = &line[start + 4..];
    rest.chars()
        .take(16)
        .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        .count()
        == 16
}

fn has_bearer_token(line: &str) -> bool {
    let lower = line.to_lowercase();
    let Some(start) = lower.find("bearer ") else {
        return false;
    };

    let rest = &line[start + 7..];
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();

    token.len() >= 20 && !is_placeholder(&token)
}

fn has_jwt(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .any(|token| {
            if !token.starts_with("eyJ") {
                return false;
            }

            let parts: Vec<&str> = token.split('.').collect();
            parts.len() == 3 && parts.iter().all(|part| part.len() >= 8)
        })
}

fn has_database_connection_string(line: &str) -> bool {
    let lower = line.to_lowercase();
    let schemes = [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
    ];

    for scheme in schemes {
        let Some(start) = lower.find(scheme) else {
            continue;
        };

        let rest = &line[start + scheme.len()..];
        let Some(at) = rest.find('@') else {
            continue;
        };

        let user_info = &rest[..at];
        if let Some((_, password)) = user_info.split_once(':') {
            if password.len() >= 4 && !is_placeholder(password) {
                return true;
            }
        }
    }

    false
}

pub fn detect_secret(line: &str) -> Option<(&'static str, Severity)> {
    let trimmed = line.trim();

    if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY-----") {
        return Some(("private key", Severity::High));
    }

    if has_prefixed_token(line, "ghp_", 20)
        || has_prefixed_token(line, "gho_", 20)
        || has_prefixed_token(line, "ghu_", 20)
        || has_prefixed_token(line, "ghs_", 20)
        || has_prefixed_token(line, "ghr_", 20)
        || has_prefixed_token(line, "github_pat_", 20)
    {
        return Some(("GitHub token", Severity::High));
    }

    if has_aws_access_key(line) {
        return Some(("AWS access key", Severity::High));
    }

    if has_prefixed_token(line, "sk_live_", 16) || has_prefixed_token(line, "rk_live_", 16) {
        return Some(("Stripe live key", Severity::High));
    }

    if has_prefixed_token(line, "sk_test_", 16) || has_prefixed_token(line, "rk_test_", 16) {
        return Some(("Stripe test key", Severity::Low));
    }

    if has_prefixed_token(line, "AIza", 20) {
        return Some(("Google API key", Severity::High));
    }

    if has_prefixed_token(line, "xoxb-", 10)
        || has_prefixed_token(line, "xoxp-", 10)
        || has_prefixed_token(line, "xoxa-", 10)
        || has_prefixed_token(line, "xoxr-", 10)
        || has_prefixed_token(line, "xoxs-", 10)
    {
        return Some(("Slack token", Severity::High));
    }

    if has_database_connection_string(line) {
        return Some(("database connection string", Severity::High));
    }

    if has_jwt(line) {
        return Some(("JWT", Severity::Medium));
    }

    if has_bearer_token(line) {
        return Some(("bearer token", Severity::Medium));
    }

    let (key, value) = line.split_once('=')?;
    let key = key.trim().to_lowercase();

    for secret_key in SECRET_KEYS {
        if key.ends_with(secret_key) && !is_placeholder(value) {
            let severity = if secret_key == "aws_access_key_id" {
                Severity::High
            } else {
                Severity::Medium
            };
            return Some((secret_key, severity));
        }
    }

    None
}

fn scan_file(path: &Path, findings: &mut Vec<Finding>, files_scanned: &mut usize) {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return,
    };

    *files_scanned += 1;

    for (index, line) in content.lines().enumerate() {
        if let Some((secret_type, severity)) = detect_secret(line) {
            findings.push(Finding {
                file: path.display().to_string(),
                line: index + 1,
                secret_type,
                severity,
            });
        }
    }
}

pub fn scan_path(path: &Path, findings: &mut Vec<Finding>, files_scanned: &mut usize) {
    if path.is_file() {
        scan_file(path, findings, files_scanned);
        return;
    }

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        if entry_path.is_dir() && SKIPPED_DIRS.contains(&name.as_str()) {
            continue;
        }

        scan_path(&entry_path, findings, files_scanned);
    }
}

pub fn count_severity(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

pub fn text_report(findings: &[Finding], files_scanned: usize) -> String {
    let mut report = String::new();

    for finding in findings {
        report.push_str(&format!(
            "[{}] {}:{}: {} found\n",
            finding.severity.label(),
            finding.file,
            finding.line,
            finding.secret_type
        ));
    }

    if !findings.is_empty() {
        report.push('\n');
    }

    report.push_str(&format!("Files scanned: {}\n", files_scanned));
    report.push_str(&format!(
        "Scan complete. {} potential secret(s) found.\n",
        findings.len()
    ));
    report.push_str(&format!(
        "Severity: {} high, {} medium, {} low\n",
        count_severity(findings, Severity::High),
        count_severity(findings, Severity::Medium),
        count_severity(findings, Severity::Low)
    ));

    report
}

fn escape_json(value: &str) -> String {
    let mut escaped = String::new();

    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => {
                escaped.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => escaped.push(character),
        }
    }

    escaped
}

pub fn json_report(findings: &[Finding], files_scanned: usize) -> String {
    let mut report = String::new();
    report.push_str("{\n");
    report.push_str(&format!("  \"files_scanned\": {},\n", files_scanned));
    report.push_str("  \"findings\": [");

    if findings.is_empty() {
        report.push_str("],\n");
    } else {
        report.push('\n');
        for (index, finding) in findings.iter().enumerate() {
            report.push_str(&format!(
                "    {{\"file\": \"{}\", \"line\": {}, \"type\": \"{}\", \"severity\": \"{}\"}}",
                escape_json(&finding.file),
                finding.line,
                finding.secret_type,
                finding.severity.json()
            ));
            if index + 1 < findings.len() {
                report.push(',');
            }
            report.push('\n');
        }
        report.push_str("  ],\n");
    }

    report.push_str(&format!(
        "  \"summary\": {{\"total\": {}, \"high\": {}, \"medium\": {}, \"low\": {}}}\n",
        findings.len(),
        count_severity(findings, Severity::High),
        count_severity(findings, Severity::Medium),
        count_severity(findings, Severity::Low)
    ));
    report.push_str("}\n");
    report
}

#[cfg(test)]
mod tests {
    use super::{detect_secret, escape_json, Severity};

    #[test]
    fn detects_api_key_assignment() {
        let line = format!("{}={}", "API_KEY", "sk-live-123456");
        assert_eq!(detect_secret(&line), Some(("api_key", Severity::Medium)));
    }

    #[test]
    fn detects_password_assignment() {
        let line = format!("{}={}", "DB_PASSWORD", "correct-horse-123");
        assert_eq!(detect_secret(&line), Some(("password", Severity::Medium)));
    }

    #[test]
    fn ignores_placeholder_values() {
        let line = format!("{}={}", "API_KEY", "your_api_key_here");
        assert_eq!(detect_secret(&line), None);
    }

    #[test]
    fn ignores_empty_values() {
        let line = format!("{}=", "PASSWORD");
        assert_eq!(detect_secret(&line), None);
    }

    #[test]
    fn ignores_normal_lines() {
        assert_eq!(detect_secret("username=sushen"), None);
    }

    #[test]
    fn detects_private_key_header() {
        let line = format!("-----BEGIN {} PRIVATE KEY-----", "RSA");
        assert_eq!(detect_secret(&line), Some(("private key", Severity::High)));
    }

    #[test]
    fn detects_github_token() {
        let line = format!("{}{}", "ghp_", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some(("GitHub token", Severity::High)));
    }

    #[test]
    fn detects_aws_access_key() {
        let line = format!("{}{}", "AKIA", "1234567890ABCDEF");
        assert_eq!(detect_secret(&line), Some(("AWS access key", Severity::High)));
    }

    #[test]
    fn detects_stripe_live_key() {
        let line = format!("{}{}", "sk_live_", "1234567890abcdef");
        assert_eq!(detect_secret(&line), Some(("Stripe live key", Severity::High)));
    }

    #[test]
    fn detects_google_api_key() {
        let line = format!("{}{}", "AIza", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some(("Google API key", Severity::High)));
    }

    #[test]
    fn detects_slack_token() {
        let line = format!("{}{}", "xoxb-", "1234567890");
        assert_eq!(detect_secret(&line), Some(("Slack token", Severity::High)));
    }

    #[test]
    fn detects_bearer_token() {
        let line = format!("Authorization: Bearer {}", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some(("bearer token", Severity::Medium)));
    }

    #[test]
    fn detects_jwt() {
        let line = format!("{}.{}.{}", "eyJ12345678", "abcdefghij", "1234567890");
        assert_eq!(detect_secret(&line), Some(("JWT", Severity::Medium)));
    }

    #[test]
    fn detects_database_connection_string() {
        let line = format!("{}://user:{}@localhost/app", "postgres", "secret123");
        assert_eq!(
            detect_secret(&line),
            Some(("database connection string", Severity::High))
        );
    }

    #[test]
    fn ignores_short_token_prefixes() {
        let line = format!("{}{}", "ghp_", "short");
        assert_eq!(detect_secret(&line), None);
    }

    #[test]
    fn stripe_test_key_is_low_severity() {
        let line = format!("{}{}", "sk_test_", "1234567890abcdef");
        assert_eq!(detect_secret(&line), Some(("Stripe test key", Severity::Low)));
    }

    #[test]
    fn escapes_json_text() {
        assert_eq!(escape_json("a\\b\"c"), "a\\\\b\\\"c");
    }
}
