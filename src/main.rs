use std::env;
use std::fs;
use std::path::Path;
use std::process;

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
    let schemes = ["postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://"];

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

fn detect_secret(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();

    if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY-----") {
        return Some("private key");
    }

    if has_prefixed_token(line, "ghp_", 20)
        || has_prefixed_token(line, "gho_", 20)
        || has_prefixed_token(line, "ghu_", 20)
        || has_prefixed_token(line, "ghs_", 20)
        || has_prefixed_token(line, "ghr_", 20)
        || has_prefixed_token(line, "github_pat_", 20)
    {
        return Some("GitHub token");
    }

    if has_aws_access_key(line) {
        return Some("AWS access key");
    }

    if has_prefixed_token(line, "sk_live_", 16) || has_prefixed_token(line, "rk_live_", 16) {
        return Some("Stripe live key");
    }

    if has_prefixed_token(line, "sk_test_", 16) || has_prefixed_token(line, "rk_test_", 16) {
        return Some("Stripe test key");
    }

    if has_prefixed_token(line, "AIza", 20) {
        return Some("Google API key");
    }

    if has_prefixed_token(line, "xoxb-", 10)
        || has_prefixed_token(line, "xoxp-", 10)
        || has_prefixed_token(line, "xoxa-", 10)
        || has_prefixed_token(line, "xoxr-", 10)
        || has_prefixed_token(line, "xoxs-", 10)
    {
        return Some("Slack token");
    }

    if has_database_connection_string(line) {
        return Some("database connection string");
    }

    if has_jwt(line) {
        return Some("JWT");
    }

    if has_bearer_token(line) {
        return Some("bearer token");
    }

    let (key, value) = line.split_once('=')?;
    let key = key.trim().to_lowercase();

    for secret_key in SECRET_KEYS {
        if key.ends_with(secret_key) && !is_placeholder(value) {
            return Some(secret_key);
        }
    }

    None
}

fn scan_file(path: &Path) -> usize {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return 0,
    };

    let mut findings = 0;

    for (index, line) in content.lines().enumerate() {
        if let Some(secret_type) = detect_secret(line) {
            println!("{}:{}: {} found", path.display(), index + 1, secret_type);
            findings += 1;
        }
    }

    findings
}

fn scan_path(path: &Path) -> usize {
    if path.is_file() {
        return scan_file(path);
    }

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };

    let mut findings = 0;

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        if entry_path.is_dir() && SKIPPED_DIRS.contains(&name.as_str()) {
            continue;
        }

        findings += scan_path(&entry_path);
    }

    findings
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        eprintln!("Usage: secret-scanner-rs <path>");
        process::exit(2);
    }

    let path = Path::new(&args[1]);

    if !path.exists() {
        eprintln!("Error: path does not exist: {}", path.display());
        process::exit(2);
    }

    let findings = scan_path(path);

    println!("\nScan complete. {} potential secret(s) found.", findings);

    if findings > 0 {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::detect_secret;

    #[test]
    fn detects_api_key_assignment() {
        let line = format!("{}={}", "API_KEY", "sk-live-123456");
        assert_eq!(detect_secret(&line), Some("api_key"));
    }

    #[test]
    fn detects_password_assignment() {
        let line = format!("{}={}", "DB_PASSWORD", "correct-horse-123");
        assert_eq!(detect_secret(&line), Some("password"));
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
        assert_eq!(detect_secret(&line), Some("private key"));
    }

    #[test]
    fn detects_github_token() {
        let line = format!("{}{}", "ghp_", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some("GitHub token"));
    }

    #[test]
    fn detects_aws_access_key() {
        let line = format!("{}{}", "AKIA", "1234567890ABCDEF");
        assert_eq!(detect_secret(&line), Some("AWS access key"));
    }

    #[test]
    fn detects_stripe_live_key() {
        let line = format!("{}{}", "sk_live_", "1234567890abcdef");
        assert_eq!(detect_secret(&line), Some("Stripe live key"));
    }

    #[test]
    fn detects_google_api_key() {
        let line = format!("{}{}", "AIza", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some("Google API key"));
    }

    #[test]
    fn detects_slack_token() {
        let line = format!("{}{}", "xoxb-", "1234567890");
        assert_eq!(detect_secret(&line), Some("Slack token"));
    }

    #[test]
    fn detects_bearer_token() {
        let line = format!("Authorization: Bearer {}", "1234567890abcdefghij");
        assert_eq!(detect_secret(&line), Some("bearer token"));
    }

    #[test]
    fn detects_jwt() {
        let line = format!("{}.{}.{}", "eyJ12345678", "abcdefghij", "1234567890");
        assert_eq!(detect_secret(&line), Some("JWT"));
    }

    #[test]
    fn detects_database_connection_string() {
        let line = format!("{}://user:{}@localhost/app", "postgres", "secret123");
        assert_eq!(detect_secret(&line), Some("database connection string"));
    }

    #[test]
    fn ignores_short_token_prefixes() {
        let line = format!("{}{}", "ghp_", "short");
        assert_eq!(detect_secret(&line), None);
    }
}
