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

fn detect_secret(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();

    if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY-----") {
        return Some("private key");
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
}
