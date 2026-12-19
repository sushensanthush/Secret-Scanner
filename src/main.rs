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

fn scan_file(path: &Path) -> usize {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return 0,
    };

    let mut findings = 0;

    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();

        if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY-----") {
            println!("{}:{}: private key found", path.display(), index + 1);
            findings += 1;
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };

        let key = key.trim().to_lowercase();

        for secret_key in SECRET_KEYS {
            if key.ends_with(secret_key) && !is_placeholder(value) {
                println!("{}:{}: {} found", path.display(), index + 1, secret_key);
                findings += 1;
            }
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
