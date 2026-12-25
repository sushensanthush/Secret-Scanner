use secret_scanner_rs::{json_report, scan_path, text_report};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

struct Config {
    path: String,
    json: bool,
    output: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Config, String> {
    let mut path: Option<String> = None;
    let mut json = false;
    let mut output: Option<String> = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--output" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("Missing file name after --output".to_string());
                };
                output = Some(value.clone());
            }
            value if value.starts_with("--") => {
                return Err(format!("Unknown option: {}", value));
            }
            value => {
                if path.is_some() {
                    return Err("Only one path can be scanned at a time".to_string());
                }
                path = Some(value.to_string());
            }
        }
        index += 1;
    }

    let Some(path) = path else {
        return Err("Missing path".to_string());
    };

    Ok(Config { path, json, output })
}

fn print_usage() {
    eprintln!("Usage: secret-scanner-rs <path> [--json] [--output <file>]");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let config = match parse_args(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error: {}", error);
            print_usage();
            process::exit(2);
        }
    };

    let path = Path::new(&config.path);
    if !path.exists() {
        eprintln!("Error: path does not exist: {}", path.display());
        process::exit(2);
    }

    let mut findings = Vec::new();
    let mut files_scanned = 0;
    scan_path(path, &mut findings, &mut files_scanned);

    let report = if config.json {
        json_report(&findings, files_scanned)
    } else {
        text_report(&findings, files_scanned)
    };

    if let Some(output) = config.output {
        if let Err(error) = fs::write(&output, report) {
            eprintln!("Error: could not write report: {}", error);
            process::exit(2);
        }
        println!("Report written to {}", output);
    } else {
        print!("{}", report);
    }

    if !findings.is_empty() {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    #[test]
    fn parses_json_and_output_options() {
        let config = parse_args(vec![
            ".".to_string(),
            "--json".to_string(),
            "--output".to_string(),
            "report.json".to_string(),
        ])
        .unwrap();

        assert_eq!(config.path, ".");
        assert!(config.json);
        assert_eq!(config.output.as_deref(), Some("report.json"));
    }
}
