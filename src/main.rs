use std::fs;

fn main() {
    let content = fs::read_to_string("sample.txt")
        .expect("sample.txt kiyawanna bari una");

    let keywords = ["api_key", "password", "token"];

    for (index, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();

        for keyword in keywords {
            if lower.contains(keyword) {
                println!("Line {}: {} found", index + 1, keyword);
            }
        }
    }
}