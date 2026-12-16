//! Local maintainer aid. Never fetch, execute, or promote the supplied file.
use std::io::{self, Read};
use yopo_rs::{LIMIT, check_installer};

fn main() -> io::Result<()> {
    let mut source = String::new();
    io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_string(&mut source)?;
    let report = check_installer(&source);
    if report.code() == 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected a nonempty UTF-8 script up to 256 KiB without null bytes",
        ));
    }
    let inventory = if report.actions_partial() {
        eprintln!("Partial analysis. Review the complete file independently.");
        serde_json::json!({"actions_version":0,"actions":[]})
    } else {
        let actions: Vec<_> = report.actions().iter().map(|a| a.key()).collect();
        serde_json::json!({"actions_version":1,"actions":actions})
    };
    println!("{}", serde_json::to_string_pretty(&inventory)?);
    Ok(())
}
