#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("quipu-rs {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--worker") {
        let stdin = io::stdin();
        let stdout = io::stdout();
        if let Err(err) = quipu_rs::run_stdio_worker(stdin.lock(), stdout.lock()) {
            eprintln!("quipu-rs worker error: {}", err);
            process::exit(1);
        }
        return;
    }

    let input = match args.first() {
        Some(path) => match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) => {
                eprintln!("quipu-rs: failed to read '{}': {}", path, err);
                process::exit(1);
            }
        },
        None => {
            let mut buf = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut buf) {
                eprintln!("quipu-rs: failed to read stdin: {}", err);
                process::exit(1);
            }
            buf
        }
    };

    println!("{}", quipu_rs::scan_and_seal(&input));
}
