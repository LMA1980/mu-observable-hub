use mu_observable_hub::{execute_cli_from_paths, parse_cli_args};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cli_db_path, cmd) = match parse_cli_args(&args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("mu-observable-hub-cli error: {e}");
            std::process::exit(2);
        }
    };

    match execute_cli_from_paths(cli_db_path.as_deref(), &cmd) {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
        }
        Err(e) => {
            eprintln!("mu-observable-hub-cli execution error: {e}");
            std::process::exit(1);
        }
    }
}
