use std::env;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    std::process::exit(pure_guards::pre_tool_guard::run_cli(&args));
}
