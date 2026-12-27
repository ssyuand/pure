fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(pure_agy_safe::run_main(args));
}
