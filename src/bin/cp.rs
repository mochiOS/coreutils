fn main() {
    if let Err(error) = coreutils::transfer::Transfer::Copy.run(&coreutils::args()) {
        eprintln!("cp: {error}");
        std::process::exit(1);
    }
}
