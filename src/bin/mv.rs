fn main() {
    if let Err(error) = coreutils::transfer::Transfer::Move.run(&coreutils::args()) {
        eprintln!("mv: {error}");
        std::process::exit(1);
    }
}
