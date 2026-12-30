use std::fs::File;
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1).peekable();
    let mut stdout = io::stdout().lock();
    let mut failed = false;

    if args.peek().is_none() {
        io::copy(&mut io::stdin().lock(), &mut stdout)?;
    }
    for arg in args {
        if arg == "-" {
            io::copy(&mut io::stdin().lock(), &mut stdout)?;
            continue;
        }
        match File::open(&arg) {
            Ok(mut file) => {
                io::copy(&mut file, &mut stdout)?;
            }
            Err(error) => {
                eprintln!("cat: {}: {error}", arg.to_string_lossy());
                failed = true;
            }
        }
    }
    stdout.flush()?;
    if failed {
        std::process::exit(1);
    }
    Ok(())
}
