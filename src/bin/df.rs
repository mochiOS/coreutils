use mochios_filesystem_protocol::volume_status::READ_ONLY;
use mochios_posix_client::{Client, ClientError, StatAtBase};
use std::path::PathBuf;

fn size(bytes: u128, human: bool) -> String {
    if !human {
        return bytes.div_ceil(1024).to_string();
    }
    let mut unit = 1u128;
    for suffix in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"] {
        let tenths = (bytes * 10 + unit / 2) / unit;
        if tenths < 10240 || suffix == "YiB" {
            return format!("{}.{}{suffix}", tenths / 10, tenths % 10);
        }
        unit *= 1024;
    }
    unreachable!()
}

fn describe(err: ClientError<mochi_user_syscall::SysError>) -> std::io::Error {
    let code = match err {
        ClientError::Remote(code) => code.saturating_abs(),
        ClientError::Transport(error) => {
            i32::try_from(error.raw().unsigned_abs()).unwrap_or(libc::EIO)
        }
        _ => libc::EIO,
    };
    std::io::Error::from_raw_os_error(code)
}

fn main() {
    let mut paths = Vec::<PathBuf>::new();
    let mut human = false;
    let mut options = true;
    for arg in coreutils::args() {
        match arg.to_str().filter(|_| options) {
            Some("--") => options = false,
            Some("-h") => human = true,
            Some("-k") => human = false,
            Some(s) if s.starts_with('-') => coreutils::usage("df", "[-h|-k] [--] [PATH...]"),
            _ => paths.push(arg.into()),
        }
    }
    if paths.is_empty() {
        let inventory = appcore::storage::inventory().unwrap_or_else(|_| {
            eprintln!("df: cannot list mounted volumes");
            std::process::exit(1)
        });
        paths.extend(
            inventory
                .entries
                .into_iter()
                .filter_map(|entry| entry.mount.map(PathBuf::from)),
        );
        if paths.is_empty() {
            eprintln!("df: no mounted volumes reported");
            std::process::exit(1)
        }
    }
    let client = Client::from_syscall_launch_context().unwrap_or_else(|err| {
        eprintln!("df: filesystem unavailable: {}", describe(err));
        std::process::exit(1)
    });
    let mut failed = false;
    let total = if human { "Size" } else { "1K-blocks" };
    println!(
        "Volume {total:>10} {:>10} {:>10}  Use% Mode Path",
        "Used", "Available"
    );
    for path in paths {
        let base = if path.is_absolute() {
            StatAtBase::ProcessRoot
        } else {
            StatAtBase::ProcessCwd
        };
        let status = match client.volume_status_at(base, path.as_os_str().as_encoded_bytes()) {
            Ok(status) => status,
            Err(err) => {
                eprintln!("df: {}: {}", path.display(), describe(err));
                failed = true;
                continue;
            }
        };
        let used = status.blocks - status.free_blocks;
        let amount = |n: u64| size(u128::from(n) * u128::from(status.block_bytes), human);
        let percent = (status.blocks != 0)
            .then(|| (u128::from(used) * 100).div_ceil(u128::from(status.blocks)));
        let usage = percent.map_or_else(|| "-".into(), |n| format!("{n}%"));
        let mode = if status.flags & READ_ONLY != 0 {
            "ro"
        } else {
            "rw"
        };
        println!(
            "{:>6} {:>10} {:>10} {:>10} {usage:>5} {mode:>4} {}",
            status.filesystem_id,
            amount(status.blocks),
            amount(used),
            amount(status.free_blocks),
            path.display()
        );
    }
    if failed {
        std::process::exit(1)
    }
}
