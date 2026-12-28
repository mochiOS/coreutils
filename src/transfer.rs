use mochios_file_publication::PrivateDirectory;
use mochios_file_publication::transfer::{Collision, Kind, Operation, Outcome};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn revision(file: &Metadata) -> ((u64, u64), u64, i64, i64, i64, i64) {
    (
        identity(file),
        file.len(),
        file.mtime(),
        file.mtime_nsec(),
        file.ctime(),
        file.ctime_nsec(),
    )
}

fn destination(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn copy(source: &Path, target: &Path, existing: Option<Metadata>) -> io::Result<()> {
    if !fs::metadata(source)?.is_file() || existing.as_ref().is_some_and(|m| !m.is_file()) {
        return Err(io::Error::other("copy requires regular files"));
    }
    let mut input = File::open(source)?;
    let original = input.metadata()?;
    if !original.is_file() {
        return Err(io::Error::other("source is not a regular file"));
    }
    if let Some(file) = &existing {
        if identity(file) == identity(&original) {
            return Err(io::Error::other("source and destination are the same file"));
        }
        // Publishing by rename must not replace a file we cannot open for writing.
        File::options().write(true).open(target)?;
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = PrivateDirectory::new_in(parent, "cp")?;
    let mut output = stage.create_file("data")?;
    let count = io::copy(&mut input, &mut output)?;
    if count != original.len() || revision(&input.metadata()?) != revision(&original) {
        return Err(io::Error::other("source changed during copy"));
    }
    let mode = existing
        .as_ref()
        .map_or(original.mode() & 0o700, |file| file.mode() & 0o777);
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    if destination(target)?.as_ref().map(revision) != existing.as_ref().map(revision) {
        return Err(io::Error::other("destination changed during copy"));
    }
    stage.publish("data", &output, target)
}

#[derive(Clone, Copy)]
pub enum Transfer {
    Copy,
    Move,
}

// A shell command cannot ask how to merge a directory tree. Never replace a
// folder or an entry that appeared after the transfer began.
fn staged(kind: Kind, source: &Path, target: &Path) -> io::Result<()> {
    let mut job = Operation::to_path(kind, source.to_owned(), target)?;
    loop {
        if job.conflict().is_some() {
            job.resolve(Collision::Skip)?;
        }
        job.tick();
        match job.take_result() {
            None => continue,
            Some(Ok(Outcome::Completed(_))) => return Ok(()),
            Some(Ok(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination already exists",
                ));
            }
            Some(Err(message)) => return Err(io::Error::other(message)),
        }
    }
}

impl Transfer {
    fn apply(self, source: &Path, target: &Path, recursive: bool) -> io::Result<()> {
        let existing = destination(target)?;
        let metadata = fs::symlink_metadata(source)?;
        match self {
            Self::Copy if recursive && metadata.is_dir() => staged(Kind::Copy, source, target),
            Self::Copy if recursive && metadata.is_symlink() => Err(io::Error::other(
                "recursive copy does not follow symbolic links",
            )),
            Self::Copy => copy(source, target, existing),
            Self::Move => {
                if existing.as_ref().map(identity) == Some(identity(&metadata)) {
                    return Err(io::Error::other("source and destination are the same file"));
                }
                if existing.as_ref().is_some_and(Metadata::is_dir) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "destination folder already exists",
                    ));
                }
                match fs::rename(source, target) {
                    Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
                        staged(Kind::Move, source, target)
                    }
                    result => result,
                }
            }
        }
    }

    pub fn run(self, args: &[OsString]) -> io::Result<()> {
        let usage = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                match self {
                    Self::Copy => "expected [-R|-r] [--] SOURCE... DESTINATION",
                    Self::Move => "expected [--] SOURCE... DESTINATION",
                },
            )
        };
        let mut recursive = false;
        let mut operands = args;
        while let Some((option, rest)) = operands.split_first() {
            if option == "--" {
                operands = rest;
                break;
            }
            if matches!(self, Self::Copy) && (option == "-r" || option == "-R") {
                recursive = true;
                operands = rest;
            } else {
                if operands
                    .iter()
                    .any(|arg| arg.as_encoded_bytes().starts_with(b"-"))
                {
                    return Err(usage());
                }
                break;
            }
        }
        let [sources @ .., last] = operands else {
            return Err(usage());
        };
        let dest = Path::new(last);
        let directory = dest.is_dir();
        if sources.is_empty() || (sources.len() > 1 && !directory) {
            return Err(usage());
        }
        // Resolve the entire batch before changing any directory entry.
        let mut names = std::collections::HashSet::new();
        let mut plan = Vec::with_capacity(sources.len());
        for name in sources {
            let source = Path::new(name);
            let target = if directory {
                let base = source.file_name().ok_or_else(usage)?;
                if !names.insert(base) {
                    return Err(io::Error::other(format!(
                        "multiple sources for {}",
                        dest.join(base).display()
                    )));
                }
                dest.join(base)
            } else {
                dest.to_owned()
            };
            plan.push((source, target));
        }
        for (source, target) in plan {
            self.apply(source, &target, recursive).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{} -> {}: {error}", source.display(), target.display()),
                )
            })?;
        }
        Ok(())
    }
}
