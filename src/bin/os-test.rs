//! The KVM quality suite runs through the same launch and capability policy as
//! any other installed command. Reports use the ordinary diagnostic console.
#[cfg(not(target_os = "mochios"))]
fn main() {
    eprintln!("os-test requires mochiOS; use mmake host-test on the host");
    std::process::exit(77);
}

#[cfg(target_os = "mochios")]
#[path = "../spawn_profile.rs"]
mod spawn_profile;

#[cfg(target_os = "mochios")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [flag, id] if flag == "--case" => native::run_one(id),
        [flag, code] if flag == "--exit-stamp" && matches!(code.as_str(), "0" | "1") => {
            spawn_profile::exit_stamp(code == "1", false)
        }
        #[cfg(target_arch = "x86_64")]
        [flag, code] if flag == "--exit-cpu" && matches!(code.as_str(), "0" | "1") => {
            spawn_profile::exit_stamp(code == "1", true)
        }
        [flag] if flag == "--exit-clock" => spawn_profile::exit_clock(),
        [flag] if matches!(flag.as_str(), "--wait-direct" | "--wait-observe" | "--wait-reap") => {
            match spawn_profile::direct_wait(flag) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("direct wait: {error}");
                    1
                }
            }
        }
        [flag] if flag == "--ipc-profile" => match native::ipc_profile() {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("IPC profile: {error}");
                1
            }
        },
        [flag] if flag == "--wait-profile"
            || (cfg!(target_arch = "x86_64") && flag == "--wait-cpu") => match spawn_profile::wait_profile(flag == "--wait-cpu") {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("wait profile: {error}");
                1
            }
        },
        [flag] if matches!(flag.as_str(), "--spawn-profile" | "--spawn-setup") => {
            match spawn_profile::run(flag == "--spawn-setup") {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("spawn profile: {error}");
                    1
                }
            }
        }
        [flag, id] if flag == "--time" => {
            let start = std::time::Instant::now();
            let status = native::run_one(id);
            let elapsed = start.elapsed();
            if status == 0 {
                println!("PASS {id} {} us", elapsed.as_micros());
            }
            status
        }
        [flag, run_id] if flag == "--kvm" => native::run_kvm(run_id),
        [flag] if flag == "--autorun" => native::run_autorun(),
        [run_id, selected @ ..] => native::run_report(run_id, selected),
        _ => {
            eprintln!(
                "usage: os-test RUN_ID [CASE_ID ...] | os-test --kvm RUN_ID | os-test --autorun | os-test --case CASE_ID | os-test --time CASE_ID | os-test --spawn-profile | os-test --spawn-setup | os-test --wait-direct | os-test --wait-observe | os-test --wait-reap | os-test --wait-profile | os-test --wait-cpu (x86_64) | os-test --ipc-profile"
            );
            2
        }
    };
    std::process::exit(result);
}

/// Injected test plan shared by the host driver and the guest case. It is a
/// line-oriented `key=value` file: the host writes it into the Data partition
/// before boot, so no interactive input is needed.
struct Plan {
    values: std::collections::BTreeMap<String, String>,
}

impl Plan {
    fn parse(text: &str) -> Result<Self, String> {
        let mut values = std::collections::BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("plan line {}: expected key=value", index + 1))?;
            let (key, value) = (key.trim(), value.trim());
            if key.is_empty()
                || value.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(format!("plan line {}: invalid entry", index + 1));
            }
            if values.insert(key.to_string(), value.to_string()).is_some() {
                return Err(format!("plan line {}: duplicate key {key}", index + 1));
            }
        }
        Ok(Self { values })
    }

    fn required(&self, key: &str) -> Result<&str, String> {
        self.values
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| format!("plan is missing {key}"))
    }

    fn optional(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn cases(&self) -> Result<Vec<String>, String> {
        let mut cases = Vec::new();
        for id in self.required("cases")?.split(',') {
            let id = id.trim();
            if id.is_empty()
                || id.len() > 64
                || !id.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'.'
                        || byte == b'-'
                })
            {
                return Err(format!("plan has an invalid case id: {id:?}"));
            }
            if cases.iter().any(|existing| existing == id) {
                return Err(format!("plan repeats case {id}"));
            }
            cases.push(id.to_string());
        }
        if cases.is_empty() {
            return Err("plan selects no cases".into());
        }
        Ok(cases)
    }
}

/// Flat JSON objects printed by `pkg list --json`. The output is an array of
/// objects with string/bool fields only; we still track strings and braces so a
/// malformed or truncated listing is an error instead of "not installed".
fn json_objects(json: &str) -> Result<Vec<&str>, String> {
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in json.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => {
                if depth == 0 {
                    start = index;
                }
                depth += 1;
            }
            b'}' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| "unbalanced JSON object".to_string())?;
                if depth == 0 {
                    objects.push(&json[start..=index]);
                }
            }
            _ => {}
        }
    }
    if depth != 0 || in_string {
        return Err("incomplete JSON listing".into());
    }
    Ok(objects)
}

fn json_string_field(object: &str, name: &str) -> Option<String> {
    let needle = format!("\"{name}\":");
    let start = object.find(&needle)? + needle.len();
    let rest = object[start..].trim_start();
    let quoted = rest.strip_prefix('"')?;
    let mut value = String::new();
    let mut escaped = false;
    for character in quoted.chars() {
        if escaped {
            value.push(match character {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => return None,
                other => other,
            });
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            return Some(value);
        } else {
            value.push(character);
        }
    }
    None
}

fn json_bool_field(object: &str, name: &str) -> Option<bool> {
    let needle = format!("\"{name}\":");
    let start = object.find(&needle)? + needle.len();
    let rest = object[start..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// `(version, installed)` for one package ID, or `None` when it is absent.
fn package_state(json: &str, package_id: &str) -> Result<Option<(String, bool)>, String> {
    for object in json_objects(json)? {
        if json_string_field(object, "package_id").as_deref() == Some(package_id) {
            let version = json_string_field(object, "version")
                .ok_or_else(|| "package entry has no version".to_string())?;
            let installed = json_bool_field(object, "installed")
                .ok_or_else(|| "package entry has no installed flag".to_string())?;
            return Ok(Some((version, installed)));
        }
    }
    Ok(None)
}

#[cfg(target_os = "mochios")]
mod native {
    use super::{Plan, package_state};
    use mochi_user_platform as p;
    use mochios_test_support::{Case, Reporter, TestResult, require, run_suite};
    use std::{
        fs,
        io::{self, Read, Seek, SeekFrom, Write},
        process::Command,
        thread,
    };

    fn send_report(bytes: &[u8]) -> io::Result<()> {
        p::io::stdout(bytes).map_err(|err| {
            if err.native_error() == Some(mochi_user_syscall::NativeError::AccessDenied) {
                io::Error::new(io::ErrorKind::PermissionDenied,
                    "Serial reporting requires kernel.debug. Use a development autorun image for KVM, or run a single test here with os-test --time CASE_ID.")
            } else {
                io::Error::other(format!("serial report failed: {err:?}"))
            }
        })
    }

    /// Buffer a complete frame before sending it to the diagnostic console.
    #[derive(Default)]
    pub struct ReportWriter(Vec<u8>);
    impl Write for ReportWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.0.len().saturating_add(bytes.len()) > 65536 {
                return Err(io::Error::other("test report exceeded its frame limit"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.0.is_empty() {
                return Ok(());
            }
            let mut framed = b"\nMOCHIOS_TEST_JSON ".to_vec();
            framed.extend_from_slice(&self.0);
            send_report(&framed)?;
            self.0.clear();
            Ok(())
        }
    }
    pub fn finish_report(run_id: &str, status: i32) -> io::Result<()> {
        send_report(format!("\nMOCHIOS_TEST_FINISH {run_id} {status}\n").as_bytes())
    }

    // Keep this order in sync with tests/catalog.toml for keyboard-driven KVM.
    pub const CASES: &[Case] = &[
        Case {
            id: "native.identity",
            timeout_seconds: 30,
            run: identity,
        },
        Case {
            id: "native.handle-rights",
            timeout_seconds: 30,
            run: handle_rights,
        },
        Case {
            id: "native.ipc-transfer",
            timeout_seconds: 30,
            run: ipc_transfer,
        },
        Case {
            id: "posix.files",
            timeout_seconds: 30,
            run: files,
        },
        Case {
            id: "posix.document-save",
            timeout_seconds: 30,
            run: guarded_save,
        },
        Case {
            id: "cli.files",
            timeout_seconds: 30,
            run: file_commands,
        },
        Case {
            id: "cli.volumes",
            timeout_seconds: 30,
            run: volume_commands,
        },
        Case {
            id: "storage.inventory",
            timeout_seconds: 30,
            run: storage_inventory,
        },
        Case {
            id: "posix.fd-sharing",
            timeout_seconds: 30,
            run: fd_sharing,
        },
        Case {
            id: "posix.process",
            timeout_seconds: 60,
            run: process,
        },
        Case {
            id: "posix.threads",
            timeout_seconds: 30,
            run: threads,
        },
        Case {
            id: "security.launch-authorization",
            timeout_seconds: 30,
            run: launch_authorization,
        },
        Case {
            id: "security.signed-image",
            timeout_seconds: 30,
            run: signed_image,
        },
        Case {
            id: "runtime.memory-alias",
            timeout_seconds: 30,
            run: memory_alias,
        },
        Case {
            id: "runtime.usage",
            timeout_seconds: 30,
            run: usage,
        },
        Case {
            id: "runtime.sleep-and-resume",
            timeout_seconds: 30,
            run: sleep_and_resume,
        },
        Case {
            id: "runtime.child-stdio",
            timeout_seconds: 30,
            run: child_stdio,
        },
        Case {
            id: "runtime.path-resolution",
            timeout_seconds: 30,
            run: path_resolution,
        },
        Case {
            id: "runtime.service-lookup",
            timeout_seconds: 30,
            run: service_lookup,
        },
        Case {
            id: "runtime.c-allocator",
            timeout_seconds: 30,
            run: c_allocator,
        },
        Case {
            id: "runtime.cpu-features",
            timeout_seconds: 30,
            run: cpu_features,
        },
        Case {
            id: "runtime.mapped-file",
            timeout_seconds: 60,
            run: mapped_file,
        },
        Case {
            id: "runtime.io-errors",
            timeout_seconds: 60,
            run: io_errors,
        },
        Case {
            id: "runtime.ipc-profile",
            timeout_seconds: 60,
            run: ipc_profile,
        },
    ];

    /// These cases require a specific disposable disk or inbox.
    const FIXTURE_CASES: &[Case] = &[
        Case {
            id: "package.distribution",
            timeout_seconds: 300,
            run: package_distribution,
        },
        Case {
            id: "storage.checkpoint",
            timeout_seconds: 30,
            run: save_checkpoint,
        },
        Case {
            id: "storage.unclean",
            timeout_seconds: 30,
            run: || protected_data(appcore::storage::ReadOnlyReason::Unclean),
        },
        Case {
            id: "storage.interrupted",
            timeout_seconds: 30,
            run: interrupted_copy,
        },
        Case {
            id: "storage.bitmap",
            timeout_seconds: 30,
            run: || protected_data(appcore::storage::ReadOnlyReason::Errors),
        },
        Case {
            id: "storage.repaired",
            timeout_seconds: 30,
            run: || {
                let snapshot = appcore::storage::inventory().map_err(error)?;
                require(
                    snapshot.entries.iter().any(|entry| {
                        entry.mount.as_deref() == Some("/") && entry.read_only == Some(false)
                    }),
                    "Data did not return to read-write after repair",
                )?;
                require(
                    fs::read("/tmp/recovery-original").map_err(error)? == b"original contents\n",
                    "original file unavailable after repair",
                )
            },
        },
    ];

    fn save_checkpoint() -> TestResult {
        use mochios_posix_client::{
            Client, OpenAtBase, RenameGuard, StatAtBase, SyscallEndpointTransport, file_revision,
        };
        use mochios_posix_protocol as wire;

        let path = "/tmp/recovery-original";
        let inventory = appcore::storage::inventory().map_err(error)?;
        if inventory.entries.iter().any(|entry| {
            entry.mount.as_deref() == Some("/") && entry.read_only == Some(true)
        }) {
            return require(fs::read(path).map_err(error)? == b"original contents\n",
                "synced document did not survive the interruption");
        }

        let client = Client::new(SyscallEndpointTransport::from_launch_context().map_err(error)?);
        let dir = client.open_at(OpenAtBase::ProcessRoot,
            wire::OPEN_READ | wire::OPEN_DIRECTORY | wire::OPEN_NOFOLLOW, 0, "/tmp").map_err(error)?;
        let _dir = Handle(dir.handle);
        let base = StatAtBase::Directory(dir);
        let mut file = fs::File::create_new("/tmp/recovery-stage").map_err(error)?;
        file.write_all(b"original contents\n").map_err(error)?;
        file.sync_all().map_err(error)?;
        drop(file);
        let revision = |name: &str| {
            let status = client.stat_at(base, wire::STAT_NOFOLLOW, name).map_err(error)?;
            file_revision(status).ok_or_else(|| format!("missing revision for {name}"))
        };
        let guard = RenameGuard { source: revision("recovery-stage")?, destination: None };
        let published = client.rename_at_checked(base, "recovery-stage", base,
            "recovery-original", Some(guard)).map_err(error)?;
        client.fsync(dir).map_err(error)?;
        require(published == Some(revision("recovery-original")?)
            && fs::read(path).map_err(error)? == b"original contents\n",
            "checkpoint publication failed")
    }

    fn interrupted_copy() -> TestResult {
        let snapshot = appcore::storage::inventory().map_err(error)?;
        if snapshot.entries.iter().any(|entry| {
            entry.mount.as_deref() == Some("/") && entry.read_only == Some(true)
        }) {
            // The host independently checks the exact reason against the
            // offline allocation diagnostics for this particular power cut.
            return protected_data(interruption_reason()?);
        }

        // The first boot must be interrupted by the host. If the second
        // boot is wrongly writable, create_new refuses to replace evidence.
        let source = "/tmp/test-inbox/source";
        require(fs::metadata(source).map_err(error)?.len() == 32 * 1024 * 1024,
            "missing copy fixture")?;
        let path = "/tmp/recovery-original";
        require(fs::read(path).map_err(error)? == b"original contents\n",
            "checkpoint missing before copy")?;
        let marker = fs::File::create_new("/tmp/recovery-copy-started").map_err(error)?;
        marker.sync_all().map_err(error)?;
        drop(marker);
        // Use the same cp entry point as cli.files. The standalone cp binary
        // also requests home write access, which os-test cannot delegate.
        let result = coreutils::transfer::Transfer::Copy.run(&[source.into(), path.into()]);
        Err(format!("copy terminated before interruption: {result:?}"))
    }

    fn interruption_reason() -> Result<appcore::storage::ReadOnlyReason, String> {
        use appcore::storage::ReadOnlyReason::{Unclean, Errors};
        let observation = appcore::storage::inventory_observation().map_err(error)?;
        let root = observation.snapshot.entries.iter()
            .find(|entry| entry.mount.as_deref() == Some("/") && entry.read_only == Some(true))
            .ok_or_else(|| "interrupted Data is not protected".to_owned())?;
        match observation.read_only_reason(root.id).map_err(error)? {
            reason @ (Unclean | Errors) => Ok(reason),
            other => Err(format!("unexpected interruption diagnosis: {other:?}")),
        }
    }

    fn protected_data(expected: appcore::storage::ReadOnlyReason) -> TestResult {
        const EROFS: i32 = 30;
        let observed = appcore::storage::inventory_observation().map_err(error)?;
        let root = observed.snapshot.entries.iter()
            .find(|entry| entry.mount.as_deref() == Some("/"))
            .ok_or_else(|| "Data mount missing".to_owned())?;
        let reason = observed.read_only_reason(root.id).map_err(error)?;
        require(root.read_only == Some(true) && reason == expected,
            &format!("expected read-only Data ({expected:?}), got {root:?}, {reason:?}"))?;
        require(fs::read("/tmp/recovery-original").map_err(error)? == b"original contents\n",
            "Data lost the original file")?;
        let probe = format!("/tmp/recovery-write-{}", std::process::id());
        match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
            Err(e) if e.raw_os_error() == Some(EROFS) => Ok(()),
            Err(e) => Err(format!("expected EROFS, got {e}")),
            Ok(_) => {
                let _ = fs::remove_file(probe);
                Err("Data accepted a write".to_owned())
            }
        }
    }

    pub fn run_one(id: &str) -> i32 {
        if let Some(case) = FIXTURE_CASES.iter().find(|case| case.id == id) {
            return mochios_test_support::run_case(core::slice::from_ref(case), id);
        }
        mochios_test_support::run_case(CASES, id)
    }
    fn error(e: impl std::fmt::Debug) -> String {
        format!("{e:?}")
    }
    struct Handle(u32);
    impl Drop for Handle {
        fn drop(&mut self) {
            let _ = p::handle::close(self.0);
        }
    }
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Result<Self, String> {
            let path = std::env::temp_dir().join(format!("mochios-test-{}", std::process::id()));
            fs::create_dir(&path).map_err(error)?;
            Ok(Self(path))
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mapped_file() -> TestResult {
        use mochios_posix_client::memory::{MAP_SHARED, MS_SYNC, PROT_READ, PROT_WRITE};
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn msync(addr: *mut libc::c_void, len: usize, flags: i32) -> i32;
        }
        let dir = Scratch::new()?;
        let path = dir.0.join("mapped");
        let mut file = fs::File::create_new(&path).map_err(error)?;
        file.write_all(&[0x35; 4096]).map_err(error)?;
        // The file has a full page and remains open until the mapping is removed.
        let addr = unsafe {
            libc::mmap(std::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE,
                       MAP_SHARED, file.as_raw_fd(), 0)
        };
        require(addr as isize != -1 && !addr.is_null(), "file mmap failed")?;
        let (first, sync, release) = unsafe {
            let bytes = addr.cast::<u8>();
            let first = bytes.read_volatile();
            bytes.add(4095).write_volatile(0x7b);
            (first, msync(addr, 4096, MS_SYNC), libc::munmap(addr, 4096))
        };
        require(first == 0x35 && sync == 0 && release == 0, "mapping read, sync or unmap failed")?;
        drop(file);
        let bytes = fs::read(path).map_err(error)?;
        require(bytes.len() == 4096 && bytes[4095] == 0x7b, "mapped write not persisted")
    }

    fn io_errors() -> TestResult {
        let dir = Scratch::new()?;
        let file = dir.0.join("file");
        fs::write(&file, b"one").map_err(error)?;
        let collision = fs::File::create_new(&file).expect_err("exclusive create replaced existing file");
        require(collision.kind() == io::ErrorKind::AlreadyExists, "incorrect EEXIST")?;
        require(fs::read(&file).map_err(error)? == b"one", "failed create changed content")?;
        require(fs::write("/system/os-test-denied", b"x").is_err(), "System write allowed")
    }

    fn memory_alias() -> TestResult {
        use p::syscall::{MEMORY_ACCESS_READ, MEMORY_ACCESS_WRITE};
        let object = p::memory_object::MemoryObject::create(8192).map_err(error)?;
        let mut writer = object.map(0, 8192, MEMORY_ACCESS_READ | MEMORY_ACCESS_WRITE).map_err(error)?;
        let reader = object.map(0, 8192, MEMORY_ACCESS_READ).map_err(error)?;
        require(writer.address() != reader.address(), "mappings alias the same address")?;
        for (offset, value) in [(0, 1u8), (4095, 2), (4096, 3), (8191, 4)] {
            // Both mappings are live, single-threaded and cover these byte offsets.
            unsafe {
                require(reader.as_ptr().add(offset).read_volatile() == 0, "new page not zeroed")?;
                writer.as_mut_ptr().add(offset).write_volatile(value);
                require(reader.as_ptr().add(offset).read_volatile() == value, "alias not coherent")?;
            }
        }
        writer.unmap().map_err(|(_, e)| error(e))?;
        require(unsafe { reader.as_ptr().read_volatile() } == 1, "unmap affected peer")?;
        reader.unmap().map_err(|(_, e)| error(e))
    }

    fn usage() -> TestResult {
        let before = p::syscall::execution::memory_usage(None).map_err(error)?;
        let mut data = vec![0u8; 1024 * 1024];
        for byte in data.iter_mut().step_by(4096) {
            *byte = 42;
        }
        let after = p::syscall::execution::memory_usage(None).map_err(error)?;
        std::hint::black_box(&data);
        require(after.current_bytes != 0 && after.peak_bytes >= after.current_bytes
            && after.peak_bytes >= before.peak_bytes, "invalid resident or peak usage")
    }

    fn sleep_and_resume() -> TestResult {
        let start = p::time::monotonic_milliseconds().map_err(error)?;
        p::thread::sleep_milliseconds(40).map_err(error)?;
        let end = p::time::monotonic_milliseconds().map_err(error)?;
        require(end >= start + 39, "sleep returned before deadline")
    }

    fn child_stdio() -> TestResult {
        let dir = Scratch::new()?;
        let file = dir.0.join("output");
        let status = Command::new("/system/bin/echo")
            .args(["mochi OS", "日本語", "42"])
            .stdout(fs::File::create(&file).map_err(error)?)
            .status().map_err(error)?;
        require(status.success(), "echo failed")?;
        require(fs::read(&file).map_err(error)? == "mochi OS 日本語 42\n".as_bytes(), "argv or redirected stdout changed")?;

        let input = dir.0.join("input");
        let output = dir.0.join("copy");
        let bytes = [0, 255, 10, 65].repeat(2049);
        fs::write(&input, &bytes).map_err(error)?;
        for mixed in [false, true] {
            let mut cat = Command::new("/system/bin/cat");
            let mut expected = bytes.clone();
            if mixed {
                cat.arg(&file).arg("-").arg("-").arg(&file);
                let text = fs::read(&file).map_err(error)?;
                expected = [text.as_slice(), &bytes, &text].concat();
            }
            let status = cat.stdin(fs::File::open(&input).map_err(error)?)
                .stdout(fs::File::create(&output).map_err(error)?)
                .status().map_err(error)?;
            require(status.success(), "cat failed")?;
            require(fs::read(&output).map_err(error)? == expected, "cat changed stdin bytes or operand order")?;
        }
        Ok(())
    }

    fn path_resolution() -> TestResult {
        let dir = Scratch::new()?;
        fs::create_dir(dir.0.join("nested")).map_err(error)?;
        fs::write(dir.0.join("value"), b"original").map_err(error)?;
        let path = dir.0.join("nested/.././value");
        require(fs::read(&path).map_err(error)? == b"original", "relative traversal changed file")?;
        fs::rename(&path, dir.0.join("nested/moved")).map_err(error)?;
        let missing = fs::read(path).expect_err("renamed path still openable");
        require(missing.kind() == io::ErrorKind::NotFound, "missing path was not ENOENT")?;
        require(fs::read(dir.0.join("nested/moved")).map_err(error)? == b"original", "rename lost data")
    }

    fn service_lookup() -> TestResult {
        let first = broker()?;
        require(first != 0 && first == broker()?, "capability service changed during lookup")?;
        require(p::process::find_by_name("os-test.absent.service").map_err(error)? == 0, "absent service resolved")
    }

    fn c_allocator() -> TestResult {
        // No Rust owner or alias exists for the C allocation.
        unsafe {
            let ptr = libc::calloc(8192, 1).cast::<u8>();
            require(!ptr.is_null(), "calloc failed")?;
            let zero = ptr.read() == 0 && ptr.add(8191).read() == 0;
            ptr.add(8191).write(42);
            let larger = libc::realloc(ptr.cast(), 16384).cast::<u8>();
            if larger.is_null() {
                libc::free(ptr.cast());
                return Err("realloc failed".into());
            }
            let preserved = larger.add(8191).read() == 42;
            libc::free(larger.cast());
            require(zero && preserved, "C allocator did not preserve bytes")
        }
    }

    fn cpu_features() -> TestResult {
        #[cfg(target_arch = "x86_64")]
        {
            let cpu = core::arch::x86_64::__cpuid(0);
            require(cpu.eax >= 1 && cpu.ebx != 0, "missing CPU vendor or leaf")?;
            let features = core::arch::x86_64::__cpuid(1);
            require(features.edx & (1 << 26) != 0 && std::is_x86_feature_detected!("sse2"), "missing SSE2")
        }
        #[cfg(not(target_arch = "x86_64"))]
        Err("CPU feature check is specific to x86_64".into())
    }

    fn identity() -> TestResult {
        let image = p::process::image_info(None).map_err(error)?;
        let context = p::process::thread_security_context(0).map_err(error)?;
        require(
            image.process_id != 0 && image.process_id == context.process_id,
            "native image and security context disagree",
        )?;
        require(
            image.digest_kind == p::syscall::PROCESS_IMAGE_DIGEST_SHA256 && image.digest != [0; 32],
            "missing native image measurement",
        )
    }
    fn handle_rights() -> TestResult {
        let object = p::memory_object::MemoryObject::create_resizable(16).map_err(error)?;
        p::handle::write_at(object.handle(), b"test", 0).map_err(error)?;
        let read = Handle(
            p::handle::duplicate(
                object.handle(),
                p::handle::HANDLE_RIGHT_READ | p::handle::HANDLE_RIGHT_DUPLICATE,
            )
            .map_err(error)?,
        );
        let mut bytes = [0; 4];
        require(
            p::handle::read_at(read.0, &mut bytes, 0).map_err(error)? == 4 && bytes == *b"test",
            "restricted read failed",
        )?;
        require(
            matches!(p::handle::write_at(read.0,b"bad",0),Err(e) if e.raw()==p::syscall::NativeError::AccessDenied.into_raw() as i64),
            "read-only handle allowed write",
        )?;
        require(
            matches!(p::handle::duplicate(read.0,p::handle::HANDLE_RIGHT_WRITE),Err(e) if e.raw()==p::syscall::NativeError::AccessDenied.into_raw() as i64),
            "duplicate widened handle rights",
        )
    }
    pub fn ipc_profile() -> TestResult {
        const BATCHES: u32 = 10;
        const CALLS: u32 = 64;
        const CLOCKS: u32 = 8192;
        let now = || p::time::monotonic_nanoseconds().map_err(error);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || -> TestResult {
            let endpoint = Handle(p::ipc::create_handle().map_err(error)?);
            tx.send(endpoint.0).map_err(error)?;
            let mut bytes = [0; 4];
            for sequence in 0..BATCHES * CALLS {
                let message = p::ipc::wait(u64::from(endpoint.0), &mut bytes).map_err(error)?;
                require(message as u32 == 4 && bytes == sequence.to_le_bytes(), "bad request")?;
                p::ipc::reply(message >> 32, &bytes).map_err(error)?;
            }
            Ok(())
        });
        let endpoint = rx.recv().map_err(error)?;
        println!("batch clocks calls clock_us ipc_us");
        for batch in 0..BATCHES {
            let start = now()?;
            for _ in 0..CLOCKS {
                std::hint::black_box(now()?);
            }
            let middle = now()?;
            for i in 0..CALLS {
                let request = (batch * CALLS + i).to_le_bytes();
                let mut reply = [0; 4];
                let result = p::ipc::call(u64::from(endpoint), &request, &mut reply).map_err(error)?;
                require(result as u32 == 4 && reply == request, "bad reply")?;
            }
            let end = now()?;
            let clock_us = (middle - start) / 1000;
            let ipc_us = (end - middle) / 1000;
            println!("{batch} {CLOCKS} {CALLS} {clock_us} {ipc_us}");
        }
        worker.join().map_err(|_| "IPC worker panicked".to_string())?
    }

    fn ipc_transfer() -> TestResult {
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || -> TestResult {
            let endpoint = Handle(p::ipc::create_handle().map_err(error)?);
            tx.send(endpoint.0).map_err(error)?;
            let mut request = [0; 8];
            let mut handles = p::ipc::IpcObjectHandles::default();
            let message =
                p::ipc::wait_object_handles(u64::from(endpoint.0), &mut request, &mut handles)
                    .map_err(error)?;
            require(handles.count == 1, "IPC attachment missing")?;
            let received = Handle(handles.handles[0].handle);
            require(
                handles.handles[0].rights == p::handle::HANDLE_RIGHT_READ,
                "IPC broadened rights",
            )?;
            let mut bytes = [0; 4];
            require(
                p::handle::read_at(received.0, &mut bytes, 0).map_err(error)? == 4
                    && bytes == *b"test",
                "transferred object differs",
            )?;
            require(
                p::handle::write_at(received.0, b"bad", 0).is_err(),
                "transferred read-only object allowed write",
            )?;
            p::ipc::reply(message >> 32, b"ok").map_err(error)?;
            Ok(())
        });
        let endpoint = rx.recv().map_err(error)?;
        let object = p::memory_object::MemoryObject::create_resizable(4).map_err(error)?;
        p::handle::write_at(object.handle(), b"test", 0).map_err(error)?;
        let mut attached = p::ipc::IpcObjectHandles::default();
        attached.count = 1;
        attached.handles[0] = p::ipc::IpcObjectHandle {
            handle: object.handle(),
            reserved: 0,
            rights: p::handle::HANDLE_RIGHT_READ,
        };
        let mut reply = [0; 8];
        let result = p::ipc::call_object_handles(endpoint, b"read", &mut reply, &mut attached)
            .map_err(error)?;
        require(
            result as u32 == 2 && &reply[..2] == b"ok" && attached.count == 0,
            "bad IPC reply",
        )?;
        worker
            .join()
            .map_err(|_| "IPC worker panicked".to_string())?
    }
    fn guarded_save() -> TestResult {
        use mochios_posix_client::{
            Client, ClientError, OpenAtBase, RenameGuard, StatAtBase, SyscallEndpointTransport,
            file_revision,
        };
        use mochios_posix_protocol as wire;

        let scratch = Scratch::new()?;
        let destination = scratch.0.join("document");
        let temporary = scratch.0.join("stage");
        let client = Client::new(SyscallEndpointTransport::from_launch_context().map_err(error)?);
        let parent = client.open_at(
            OpenAtBase::ProcessRoot, wire::OPEN_READ | wire::OPEN_DIRECTORY | wire::OPEN_NOFOLLOW,
            0, scratch.0.as_os_str().as_encoded_bytes(),
        ).map_err(error)?;
        let _parent = Handle(parent.handle);
        let base = StatAtBase::Directory(parent);
        let revision = |name: &str| {
            let status = client.stat_at(base, wire::STAT_NOFOLLOW, name).map_err(error)?;
            file_revision(status).ok_or_else(|| format!("missing revision for {name}"))
        };
        fs::write(&temporary, b"draft").map_err(error)?;
        let stage = client.open_at(
            OpenAtBase::Directory(parent), wire::OPEN_READ | wire::OPEN_WRITE | wire::OPEN_BENEATH,
            0, "stage",
        ).map_err(error)?;
        let _stage = Handle(stage.handle);
        client.fsync(stage).map_err(error)?;
        let source = file_revision(client.fstat(stage).map_err(error)?)
            .ok_or_else(|| "missing stage revision".to_string())?;
        let publish = |expected| {
            client.rename_at_checked(base, "stage", base, "document",
                Some(RenameGuard { source, destination: expected }))
        };

        fs::write(&destination, b"first").map_err(error)?;
        require(matches!(publish(None), Err(ClientError::Remote(-11))), "overwrote a new destination")?;
        require(fs::read(&destination).map_err(error)? == b"first"
            && fs::read(&temporary).map_err(error)? == b"draft",
            "creation conflict changed file contents")?;

        let first = revision("document")?;
        fs::write(&destination, b"other").map_err(error)?;
        // Avoid relying on the guest clock ticking between two quick writes.
        use wire::file_time::{Change, Update};
        client.utimens_at(base, "document", Update {
            access: Change::Omit,
            modification: Change::Set { seconds: first.modified.0 + 1, nanoseconds: 0 },
        }, 0).map_err(error)?;
        let edited = revision("document")?;
        require(first.node_id == edited.node_id && first.size == edited.size
            && first.modified != edited.modified, "expected a same-size edit in place")?;
        require(matches!(publish(Some(first)), Err(ClientError::Remote(-11)))
            && fs::read(&destination).map_err(error)? == b"other"
            && fs::read(&temporary).map_err(error)? == b"draft",
            "same-size edit was not preserved")?;

        fs::write(&destination, b"external edit").map_err(error)?;
        require(matches!(publish(Some(edited)), Err(ClientError::Remote(-11))), "overwrote a changed destination")?;
        require(fs::read(&destination).map_err(error)? == b"external edit"
            && fs::read(&temporary).map_err(error)? == b"draft", "conflict changed file contents")?;

        let saved = publish(Some(revision("document")?)).map_err(error)?;
        client.fsync(parent).map_err(error)?;
        require(saved == Some(revision("document")?) && !temporary.exists()
            && fs::read(&destination).map_err(error)? == b"draft", "publication revision or data mismatch")?;

        fs::write(&temporary, b"unrelated").map_err(error)?;
        require(matches!(publish(saved), Err(ClientError::Remote(-11)))
            && fs::read(&destination).map_err(error)? == b"draft"
            && fs::read(&temporary).map_err(error)? == b"unrelated",
            "published a replacement stage")?;
        let cleanup = |id| client.unlink_at_checked(base, 0, "stage", Some(id));
        require(matches!(cleanup(source.node_id), Err(ClientError::Remote(-116)))
            && fs::read(&temporary).map_err(error)? == b"unrelated", "removed a replacement stage")?;
        cleanup(revision("stage")?.node_id).map_err(error)?;
        client.fsync(parent).map_err(error)?;
        require(!temporary.exists() && fs::read(&destination).map_err(error)? == b"draft",
            "cleanup changed the published document")?;

        let created = client.rename_at_checked(
            base, "document", base, "new",
            Some(RenameGuard { source: revision("document")?, destination: None }),
        ).map_err(error)?;
        client.fsync(parent).map_err(error)?;
        require(created == Some(revision("new")?) && !destination.exists()
            && fs::read(scratch.0.join("new")).map_err(error)? == b"draft",
            "guarded creation lost the document or returned the wrong revision")?;

        // Readers such as a preview and an editor may still have two earlier
        // versions open. A third save must publish without invalidating either.
        let path = scratch.0.join("new");
        let mut readers = Vec::new();
        for bytes in [b"first", b"final"] {
            readers.push(fs::File::open(&path).map_err(error)?);
            let mut next = fs::File::create_new(&temporary).map_err(error)?;
            next.write_all(bytes).map_err(error)?;
            next.sync_all().map_err(error)?;
            let guard = RenameGuard {
                source: revision("stage")?,
                destination: Some(revision("new")?),
            };
            let published = client.rename_at_checked(base, "stage", base, "new", Some(guard))
                .map_err(error)?;
            client.fsync(parent).map_err(error)?;
            require(published == Some(revision("new")?) && fs::read(&path).map_err(error)? == bytes,
                "repeated save did not publish the latest revision")?;
        }
        for (mut reader, expected) in readers.into_iter().zip([b"draft", b"first"]) {
            let mut actual = Vec::new();
            reader.read_to_end(&mut actual).map_err(error)?;
            require(actual == expected, "open reader lost its original revision")?;
        }
        require(fs::read_dir(&scratch.0).map_err(error)?.count() == 1
            && fs::read(path).map_err(error)? == b"final", "stale entries after closing readers")
    }

    fn files() -> TestResult {
        let dir = Scratch::new()?;
        let before = dir.0.join("before");
        let after = dir.0.join("after");
        fs::write(&before, b"contents").map_err(error)?;
        let mut open = fs::File::open(&before).map_err(error)?;
        fs::rename(&before, &after).map_err(error)?;
        fs::remove_file(&after).map_err(error)?;
        let mut bytes = Vec::new();
        open.read_to_end(&mut bytes).map_err(error)?;
        require(
            bytes == b"contents" && !after.exists(),
            "unlink invalidated an open file",
        )?;
        require(
            fs::write("/system/mochios-test-forbidden", b"forbidden").is_err(),
            "ordinary command could write System",
        )
    }
    // The standard KVM suite attaches a blank, read-only 33 MiB secondary disk.
    fn storage_inventory() -> TestResult {
        use appcore::storage::{Kind, inventory};
        let snapshot = inventory().map_err(error)?;
        let entries = &snapshot.entries;
        let disks = entries.iter().filter(|e| e.kind == Kind::Disk).count();
        let extra = entries.iter().find(|e| {
            e.kind == Kind::Disk && e.capacity == 33 * 1024 * 1024 && e.read_only == Some(true)
        }).ok_or_else(|| format!("secondary disk missing or wrong access: {disks} disks"))?;
        require(
            disks == 2 && extra.sector_bytes == 4096 && extra.used.is_none()
                && extra.mount.is_none() && extra.format.is_none()
                && !entries.iter().any(|e| e.parent == Some(extra.id)),
            "unexpected secondary disk geometry, layout, or mount",
        )?;
        let boot = entries.iter().find(|e| e.kind == Kind::Disk && e.id != extra.id)
            .ok_or_else(|| "boot disk missing".to_owned())?;
        require(
            boot.capacity > 0 && !boot.capacity_from_partition_map
                && boot.sector_bytes != 0 && boot.capacity % u64::from(boot.sector_bytes) == 0,
            "boot disk has no measured capacity",
        )?;
        for mount in ["/", "/system"] {
            let parent = entries.iter().find(|e| e.mount.as_deref() == Some(mount))
                .and_then(|e| e.parent);
            let part = entries.iter().find(|e| e.kind == Kind::Partition && Some(e.id) == parent)
                .ok_or_else(|| format!("missing partition for {mount}"))?;
            require(
                part.parent == Some(boot.id) && part.capacity > 0
                    && part.start_sector.checked_mul(u64::from(boot.sector_bytes))
                        .and_then(|start| start.checked_add(part.capacity))
                        .is_some_and(|end| end <= boot.capacity),
                "mount outside reported boot disk",
            )?;
        }
        require(
            entries.iter().any(|e| e.mount.as_deref() == Some("/") && e.read_only == Some(false))
                && entries.iter().any(|e| e.mount.as_deref() == Some("/system")
                    && e.read_only == Some(true)),
            "secondary disk changed active mounts",
        )
    }

    fn volume_commands() -> TestResult {
        let df = |args: &[&str]| {
            Command::new("/system/bin/df")
                .args(args)
                .output()
                .map_err(|error| format!("df: {error}"))
        };
        let output = df(&["-k", "/", "/tmp", "/system"])?;
        let text = String::from_utf8_lossy(&output.stdout);
        let rows: Vec<Vec<_>> = text.lines().skip(1).map(|s| s.split_whitespace().collect()).collect();
        require(
            output.status.success() && rows.len() == 3 && rows.iter().all(|r| r.len() == 7),
            &format!("df: {text} {}", String::from_utf8_lossy(&output.stderr)),
        )?;
        for row in &rows {
            let number = |i: usize| row[i].parse::<u128>().map_err(|e| e.to_string());
            let total = number(1)?;
            let used = number(2)?;
            require(total > 0 && used + number(3)? == total, &text)?;
            require(row[4] == format!("{}%", (100 * used).div_ceil(total)), &text)?;
        }
        require(
            rows[0][0] == rows[1][0] && rows[0][0] != rows[2][0]
                && rows[0][5] == "rw" && rows[1][5] == "rw" && rows[2][5] == "ro",
            &text,
        )?;
        let dir = Scratch::new()?;
        let missing = dir.0.join("missing");
        let mounts = df(&[])?;
        let listing = String::from_utf8_lossy(&mounts.stdout);
        require(
            mounts.status.success()
                && listing.lines().any(|line| line.ends_with("rw /"))
                && listing.lines().any(|line| line.ends_with("ro /system")),
            &format!("df: {listing} {}", String::from_utf8_lossy(&mounts.stderr)),
        )?;
        let relative = df(&["-h", "."])?;
        let sizes = String::from_utf8_lossy(&relative.stdout);
        require(
            relative.status.success() && sizes.contains("iB") && sizes.trim_end().ends_with(" ."),
            &format!("relative df: {sizes} {}", String::from_utf8_lossy(&relative.stderr)),
        )?;
        let partial = df(&["-h", "--", missing.to_str().unwrap(), "/system"])?;
        require(
            !partial.status.success() && String::from_utf8_lossy(&partial.stderr).contains("missing")
                && String::from_utf8_lossy(&partial.stdout).contains("ro /system"),
            "df must report a missing path and continue with subsequent paths",
        )
    }

    fn replace_from_files() -> TestResult {
        use mochios_file_publication::transfer::{Collision, Kind, Operation, Outcome};
        use std::io::Read;
        let dir = Scratch::new()?;
        let source = dir.0.join("incoming");
        let target = dir.0.join("current");
        for kind in [Kind::Copy, Kind::Move] {
            fs::write(&source, b"new").map_err(error)?;
            fs::write(&target, b"old").map_err(error)?;
            let mut reader = fs::File::open(&target).map_err(error)?;
            let mut job = Operation::to_path(kind, source.clone(), &target).map_err(error)?;
            require(job.conflict().is_some(), "missing replace confirmation")?;
            job.resolve(Collision::Replace).map_err(error)?;
            let result = loop {
                job.tick();
                if let Some(outcome) = job.take_result() {
                    break outcome?;
                }
                require(job.conflict().is_none(), "unexpected second conflict")?;
            };
            require(matches!(result, Outcome::Completed(_)), "transfer did not finish")?;
            let mut prior = Vec::new();
            reader.read_to_end(&mut prior).map_err(error)?;
            require(prior == b"old" && fs::read(&target).map_err(error)? == b"new",
                "Files replacement changed the reader or lost the destination")?;
            require(source.exists() == (kind == Kind::Copy), "wrong source disposition")?;
        }
        Ok(())
    }

    fn file_commands() -> TestResult {
        use coreutils::transfer::Transfer::{self, Copy, Move};
        replace_from_files()?;
        // os-test can write only to scratch, and cannot delegate home-directory
        // rights to shell commands. Exercise the command entry points in process.
        let dir = Scratch::new()?;
        let run = |command: Transfer, names: &[&str], success: bool| {
            let args: Vec<_> = names.iter().map(|name| dir.0.join(name).into_os_string()).collect();
            let result = command.run(&args);
            require(result.is_ok() == success, &format!("{names:?}: {result:?}"))
        };
        let tree = |flag: &str, from: &str, to: &str| Copy.run(&[
            flag.into(), dir.0.join(from).into_os_string(), dir.0.join(to).into_os_string()
        ]);
        let read = |name: &str| fs::read(dir.0.join(name)).map_err(error);
        let data = b"first\0second";
        fs::write(dir.0.join("source"), data).map_err(error)?;
        fs::write(dir.0.join("other"), b"other").map_err(error)?;
        fs::create_dir(dir.0.join("folder")).map_err(error)?;
        run(Copy, &["source", "other", "folder"], true)?;
        require(read("folder/source")? == data && read("folder/other")? == b"other", "copy mismatch")?;
        fs::create_dir(dir.0.join("batch")).map_err(error)?;
        fs::write(dir.0.join("batch/source"), b"keep").map_err(error)?;
        fs::write(dir.0.join("folder/source"), b"second").map_err(error)?;
        for cmd in [Move, Copy] {
            run(cmd, &["source", "folder/source", "batch"], false)?;
            require(read("batch/source")? == b"keep" && read("source")? == data
                && read("folder/source")? == b"second", "ambiguous batch changed files")?;
        }
        fs::create_dir_all(dir.0.join("folder/nested/empty")).map_err(error)?;
        fs::write(dir.0.join("folder/nested/data"), data).map_err(error)?;
        run(Copy, &["folder", "without-flag"], false)?;
        require(tree("-r", "folder", "folder/nested").is_err(), "recursive self-copy succeeded")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.0.join("folder"), fs::Permissions::from_mode(0o700)).map_err(error)?;
        tree("-R", "folder", "renamed-tree").map_err(error)?;
        let copied_mode = fs::metadata(dir.0.join("renamed-tree")).map_err(error)?.permissions().mode();
        require(copied_mode & 0o777 == 0o700, "folder permissions changed during copy")?;
        fs::create_dir(dir.0.join("batch/renamed-tree")).map_err(error)?;
        run(Move, &["renamed-tree", "batch"], false)?;
        require(!dir.0.join("batch/renamed-tree/source").try_exists().map_err(error)?
            && read("renamed-tree/source")? == b"second", "move replaced an existing folder")?;
        require(read("renamed-tree/nested/data")? == data
            && dir.0.join("renamed-tree/nested/empty").is_dir(), "incomplete tree copy")?;
        tree("-r", "folder", "batch").map_err(error)?;
        fs::write(dir.0.join("batch/folder/source"), b"keep").map_err(error)?;
        require(tree("-r", "folder", "batch").is_err()
            && read("batch/folder/source")? == b"keep", "existing folder was replaced")?;
        run(Move, &["renamed-tree", "moved-tree"], true)?;
        require(read("moved-tree/nested/data")? == data
            && read("folder/nested/data")? == data, "moving the tree damaged its source copy")?;
        run(Copy, &["source", "source"], false)?;
        run(Copy, &["missing", "source"], false)?;
        require(read("source")? == data, "failed copy damaged destination")?;
        run(Copy, &["other", "source"], true)?;
        require(read("source")? == b"other", "replacement failed")?;
        run(Move, &["folder/source", "renamed"], true)?;
        require(read("renamed")? == b"second" && !dir.0.join("folder/source").try_exists().map_err(error)?,
            "rename lost data or retained source")?;
        run(Move, &["renamed", "missing/item"], false)?;
        require(read("renamed")? == b"second", "failed move lost source")
    }

    fn fd_sharing() -> TestResult {
        let dir = Scratch::new()?;
        let path = dir.0.join("offset");
        fs::write(&path, b"abcdef").map_err(error)?;
        let mut first = fs::File::open(&path).map_err(error)?;
        let mut second = first.try_clone().map_err(error)?;
        let mut a = [0; 2];
        let mut b = [0; 2];
        first.read_exact(&mut a).map_err(error)?;
        second.read_exact(&mut b).map_err(error)?;
        require(
            a == *b"ab" && b == *b"cd",
            "duplicate file did not share offset",
        )?;
        second.seek(SeekFrom::Start(0)).map_err(error)?;
        first.read_exact(&mut a).map_err(error)?;
        require(
            a == *b"ab",
            "seek did not update the shared open-file description",
        )
    }
    fn process() -> TestResult {
        for (path, expected) in [("/system/bin/true", 0), ("/system/bin/false", 1)] {
            let status = Command::new(path)
                .status()
                .map_err(|e| format!("{path}: {e}"))?;
            require(
                status.code() == Some(expected),
                &format!("wrong exit status from {path}: {status}"),
            )?;
        }
        Ok(())
    }
    fn threads() -> TestResult {
        let count = std::sync::Arc::new(std::sync::Mutex::new(0));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let count = count.clone();
            workers.push(thread::spawn(move || {
                for _ in 0..100 {
                    *count.lock().unwrap() += 1;
                }
            }));
        }
        for worker in workers {
            worker.join().map_err(|_| "thread failed".to_string())?;
        }
        let value = *count.lock().map_err(error)?;
        require(value == 400, "lost synchronized updates")
    }
    fn broker() -> Result<u32, String> {
        u32::try_from(p::process::find_by_name("capability.service").map_err(error)?).map_err(error)
    }
    fn launch_authorization() -> TestResult {
        for name in ["process.spawn", "fs.read.all"] {
            require(
                p::capability::query(name.as_ptr() as u64, name.len() as u64).map_err(error)? == 1,
                "missing launch-test prerequisites",
            )?;
        }
        let name = "capabilities.manage";
        require(
            p::capability::query(name.as_ptr() as u64, name.len() as u64).map_err(error)? == 0,
            "launch test unexpectedly has policy-management authority",
        )?;
        for class in [2, 3] {
            let request =
                p::capability::encode_resolve_execution_security_request(class, "/system/bin/true")
                    .map_err(error)?;
            let mut reply = [0; 1024];
            let mut returned = p::ipc::IpcObjectHandles::default();
            let message =
                p::ipc::call_object_handles(broker()?, &request, &mut reply, &mut returned)
                    .map_err(error)?;
            let response = p::capability::decode_resolve_execution_security_reply(
                &reply[..message as u32 as usize],
            )
            .map_err(error)?;
            require(
                response.status == 13
                    && response.identity.is_empty()
                    && response.capabilities.is_empty()
                    && returned.count == 0,
                "unmeasured command obtained a system spawn permit",
            )?;
        }
        Ok(())
    }
    fn signature_fixture() -> Vec<u8> {
        let names = b"\0.shstrtab\0.text\0";
        let mut elf = vec![0; 0x100 + 3 * 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x80u64.to_le_bytes());
        elf[40..48].copy_from_slice(&0x100u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());
        elf[0x80..0x84].copy_from_slice(&[0x90, 0x90, 0xc3, 0]);
        elf[0x90..0x90 + names.len()].copy_from_slice(names);
        for (index, name, kind, offset, size, align) in [
            (1, 1u32, 3u32, 0x90u64, names.len() as u64, 1u64),
            (2, 11, 1, 0x80, 4, 16),
        ] {
            let h = 0x100 + index * 64;
            elf[h..h + 4].copy_from_slice(&name.to_le_bytes());
            elf[h + 4..h + 8].copy_from_slice(&kind.to_le_bytes());
            elf[h + 24..h + 32].copy_from_slice(&offset.to_le_bytes());
            elf[h + 32..h + 40].copy_from_slice(&size.to_le_bytes());
            elf[h + 48..h + 56].copy_from_slice(&align.to_le_bytes());
        }
        elf
    }
    fn authorize(bytes: &[u8]) -> Result<u64, String> {
        let image =
            p::memory_object::MemoryObject::create_resizable(bytes.len() as u64).map_err(error)?;
        require(
            p::handle::write_at(image.handle(), bytes, 0).map_err(error)? == bytes.len(),
            "short image write",
        )?;
        let mut request = [0; 256];
        let length = p::capability::signed_image::encode(
            &p::capability::signed_image::Request {
                source_length: bytes.len() as u64,
                public_key: None,
                identity: "os-test:signed",
            },
            &mut request,
        )
        .map_err(error)?;
        let mut attached = p::ipc::IpcObjectHandles::default();
        attached.count = 1;
        attached.handles[0] = p::ipc::IpcObjectHandle {
            handle: image.handle(),
            reserved: 0,
            rights: p::memory_object::READONLY_BUFFER_RIGHTS,
        };
        let mut reply = [0; 8];
        let message =
            p::ipc::call_object_handles(broker()?, &request[..length], &mut reply, &mut attached)
                .map_err(error)?;
        require(
            message as u32 == 8 && attached.count == 0,
            "malformed image authorization response",
        )?;
        Ok(u64::from_le_bytes(reply))
    }
    fn signed_image() -> TestResult {
        let unsigned = signature_fixture();
        let signed = mochios_elf_signature::sign_adhoc(&unsigned).map_err(error)?;
        require(
            authorize(&signed)? == 0,
            "valid ad-hoc control image was rejected",
        )?;
        let mut changed = signed;
        changed[0x80] ^= 1;
        require(
            authorize(&changed)? == 13,
            "changed signed image was authorized",
        )?;
        require(authorize(&unsigned)? == 13, "unsigned image was authorized")
    }

    // ------------------------------------------------------------------
    // Injected package-distribution E2E
    // ------------------------------------------------------------------

    /// The host driver writes this file into the Data partition before boot.
    const AUTORUN_PLAN: &str = "/tmp/test-inbox/plan.conf";

    fn load_plan(path: &str) -> Result<Plan, String> {
        Plan::parse(
            &fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?,
        )
    }

    fn select_cases(selected: &[String]) -> Result<Vec<Case>, String> {
        let mut chosen = Vec::new();
        for id in selected {
            let case = CASES
                .iter()
                .chain(FIXTURE_CASES)
                .find(|case| case.id == id)
                .ok_or_else(|| format!("unknown test case: {id}"))?;
            chosen.push(Case {
                id: case.id,
                timeout_seconds: case.timeout_seconds,
                run: case.run,
            });
        }
        if chosen.is_empty() {
            // Standalone runs do not have the host-provided secondary disk.
            for case in CASES.iter().filter(|case| case.id != "storage.inventory") {
                chosen.push(Case {
                    id: case.id,
                    timeout_seconds: case.timeout_seconds,
                    run: case.run,
                });
            }
        }
        Ok(chosen)
    }

    fn run_report_inner(run_id: &str, selected: &[String]) -> Result<i32, String> {
        let cases = select_cases(selected)?;
        let mut reporter =
            Reporter::new(ReportWriter::default(), run_id).map_err(|error| error.to_string())?;
        let status = run_suite(&cases, &mut reporter)
            .map(|passed| if passed { 0 } else { 1 })
            .map_err(|error| error.to_string())?;
        if status == 0 && selected.iter().any(|id| id == "storage.interrupted") {
            let reason = interruption_reason()?;
            send_report(format!("\nMOCHIOS_STORAGE_REASON {run_id} {reason:?}\n").as_bytes())
                .map_err(|error| error.to_string())?;
        }
        finish_report(run_id, status).map_err(|error| error.to_string())?;
        Ok(status)
    }

    pub fn run_kvm(run_id: &str) -> i32 {
        let selected: Vec<_> = CASES.iter().map(|case| case.id.to_owned()).collect();
        run_report(run_id, &selected)
    }

    pub fn run_report(run_id: &str, selected: &[String]) -> i32 {
        match run_report_inner(run_id, selected) {
            Ok(status) => status,
            Err(error) => {
                eprintln!("os-test: {error}");
                1
            }
        }
    }

    pub fn run_autorun() -> i32 {
        let plan = match load_plan(AUTORUN_PLAN) {
            Ok(plan) => plan,
            Err(error) => {
                eprintln!("os-test: {error}");
                return 1;
            }
        };
        let cases = match plan.cases() {
            Ok(cases) => cases,
            Err(error) => {
                eprintln!("os-test: {error}");
                return 1;
            }
        };
        let run_id = match plan.required("run_id") {
            Ok(run_id) => run_id,
            Err(error) => {
                eprintln!("os-test: {error}");
                return 1;
            }
        };
        run_report(run_id, &cases)
    }

    struct PkgOutput {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    }

    /// Run one command with file-backed stdio. Pipes are deliberately avoided:
    /// the CLI only needs its exit status and text, and regular files keep the
    /// launch on the same verified path as the other guest cases.
    fn run_captured(path: &str, arguments: &[&str]) -> Result<PkgOutput, String> {
        let directory = std::env::temp_dir();
        let stdout_path = directory.join(format!("mochios-e2e-{}-stdout", std::process::id()));
        let stderr_path = directory.join(format!("mochios-e2e-{}-stderr", std::process::id()));
        let stdout = fs::File::create(&stdout_path)
            .map_err(|error| format!("cannot create {stdout_path:?}: {error}"))?;
        let stderr = fs::File::create(&stderr_path)
            .map_err(|error| format!("cannot create {stderr_path:?}: {error}"))?;
        let status = Command::new(path)
            .args(arguments)
            .stdout(stdout)
            .stderr(stderr)
            .status()
            .map_err(|error| format!("cannot run {path} {arguments:?}: {error}"))?;
        let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
        let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
        let _ = fs::remove_file(&stdout_path);
        let _ = fs::remove_file(&stderr_path);
        Ok(PkgOutput {
            code: status.code(),
            stdout,
            stderr,
        })
    }

    fn pkg(arguments: &[&str]) -> Result<PkgOutput, String> {
        run_captured("/system/bin/pkg", arguments)
    }

    fn tail(text: &str, limit: usize) -> String {
        if text.len() <= limit {
            return text.to_string();
        }
        let mut start = text.len() - limit;
        while !text.is_char_boundary(start) {
            start += 1;
        }
        format!("...{}", &text[start..])
    }

    fn require_exit(output: &PkgOutput, expected: &[i32], step: &str) -> TestResult {
        if output.code.is_some_and(|code| expected.contains(&code)) {
            return Ok(());
        }
        Err(format!(
            "{step}: unexpected exit {:?}; stdout={}; stderr={}",
            output.code,
            tail(&output.stdout, 800),
            tail(&output.stderr, 800)
        ))
    }

    fn list_state(id: &str, step: &str) -> Result<Option<(String, bool)>, String> {
        let listing = pkg(&["list", "--json"])?;
        require_exit(&listing, &[0], step)?;
        package_state(&listing.stdout, id)
    }

    fn require_version(id: &str, version: &str, step: &str) -> TestResult {
        let state = list_state(id, step)?;
        require(
            state
                .as_ref()
                .is_some_and(|(installed_version, installed)| {
                    *installed && installed_version == version
                }),
            &format!("{step}: expected {id} {version} installed, observed {state:?}"),
        )
    }

    fn require_payload(path: &str, marker: &str, step: &str) -> TestResult {
        let output = Command::new(path)
            .output()
            .map_err(|error| format!("{step}: cannot run {path}: {error}"))?;
        require(
            output.status.success(),
            &format!(
                "{step}: {path} exited {:?}; stderr={}",
                output.status.code(),
                tail(&String::from_utf8_lossy(&output.stderr), 800)
            ),
        )?;
        let text = String::from_utf8_lossy(&output.stdout);
        require(
            text.contains(marker),
            &format!(
                "{step}: {path} output does not contain {marker:?}: {}",
                tail(&text, 800)
            ),
        )
    }

    /// Install, launch, update, reject a tampered update, and remove one MPKG.
    /// The inbox is prepared by the host driver; every comparison uses the real
    /// CLI exit status, the real listing, or the real payload execution.
    fn package_distribution() -> TestResult {
        let plan = load_plan(AUTORUN_PLAN)?;
        let package_id = plan.required("package_id")?;
        let payload = plan.required("payload")?;
        let marker = plan.required("launch_marker")?;
        let v1_marker = plan.optional("v1_marker").unwrap_or(marker);
        let v2_marker = plan.optional("v2_marker").unwrap_or(marker);
        let (v1, v1_version) = (plan.required("v1")?, plan.required("v1_version")?);
        let (v2, v2_version) = (plan.required("v2")?, plan.required("v2_version")?);
        let tampered = plan.required("tampered")?;

        require(
            list_state(package_id, "pkg list (before)")?.is_none(),
            "package is already installed before the test",
        )?;

        let installed = pkg(&["install", v1])?;
        require_exit(&installed, &[0], "pkg install v1")?;
        require_version(package_id, v1_version, "after install")?;
        require_payload(payload, v1_marker, "launch v1")?;

        let updated = pkg(&["update", v2])?;
        require_exit(&updated, &[0], "pkg update v2")?;
        require_version(package_id, v2_version, "after update")?;
        require_payload(payload, v2_marker, "launch v2")?;

        let rejected = pkg(&["update", tampered])?;
        // 4 is EXIT_REFUSED (authority/consent), 5 is EXIT_VERIFICATION.
        // Only the verification failure proves the tampered payload was seen.
        require(
            rejected.code == Some(5),
            &format!(
                "tampered update was not refused with exit 5: {:?}; stdout={}; stderr={}",
                rejected.code,
                tail(&rejected.stdout, 800),
                tail(&rejected.stderr, 800)
            ),
        )?;
        require_version(package_id, v2_version, "after tampered update")?;
        require_payload(payload, v2_marker, "launch after tampered update")?;

        let removed = pkg(&["remove", package_id])?;
        require_exit(&removed, &[0], "pkg remove")?;
        require(
            list_state(package_id, "pkg list (after remove)")?.is_none(),
            "package is still listed after removal",
        )?;
        require(
            fs::metadata(payload).is_err(),
            &format!("payload still exists after removal: {payload}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = "\
# injected by the host driver
run_id=00112233445566778899aabbccddeeff
cases=package.distribution
package_id=org.mochios.hello
payload=/bin/hello
launch_marker=hello from mochiOS
v1=/tmp/test-inbox/org.mochios.hello-1.0.0-x86_64.mpkg
v1_version=1.0.0
v2=/tmp/test-inbox/org.mochios.hello-2.0.0-x86_64.mpkg
v2_version=2.0.0
tampered=/tmp/test-inbox/org.mochios.hello-3.0.0-x86_64-tampered.mpkg
";

    #[test]
    fn plan_parses_comments_and_values_with_equals() {
        let plan = Plan::parse("# comment\n\nkey=value=with=equals\n").unwrap();
        assert_eq!(plan.required("key").unwrap(), "value=with=equals");
        assert!(plan.required("missing").is_err());
    }

    #[test]
    fn plan_rejects_malformed_and_duplicate_entries() {
        assert!(Plan::parse("no separator\n").is_err());
        assert!(Plan::parse("Key=value\n").is_err());
        assert!(Plan::parse("key=\n").is_err());
        assert!(Plan::parse("key=1\nkey=2\n").is_err());
    }

    #[test]
    fn plan_cases_are_unique_and_bounded() {
        let plan = Plan::parse(PLAN).unwrap();
        assert_eq!(plan.cases().unwrap(), ["package.distribution"]);
        for bad in [
            "cases=",
            "cases=Upper",
            "cases=a b",
            "cases=a,a",
            "cases=../evil",
        ] {
            assert!(
                Plan::parse(bad).and_then(|plan| plan.cases()).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn package_state_finds_the_entry_and_reports_absence() {
        let listing = "[\n  {\"package_id\":\"org.mochios.hello\",\"name\":\"hello\",\
                       \"version\":\"2.0.0\",\"kind\":\"binary\",\"installed\":true,\
                       \"available\":false,\"source\":\"installed\"}\n]\n";
        assert_eq!(
            package_state(listing, "org.mochios.hello").unwrap(),
            Some(("2.0.0".into(), true))
        );
        assert_eq!(package_state(listing, "org.example.other").unwrap(), None);
        assert_eq!(package_state("[]\n", "org.mochios.hello").unwrap(), None);
    }

    #[test]
    fn package_state_rejects_truncated_or_incomplete_listings() {
        assert!(
            package_state(
                "[{\"package_id\":\"org.mochios.hello\"",
                "org.mochios.hello"
            )
            .is_err()
        );
        assert!(
            package_state(
                "[{\"package_id\":\"org.mochios.hello\"}]",
                "org.mochios.hello"
            )
            .is_err()
        );
        assert!(
            package_state(
                "[{\"package_id\":\"org.mochios.hello\",\"version\":\"1.0.0\"}]",
                "org.mochios.hello"
            )
            .is_err()
        );
    }

    #[test]
    fn json_string_fields_decode_escapes() {
        let object = r#"{"package_id":"org.mochios.hello","name":"a\"b\\c"}"#;
        assert_eq!(
            json_string_field(object, "name").as_deref(),
            Some("a\"b\\c")
        );
        assert_eq!(json_string_field(object, "missing"), None);
    }
}
