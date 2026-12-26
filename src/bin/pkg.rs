//! `pkg` - package client for mochiOS.
//!
//! Installed packages are queried from, and changes are committed by,
//! `package.service` through `mochios-package-client`. Remote releases are
//! discovered from a GitHub release Atom feed, downloaded as bounded HTTP
//! ranges through `network.service`, and verified before the transaction is
//! requested. This tool never places payload files itself.
//!
//! Exit values: 0 success, 1 argument/config error, 2 not found, 3 network,
//! 4 refused, 5 verification failed, 6 retryable (WouldBlock).

use std::cmp::Ordering;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use mochi_user_platform as platform;
use mochios_net_device_protocol::{
    HTTP_CLOSE_REQUEST_LEN, HTTP_READ_REQUEST_LEN, HTTP_READ_RESULT_BASE_LEN,
    HTTP_REQUEST_BASE_LEN, HTTP_REQUEST_RESULT_BASE_LEN, HttpFailure, HttpMethod, HttpStream,
    MAX_HTTP_CONTENT_TYPE_LEN, MAX_HTTP_IPC_DATA_LEN, MAX_HTTP_URL_LEN, Opcode,
    decode_http_read_result, decode_http_request_result, encode_http_close, encode_http_read,
    encode_http_request_with_range,
};
use mochios_package_protocol as package_protocol;
use mochios_package_protocol::Request;
use sha2::{Digest, Sha256};

const EXIT_SUCCESS: i32 = 0;
const EXIT_ARGUMENT: i32 = 1;
const EXIT_NOT_FOUND: i32 = 2;
const EXIT_NETWORK: i32 = 3;
const EXIT_REFUSED: i32 = 4;
const EXIT_VERIFICATION: i32 = 5;
const EXIT_RETRY: i32 = 6;

const USAGE: &str = "\
usage: pkg <command> [options]
  pkg list [--json]
  pkg search <query> [--json]
  pkg info <package-id>
  pkg install [--allow-downgrade] <path.mpkg | package-id[@version]>
  pkg update [--allow-downgrade] <path.mpkg | package-id[@version]>
  pkg install|update store:<package-id> | store-beta:<package-id>
  pkg remove <package-id>";

const SYSTEM_REPOSITORIES: &str = "/libraries/mochios-sdk/pkg/repositories.conf";
const DEFAULT_BASE_URL: &str = "https://github.com";
const PACKAGE_ARCHITECTURE: &str = "x86_64";
const PACKAGE_ABI: &str = "mochios-1";

/// Timeout for metadata requests (Atom feed, release.json, checksums).
const HTTP_METADATA_TIMEOUT_MS: u32 = 15_000;
/// Timeout for one package range request.
const HTTP_PACKAGE_TIMEOUT_MS: u32 = 120_000;
const MAX_HEADERS_BYTES: usize = 64 * 1024;
const MAX_ATOM_BYTES: usize = 2 * 1024 * 1024;
const MAX_RELEASE_JSON_BYTES: usize = 256 * 1024;
const MAX_SHA256_BYTES: usize = 4 * 1024;
/// Package size limit. The package protocol accepts more, but the download is
/// staged in `/tmp` and 256 MiB matches the App Store limit.
const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
/// One range request. Kept below the network service response limit.
const MAX_PACKAGE_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Matches `mochios-package-protocol`'s maximum accepted package file.
const MAX_LOCAL_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = mochios_package_manifest::MAX_MANIFEST_LEN as u64;
const MPKG_HEADER_BYTES: usize = 32;
const TAR_BLOCK_BYTES: usize = 512;

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn next_request_id() -> u64 {
    NEXT_REQUEST_ID.fetch_add(1, AtomicOrdering::Relaxed)
}

// ---------------------------------------------------------------------------
// Failure and exit codes
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn argument(message: impl Into<String>) -> Self {
        Self::new(EXIT_ARGUMENT, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(EXIT_NOT_FOUND, message)
    }

    fn network(message: impl Into<String>) -> Self {
        Self::new(EXIT_NETWORK, message)
    }

    fn refused(message: impl Into<String>) -> Self {
        Self::new(EXIT_REFUSED, message)
    }

    fn verification(message: impl Into<String>) -> Self {
        Self::new(EXIT_VERIFICATION, message)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn errno_exit_code(errno: u64) -> i32 {
    match io::Error::from_raw_os_error(errno as i32).kind() {
        io::ErrorKind::WouldBlock => EXIT_RETRY,
        io::ErrorKind::PermissionDenied => EXIT_REFUSED,
        io::ErrorKind::NotFound => EXIT_NOT_FOUND,
        io::ErrorKind::InvalidInput => EXIT_ARGUMENT,
        io::ErrorKind::InvalidData => EXIT_VERIFICATION,
        _ => EXIT_NETWORK,
    }
}

fn errno_failure(context: &str, errno: u64) -> Failure {
    Failure::new(
        errno_exit_code(errno),
        format!("{context}: {}", io::Error::from_raw_os_error(errno as i32)),
    )
}

fn file_failure(path: &Path, error: io::Error) -> Failure {
    let code = match error.kind() {
        io::ErrorKind::WouldBlock => EXIT_RETRY,
        io::ErrorKind::PermissionDenied => EXIT_REFUSED,
        io::ErrorKind::NotFound => EXIT_NOT_FOUND,
        _ => EXIT_ARGUMENT,
    };
    Failure::new(code, format!("{}: {error}", path.display()))
}

fn package_failure(context: &str, error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::WouldBlock {
        return Failure::new(
            EXIT_RETRY,
            format!(
                "{context}: package state or trust data changed; retry to request fresh authorization"
            ),
        );
    }
    let code = match error.kind() {
        io::ErrorKind::PermissionDenied => EXIT_REFUSED,
        io::ErrorKind::NotFound => EXIT_NOT_FOUND,
        io::ErrorKind::InvalidInput => EXIT_ARGUMENT,
        io::ErrorKind::InvalidData => EXIT_VERIFICATION,
        _ => EXIT_NETWORK,
    };
    Failure::new(code, format!("{context}: {error}"))
}

// ---------------------------------------------------------------------------
// Small validation and formatting helpers
// ---------------------------------------------------------------------------

/// Mirrors `mochios-package-protocol`'s package id validation so that this
/// client never produces a request the service would reject. `docs/mpkg.md`
/// asks publishers for a lowercase reverse-domain id, but the wire validator
/// (and therefore this CLI) also accepts uppercase letters and `_`; being
/// stricter here would reject packages the service accepts.
fn valid_package_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_version(value: &str) -> bool {
    // Kept identical to `mpack project`'s validation: the producer must not
    // create a version that the client rejects (and vice versa).
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
        && value != "."
        && value != ".."
        && !value.contains("..")
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hex(digest: &[u8]) -> String {
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Compares a binary digest with lowercase or uppercase hex without an early
/// exit on the first mismatching byte.
fn digest_matches(digest: &[u8], expected: &str) -> bool {
    if digest.len() != 32 || expected.len() != 64 {
        return false;
    }
    let mut difference = 0u8;
    for (index, byte) in digest.iter().enumerate() {
        let high = hex_value(expected.as_bytes()[index * 2]);
        let low = hex_value(expected.as_bytes()[index * 2 + 1]);
        let Some(expected_byte) = high.zip(low).map(|(high, low)| (high << 4) | low) else {
            return false;
        };
        difference |= byte ^ expected_byte;
    }
    difference == 0
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn json_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }
    output
}

fn json_entry(
    package_id: &str,
    name: &str,
    version: &str,
    kind: &str,
    installed: bool,
    available: bool,
    source: &str,
) -> String {
    format!(
        "{{\"package_id\":\"{}\",\"name\":\"{}\",\"version\":\"{}\",\"kind\":\"{}\",\"installed\":{},\"available\":{},\"source\":\"{}\"}}",
        json_escape(package_id),
        json_escape(name),
        json_escape(version),
        json_escape(kind),
        installed,
        available,
        json_escape(source)
    )
}

fn print_json_entries(entries: &[String]) {
    if entries.is_empty() {
        println!("[]");
        return;
    }
    println!("[");
    for (index, entry) in entries.iter().enumerate() {
        println!(
            "  {}{}",
            entry,
            if index + 1 == entries.len() { "" } else { "," }
        );
    }
    println!("]");
}

fn asset_name(package_id: &str, version: &str) -> String {
    format!("{package_id}-{version}-{PACKAGE_ARCHITECTURE}.mpkg")
}

/// Restricts a package id or version to characters that are safe in one path
/// component. Validated ids and versions pass through unchanged.
fn safe_component(value: &str) -> String {
    value
        .chars()
        .take(128)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | '+') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn temporary_package_name(package_id: &str, version: &str, process: u32, request: u64) -> String {
    format!(
        "/tmp/pkg-{}-{}-{process}-{request}.mpkg",
        safe_component(package_id),
        safe_component(version)
    )
}

/// A unique staging path. The process and request ids keep concurrent or
/// repeated runs from reusing (and truncating) each other's file.
fn temporary_package_path(package_id: &str, version: &str) -> PathBuf {
    PathBuf::from(temporary_package_name(
        package_id,
        version,
        std::process::id(),
        next_request_id(),
    ))
}

fn absolute_package_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(std::env::current_dir()?.join(path))
}

fn parse_package_subject(subject: &str) -> Result<(String, Option<String>)> {
    let (package_id, version) = match subject.split_once('@') {
        Some((package_id, version)) => (package_id, Some(version)),
        None => (subject, None),
    };
    if !valid_package_id(package_id) {
        return Err(Failure::argument(format!(
            "invalid package id {package_id:?}"
        )));
    }
    if let Some(version) = version
        && !valid_version(version)
    {
        return Err(Failure::argument(format!(
            "invalid package version {version:?}"
        )));
    }
    Ok((package_id.to_owned(), version.map(str::to_owned)))
}

// ---------------------------------------------------------------------------
// Local MPKG inspection
// ---------------------------------------------------------------------------

/// Identity of a local `.mpkg`, read from its own manifest. This is only used
/// to bind a package transaction to the selected file; `package.service`
/// still verifies the signature, payload and ownership continuity.
#[derive(Debug, PartialEq, Eq)]
struct LocalPackage {
    package_id: String,
    version: String,
    digest: [u8; 32],
}

fn package_invalid(path: &Path, message: &str) -> Failure {
    Failure::verification(format!("{}: {message}", path.display()))
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let text = field.split(|byte| *byte == 0).next()?.trim_ascii();
    let mut value = 0u64;
    for byte in text {
        if !(b'0'..=b'7').contains(byte) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add((byte - b'0') as u64)?;
    }
    Some(value)
}

fn tar_text(field: &[u8]) -> Option<&str> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).ok()
}

fn tar_entry_path(block: &[u8; TAR_BLOCK_BYTES]) -> Option<String> {
    let name = tar_text(&block[..100])?;
    let prefix = tar_text(&block[345..500])?;
    if name.is_empty() {
        return None;
    }
    Some(if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    })
}

fn parse_toml_basic_string(value: &str) -> Option<String> {
    let value = value.trim();
    let rest = value.strip_prefix('"')?;
    let end = rest.find('"')?;
    if rest[..end].contains('\\') {
        return None;
    }
    let trailing = rest[end + 1..].trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return None;
    }
    Some(rest[..end].to_owned())
}

fn set_manifest_field(
    field: &mut Option<String>,
    value: String,
    name: &str,
) -> std::result::Result<(), String> {
    if field.is_some() {
        return Err(format!("duplicate package.{name}"));
    }
    *field = Some(value);
    Ok(())
}

/// Reads `package.id` and `package.version` from the `[package]` table. This is
/// deliberately a tiny TOML subset: only double-quoted strings without escapes
/// are accepted, and unknown keys and tables are ignored.
fn manifest_package_identity(manifest: &str) -> std::result::Result<(String, String), String> {
    let mut section = "";
    let mut package_id = None;
    let mut version = None;
    for (index, raw) in manifest.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let end = rest
                .find(']')
                .ok_or_else(|| format!("line {line_number}: unterminated table header"))?;
            section = rest[..end].trim();
            continue;
        }
        if section != "package" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {line_number}: expected key = value"));
        };
        let value = parse_toml_basic_string(value)
            .ok_or_else(|| format!("line {line_number}: expected a double-quoted string"))?;
        match key.trim() {
            "id" => set_manifest_field(&mut package_id, value, "id")?,
            "version" => set_manifest_field(&mut version, value, "version")?,
            _ => {}
        }
    }
    let package_id = package_id.ok_or("missing package.id")?;
    let version = version.ok_or("missing package.version")?;
    Ok((package_id, version))
}

/// Sequential file reader that hashes exactly the bytes it consumes.
struct DigestReader<'a> {
    file: fs::File,
    hasher: Sha256,
    position: u64,
    length: u64,
    path: &'a Path,
}

impl<'a> DigestReader<'a> {
    fn new(file: fs::File, length: u64, path: &'a Path) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            position: 0,
            length,
            path,
        }
    }

    fn read_exact(&mut self, buffer: &mut [u8]) -> Result<()> {
        match self.file.read_exact(buffer) {
            Ok(()) => {
                let length = buffer.len();
                self.hasher.update(buffer);
                self.position += length as u64;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                Err(package_invalid(self.path, "package is truncated"))
            }
            Err(error) => Err(file_failure(self.path, error)),
        }
    }

    fn skip(&mut self, mut remaining: u64) -> Result<()> {
        let mut buffer = [0u8; 8192];
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            self.read_exact(&mut buffer[..chunk])?;
            remaining -= chunk as u64;
        }
        Ok(())
    }

    fn finish(self) -> Result<[u8; 32]> {
        if self.position != self.length {
            return Err(package_invalid(self.path, "package was not fully read"));
        }
        Ok(self.hasher.finalize().into())
    }
}

/// Validates the MPKG v1 container, finds `manifest.toml` in the ustar stream
/// and returns its package identity together with the SHA-256 of the file.
fn inspect_local_package(path: &Path) -> Result<LocalPackage> {
    let file = fs::File::open(path).map_err(|error| file_failure(path, error))?;
    let length = file
        .metadata()
        .map_err(|error| file_failure(path, error))?
        .len();
    if length <= (MPKG_HEADER_BYTES + TAR_BLOCK_BYTES) as u64 || length > MAX_LOCAL_PACKAGE_BYTES {
        return Err(package_invalid(
            path,
            "package size is outside the supported range",
        ));
    }
    let mut reader = DigestReader::new(file, length, path);
    let mut header = [0u8; MPKG_HEADER_BYTES];
    reader.read_exact(&mut header)?;
    if &header[..4] != b"MPKG" {
        return Err(package_invalid(path, "not an MPKG container"));
    }
    let major = u16::from_le_bytes([header[4], header[5]]);
    let minor = u16::from_le_bytes([header[6], header[7]]);
    let header_size = u16::from_le_bytes([header[8], header[9]]);
    let compression = header[10];
    let flags = header[11];
    let tar_length = u64::from_le_bytes(header[12..20].try_into().unwrap());
    if major != 1
        || minor != 0
        || header_size != MPKG_HEADER_BYTES as u16
        || compression != 0
        || flags != 0
        || header[20..].iter().any(|byte| *byte != 0)
    {
        return Err(package_invalid(path, "unsupported MPKG header"));
    }
    if MPKG_HEADER_BYTES as u64 + tar_length != length {
        return Err(package_invalid(
            path,
            "MPKG tar stream length does not match the file",
        ));
    }

    let mut remaining = tar_length;
    let mut manifest = None;
    while remaining > 0 {
        if remaining < TAR_BLOCK_BYTES as u64 {
            return Err(package_invalid(path, "truncated tar block"));
        }
        let mut block = [0u8; TAR_BLOCK_BYTES];
        reader.read_exact(&mut block)?;
        remaining -= TAR_BLOCK_BYTES as u64;
        if block.iter().all(|byte| *byte == 0) {
            reader.skip(remaining)?;
            break;
        }
        let size = parse_tar_octal(&block[124..136])
            .ok_or_else(|| package_invalid(path, "invalid tar entry size"))?;
        let padded = size
            .checked_add(TAR_BLOCK_BYTES as u64 - 1)
            .map(|value| value & !(TAR_BLOCK_BYTES as u64 - 1))
            .ok_or_else(|| package_invalid(path, "tar entry is too large"))?;
        if padded > remaining {
            return Err(package_invalid(path, "tar entry exceeds the stream"));
        }
        let name = tar_entry_path(&block)
            .ok_or_else(|| package_invalid(path, "invalid tar entry name"))?;
        if name == "manifest.toml" {
            if !matches!(block[156], 0 | b'0') {
                return Err(package_invalid(path, "manifest.toml is not a regular file"));
            }
            if manifest.is_some() {
                return Err(package_invalid(path, "duplicate manifest.toml"));
            }
            if size == 0 || size > MAX_MANIFEST_BYTES {
                return Err(package_invalid(path, "manifest.toml size is invalid"));
            }
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size as usize).map_err(|_| {
                Failure::new(EXIT_RETRY, "not enough memory for the package manifest")
            })?;
            bytes.resize(size as usize, 0);
            reader.read_exact(&mut bytes)?;
            reader.skip(padded - size)?;
            manifest = Some(bytes);
        } else {
            reader.skip(padded)?;
        }
        remaining -= padded;
    }
    let digest = reader.finish()?;
    let manifest = manifest.ok_or_else(|| package_invalid(path, "package has no manifest.toml"))?;
    let manifest = std::str::from_utf8(&manifest)
        .map_err(|_| package_invalid(path, "manifest.toml is not valid UTF-8"))?;
    let (package_id, version) = manifest_package_identity(manifest)
        .map_err(|message| package_invalid(path, &format!("manifest.toml: {message}")))?;
    if !valid_package_id(&package_id) {
        return Err(package_invalid(path, "manifest package.id is invalid"));
    }
    if !valid_version(&version) {
        return Err(package_invalid(path, "manifest package.version is invalid"));
    }
    Ok(LocalPackage {
        package_id,
        version,
        digest,
    })
}

// ---------------------------------------------------------------------------
// Repository configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Repository {
    name: String,
    package_id: String,
    owner: String,
    repo: String,
    base_url: String,
}

impl Repository {
    fn release_base(&self) -> String {
        format!(
            "{}/{}/{}",
            self.base_url.trim_end_matches('/'),
            self.owner,
            self.repo
        )
    }

    fn atom_url(&self) -> String {
        format!("{}/releases.atom", self.release_base())
    }

    fn release_url(&self, tag: &str, asset: &str) -> String {
        format!("{}/releases/download/{tag}/{asset}", self.release_base())
    }
}

fn valid_repository_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_base_url(value: &str) -> bool {
    value.starts_with("https://")
        && value.len() > "https://".len()
        && value.len() <= MAX_HTTP_URL_LEN
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
        && !value.contains('#')
}

/// Parses the line format `# name package-id owner/repo [base-url]`.
fn parse_repositories(text: &str) -> Result<Vec<Repository>> {
    let mut repositories = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, package_id, repository, base_url) = match fields.as_slice() {
            [name, package_id, repository] => (*name, *package_id, *repository, DEFAULT_BASE_URL),
            [name, package_id, repository, base_url] => {
                (*name, *package_id, *repository, *base_url)
            }
            _ => {
                return Err(Failure::argument(format!(
                    "{SYSTEM_REPOSITORIES}:{line_number}: expected `name package-id owner/repo [base-url]`"
                )));
            }
        };
        if !valid_repository_segment(name) {
            return Err(Failure::argument(format!(
                "repository configuration line {line_number}: invalid repository name {name:?}"
            )));
        }
        if !valid_package_id(package_id) {
            return Err(Failure::argument(format!(
                "repository configuration line {line_number}: invalid package id {package_id:?}"
            )));
        }
        let Some((owner, repo)) = repository.split_once('/') else {
            return Err(Failure::argument(format!(
                "repository configuration line {line_number}: expected owner/repo, found {repository:?}"
            )));
        };
        if !valid_repository_segment(owner) || !valid_repository_segment(repo) || repo.contains('/')
        {
            return Err(Failure::argument(format!(
                "repository configuration line {line_number}: invalid repository {repository:?}"
            )));
        }
        if base_url.starts_with("http://") {
            return Err(Failure::refused(format!(
                "repository configuration line {line_number}: refusing insecure base URL {base_url}: only https is supported"
            )));
        }
        if !base_url.starts_with("https://") || !valid_base_url(base_url) {
            return Err(Failure::argument(format!(
                "repository configuration line {line_number}: invalid base URL {base_url:?}"
            )));
        }
        repositories.push(Repository {
            name: name.to_owned(),
            package_id: package_id.to_owned(),
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            base_url: base_url.trim_end_matches('/').to_owned(),
        });
    }
    Ok(repositories)
}

/// Reads the first existing configuration file, in system-then-user order.
fn repositories() -> Result<Vec<Repository>> {
    let user = std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".config/pkg/repositories.conf"));
    let mut candidates = vec![PathBuf::from(SYSTEM_REPOSITORIES)];
    if let Some(user) = user {
        candidates.push(user);
    }
    for path in candidates {
        match fs::read_to_string(&path) {
            Ok(text) => return parse_repositories(&text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(file_failure(&path, error)),
        }
    }
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

fn version_key(version: &str) -> Option<(Vec<u64>, Option<&str>)> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let (core, suffix) = version
        .split_once('-')
        .map_or((version, None), |(core, suffix)| (core, Some(suffix)));
    let numbers = core
        .split('.')
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    (!numbers.is_empty()).then_some((numbers, suffix))
}

/// Orders versions like the App Store: numeric components first, then a
/// release suffix (no suffix) after a pre-release suffix. This is best effort:
/// when either side has a non-numeric component the comparison falls back to
/// lexicographic order.
fn beta_sequence(label: &str) -> Option<&str> {
    label.strip_prefix("beta.").filter(|s| !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn compare_versions(left: &str, right: &str) -> Ordering {
    let (Some((mut left_numbers, left_suffix)), Some((mut right_numbers, right_suffix))) =
        (version_key(left), version_key(right))
    else {
        return left.cmp(right);
    };
    let length = left_numbers.len().max(right_numbers.len());
    left_numbers.resize(length, 0);
    right_numbers.resize(length, 0);
    left_numbers
        .cmp(&right_numbers)
        .then_with(|| match (left_suffix, right_suffix) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(left), Some(right)) => match (beta_sequence(left), beta_sequence(right)) {
                (Some(a), Some(b)) => (a.len(), a).cmp(&(b.len(), b)),
                _ => left.cmp(right),
            },
        })
}

fn latest_version(versions: &[String]) -> Option<&String> {
    versions
        .iter()
        .max_by(|left, right| compare_versions(left, right))
}

// ---------------------------------------------------------------------------
// Atom release feed
// ---------------------------------------------------------------------------

fn unescape_xml(text: &str) -> Option<String> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        output.push_str(&rest[..index]);
        let end = rest[index..].find(';')? + index;
        let entity = &rest[index + 1..end];
        output.push(match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return None,
        });
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    Some(output)
}

/// Returns the byte range of the next `<name ...>` opening tag, advancing the
/// cursor past it.
fn element_open(text: &str, name: &str, cursor: &mut usize) -> Option<(usize, usize)> {
    let opening = format!("<{name}");
    loop {
        let relative = text.get(*cursor..)?.find(&opening)?;
        let start = *cursor + relative;
        let after_name = start + opening.len();
        let next = text.as_bytes().get(after_name).copied()?;
        if !(next == b'>' || next == b'/' || next.is_ascii_whitespace()) {
            *cursor = after_name;
            continue;
        }
        let open_end = after_name + text.get(after_name..)?.find('>')? + 1;
        *cursor = open_end;
        return Some((start, open_end));
    }
}

/// Returns the contents of the next `<name>...</name>` element, advancing the
/// cursor past it. A missing closing tag consumes the opening tag and stops.
fn element_contents<'a>(text: &'a str, name: &str, cursor: &mut usize) -> Option<&'a str> {
    let (_, open_end) = element_open(text, name, cursor)?;
    if text[..open_end].ends_with("/>") {
        return Some("");
    }
    let closing = format!("</{name}>");
    let Some(close_relative) = text.get(open_end..)?.find(&closing) else {
        return None;
    };
    let close_start = open_end + close_relative;
    *cursor = close_start + closing.len();
    Some(&text[open_end..close_start])
}

/// Reads one attribute value from an opening tag. Quotes are required and the
/// scan never leaves the tag text.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && !bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        let start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'-' | b'_' | b':'))
        {
            index += 1;
        }
        let attribute_name = &tag[start..index];
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let quote = *bytes.get(index)?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != quote {
            index += 1;
        }
        let value = tag.get(value_start..index)?;
        index += 1;
        if attribute_name == name {
            return Some(value);
        }
    }
    None
}

/// Resolves a reference against an https base URL. Only https targets are
/// accepted, so a feed can never redirect this client to plaintext HTTP.
fn resolve_url(base: &str, reference: &str) -> Option<String> {
    if reference.is_empty()
        || reference
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return None;
    }
    if reference.starts_with("https://") {
        return Some(reference.to_owned());
    }
    if reference.starts_with("//") {
        return Some(format!("https:{reference}"));
    }
    if reference.starts_with("http://") || reference.contains("://") {
        return None;
    }
    if !base.starts_with("https://") {
        return None;
    }
    let authority_end = base["https://".len()..]
        .find('/')
        .map_or(base.len(), |index| "https://".len() + index);
    let origin = &base[..authority_end];
    if reference.starts_with('/') {
        return normalize_url(&format!("{origin}{reference}"));
    }
    let directory_end = base.rfind('/')?;
    normalize_url(&format!("{}/{reference}", &base[..directory_end]))
}

/// Removes `.` and `..` segments. A reference that climbs above the root is
/// rejected rather than silently clamped.
fn normalize_url(url: &str) -> Option<String> {
    let scheme_end = url.find("://")? + 3;
    let path_start = url[scheme_end..]
        .find('/')
        .map(|index| scheme_end + index)?;
    let (prefix, path) = url.split_at(path_start);
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/').skip(1) {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            segment => segments.push(segment),
        }
    }
    let mut resolved = String::from(prefix);
    for segment in segments {
        resolved.push('/');
        resolved.push_str(segment);
    }
    Some(resolved)
}

/// Returns the release tag advertised by an entry link, after resolving the
/// link against the feed URL. Links are only a consistency check: downloads
/// are never taken from them.
fn entry_link_version(entry: &str, feed_url: &str) -> Option<String> {
    let mut cursor = 0;
    let mut found = None;
    while let Some((start, end)) = element_open(entry, "link", &mut cursor) {
        let Some(href) = attribute(&entry[start..end], "href") else {
            continue;
        };
        let Some(resolved) = resolve_url(feed_url, href) else {
            continue;
        };
        let Some((_, segment)) = resolved.rsplit_once("/releases/tag/") else {
            continue;
        };
        let version = segment.strip_prefix('v')?;
        if !valid_version(version) {
            return None;
        }
        if let Some(existing) = &found {
            if existing != version {
                return None;
            }
        } else {
            found = Some(version.to_owned());
        }
    }
    found
}

/// Extracts strictly validated `v<version>` titles from a GitHub releases
/// Atom feed. A link that names a release tag must agree with the title.
/// Download URLs are built from the validated tag, never from feed URLs.
fn parse_atom_release_versions(xml: &str, feed_url: &str) -> Vec<String> {
    let mut versions: Vec<String> = Vec::new();
    let mut cursor = 0;
    while let Some(entry) = element_contents(xml, "entry", &mut cursor) {
        let mut title_cursor = 0;
        let Some(title) = element_contents(entry, "title", &mut title_cursor) else {
            continue;
        };
        let Some(title) = unescape_xml(title) else {
            continue;
        };
        let Some(version) = title.trim().strip_prefix('v') else {
            continue;
        };
        if !valid_version(version) || versions.iter().any(|existing| existing == version) {
            continue;
        }
        if entry_link_version(entry, feed_url).is_some_and(|linked| linked != version) {
            continue;
        }
        versions.push(version.to_owned());
    }
    versions.sort_by(|left, right| compare_versions(right, left));
    versions
}

// ---------------------------------------------------------------------------
// Strict JSON (release metadata)
// ---------------------------------------------------------------------------

const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

fn parse_json(text: &str) -> std::result::Result<Json, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        position: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.whitespace();
    if parser.position != parser.bytes.len() {
        return Err(format!("trailing data at byte {}", parser.position));
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl JsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn expect(&mut self, expected: u8) -> std::result::Result<(), String> {
        match self.bump() {
            Some(actual) if actual == expected => Ok(()),
            Some(actual) => Err(format!(
                "expected {:?} at byte {}, found {:?}",
                expected as char,
                self.position - 1,
                actual as char
            )),
            None => Err(format!("expected {:?} at end of input", expected as char)),
        }
    }

    fn whitespace(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.position += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self) -> std::result::Result<Json, String> {
        self.whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err(String::from("nesting is too deep"));
        }
        self.depth += 1;
        let value = match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number().map(Json::Number),
            Some(byte) => Err(format!(
                "unexpected byte {:?} at byte {}",
                byte as char, self.position
            )),
            None => Err(String::from("unexpected end of input")),
        };
        self.depth -= 1;
        value
    }

    fn literal(&mut self, literal: &str) -> std::result::Result<(), String> {
        for expected in literal.bytes() {
            self.expect(expected)?;
        }
        Ok(())
    }

    fn object(&mut self) -> std::result::Result<Json, String> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            entries.push((key, value));
            self.whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Json::Object(entries)),
                Some(byte) => {
                    return Err(format!(
                        "expected ',' or '}}' at byte {}, found {:?}",
                        self.position - 1,
                        byte as char
                    ));
                }
                None => return Err(String::from("unterminated object")),
            }
        }
    }

    fn array(&mut self) -> std::result::Result<Json, String> {
        self.expect(b'[')?;
        let mut entries = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(entries));
        }
        loop {
            entries.push(self.value()?);
            self.whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Json::Array(entries)),
                Some(byte) => {
                    return Err(format!(
                        "expected ',' or ']' at byte {}, found {:?}",
                        self.position - 1,
                        byte as char
                    ));
                }
                None => return Err(String::from("unterminated array")),
            }
        }
    }

    fn string(&mut self) -> std::result::Result<String, String> {
        self.expect(b'"')?;
        let mut value = String::new();
        loop {
            let byte = self.bump().ok_or("unterminated string")?;
            match byte {
                b'"' => return Ok(value),
                b'\\' => match self.bump().ok_or("unterminated escape")? {
                    b'"' => value.push('"'),
                    b'\\' => value.push('\\'),
                    b'/' => value.push('/'),
                    b'b' => value.push('\u{0008}'),
                    b'f' => value.push('\u{000c}'),
                    b'n' => value.push('\n'),
                    b'r' => value.push('\r'),
                    b't' => value.push('\t'),
                    b'u' => value.push(self.unicode_escape()?),
                    other => {
                        return Err(format!("invalid escape \\{}", other as char));
                    }
                },
                0x00..=0x1f => {
                    return Err(format!("control character at byte {}", self.position - 1));
                }
                other if other < 0x80 => value.push(other as char),
                _ => {
                    self.position -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.position..])
                        .map_err(|_| String::from("invalid UTF-8 in string"))?;
                    let character = rest.chars().next().ok_or("invalid UTF-8 in string")?;
                    self.position += character.len_utf8();
                    value.push(character);
                }
            }
        }
    }

    fn hex4(&mut self) -> std::result::Result<u16, String> {
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self.bump().ok_or("truncated unicode escape")?;
            let digit = (byte as char)
                .to_digit(16)
                .ok_or("invalid unicode escape")? as u16;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn unicode_escape(&mut self) -> std::result::Result<char, String> {
        let first = self.hex4()?;
        let code = if (0xd800..=0xdbff).contains(&first) {
            self.expect(b'\\')?;
            self.expect(b'u')?;
            let second = self.hex4()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(String::from("unpaired surrogate"));
            }
            0x10000 + ((first as u32 - 0xd800) << 10) + (second as u32 - 0xdc00)
        } else if (0xdc00..=0xdfff).contains(&first) {
            return Err(String::from("unpaired surrogate"));
        } else {
            first as u32
        };
        char::from_u32(code).ok_or_else(|| String::from("invalid unicode scalar"))
    }

    fn number(&mut self) -> std::result::Result<String, String> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.position += 1;
            let digits = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == digits {
                return Err(format!("invalid number at byte {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            let digits = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == digits {
                return Err(format!("invalid number at byte {start}"));
            }
        }
        std::str::from_utf8(&self.bytes[start..self.position])
            .map(str::to_owned)
            .map_err(|_| format!("invalid number at byte {start}"))
    }
}

fn object_field<'a>(
    object: &'a [(String, Json)],
    key: &str,
) -> std::result::Result<Option<&'a Json>, String> {
    let mut found = None;
    for (name, value) in object {
        if name == key {
            if found.is_some() {
                return Err(format!("duplicate field {key:?}"));
            }
            found = Some(value);
        }
    }
    Ok(found)
}

fn required_string<'a>(
    object: &'a [(String, Json)],
    key: &str,
) -> std::result::Result<&'a str, String> {
    match object_field(object, key)? {
        Some(Json::String(value)) => Ok(value),
        Some(_) => Err(format!("field {key:?} must be a string")),
        None => Err(format!("missing field {key:?}")),
    }
}

fn required_u64(object: &[(String, Json)], key: &str) -> std::result::Result<u64, String> {
    match object_field(object, key)? {
        Some(Json::Number(value)) => value
            .parse::<u64>()
            .map_err(|_| format!("field {key:?} must be an unsigned integer")),
        Some(_) => Err(format!("field {key:?} must be a number")),
        None => Err(format!("missing field {key:?}")),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ReleaseMetadata {
    package_id: String,
    name: String,
    version: String,
    sha256: String,
    size: u64,
}

/// Parses and validates the release metadata that `pkg` acts on. Every field
/// used to build a URL, a file name or an expected transaction is checked
/// against the requested package and the documented release layout.
fn parse_release_metadata(
    bytes: &[u8],
    expected_package_id: &str,
    expected_version: Option<&str>,
) -> Result<ReleaseMetadata> {
    let invalid = |message: String| Failure::verification(format!("release.json: {message}"));
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(String::from("not valid UTF-8")))?;
    let Json::Object(object) = parse_json(text).map_err(invalid)? else {
        return Err(invalid(String::from("expected a JSON object")));
    };
    let format = required_u64(&object, "format").map_err(invalid)?;
    if format != 1 {
        return Err(invalid(format!("unsupported format {format}")));
    }
    let package_id = required_string(&object, "package_id").map_err(invalid)?;
    if package_id != expected_package_id || !valid_package_id(package_id) {
        return Err(invalid(format!(
            "package id {package_id:?} does not match the requested package"
        )));
    }
    let name = required_string(&object, "name").map_err(invalid)?;
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(invalid(String::from("invalid package name")));
    }
    let version = required_string(&object, "version").map_err(invalid)?;
    if !valid_version(version) || expected_version.is_some_and(|expected| expected != version) {
        return Err(invalid(format!(
            "version {version:?} does not match the selected release"
        )));
    }
    let tag = required_string(&object, "tag").map_err(invalid)?;
    if tag != format!("v{version}") {
        return Err(invalid(format!(
            "tag {tag:?} does not match version {version:?}"
        )));
    }
    let asset = required_string(&object, "asset").map_err(invalid)?;
    let expected_asset = asset_name(package_id, version);
    if asset != expected_asset {
        return Err(invalid(format!(
            "asset {asset:?} does not match the expected {expected_asset:?}"
        )));
    }
    let architecture = required_string(&object, "architecture").map_err(invalid)?;
    if architecture != PACKAGE_ARCHITECTURE {
        return Err(invalid(format!(
            "architecture {architecture:?} is not supported"
        )));
    }
    let abi = required_string(&object, "abi").map_err(invalid)?;
    if abi != PACKAGE_ABI {
        return Err(invalid(format!("ABI {abi:?} is not supported")));
    }
    let sha256 = required_string(&object, "sha256").map_err(invalid)?;
    if !valid_sha256_hex(sha256) {
        return Err(invalid(String::from(
            "sha256 must be 64 hexadecimal digits",
        )));
    }
    let size = required_u64(&object, "size").map_err(invalid)?;
    if size == 0 || size > MAX_PACKAGE_BYTES {
        return Err(invalid(format!(
            "size {size} is outside the supported range"
        )));
    }
    Ok(ReleaseMetadata {
        package_id: package_id.to_owned(),
        name: name.to_owned(),
        version: version.to_owned(),
        sha256: sha256.to_ascii_lowercase(),
        size,
    })
}

/// Parses a `sha256sum`-style file. An optional file name must name the exact
/// asset so a checksum cannot be paired with the wrong download.
fn parse_sha256_file(text: &str, asset: &str) -> Result<String> {
    let mut tokens = text.split_whitespace();
    let Some(digest) = tokens.next() else {
        return Err(Failure::verification("checksum file is empty"));
    };
    if !valid_sha256_hex(digest) {
        return Err(Failure::verification(
            "checksum file does not contain a SHA-256 digest",
        ));
    }
    if let Some(file_name) = tokens.next() {
        let file_name = file_name.strip_prefix('*').unwrap_or(file_name);
        if file_name != asset {
            return Err(Failure::verification(format!(
                "checksum file names {file_name:?}, expected {asset:?}"
            )));
        }
    }
    if tokens.next().is_some() {
        return Err(Failure::verification(
            "checksum file has unexpected trailing data",
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// network.service HTTP stream
// ---------------------------------------------------------------------------

fn syscall_failure(context: &str, error: platform::syscall::SysError) -> Failure {
    match error.errno() {
        Some(errno) => errno_failure(context, errno),
        None => Failure::network(format!("{context} failed (native status {})", error.raw())),
    }
}

struct HttpResponse {
    request_id: u64,
    handle: u64,
    status_code: u16,
    headers_length: usize,
    body_length: usize,
}

fn require_https(url: &str) -> Result<()> {
    if url.starts_with("http://") {
        return Err(Failure::refused(format!(
            "refusing insecure URL {url}: only https is supported"
        )));
    }
    if !url.starts_with("https://") {
        return Err(Failure::argument(format!(
            "unsupported URL {url}: only https is supported"
        )));
    }
    if url.len() > MAX_HTTP_URL_LEN {
        return Err(Failure::argument(format!(
            "URL is too long ({} bytes, limit {MAX_HTTP_URL_LEN})",
            url.len()
        )));
    }
    Ok(())
}

fn network_service() -> Result<u64> {
    let thread = platform::process::find_by_name("network.service")
        .map_err(|error| syscall_failure("network service lookup", error))?;
    if thread == 0 {
        Err(Failure::network("network service is not running"))
    } else {
        Ok(thread)
    }
}

fn ipc_call(request: &[u8], reply: &mut [u8]) -> Result<usize> {
    let service = network_service()?;
    let result = platform::ipc::call(service, request, reply)
        .map_err(|error| syscall_failure("network service request", error))?;
    let length = (result & 0xffff_ffff) as usize;
    if length > reply.len() {
        return Err(Failure::network(
            "network service returned an oversized reply",
        ));
    }
    Ok(length)
}

fn http_failure(context: &str, failure: HttpFailure, status: i32) -> Failure {
    if failure != HttpFailure::None {
        let code = match failure {
            HttpFailure::PermissionDenied => EXIT_REFUSED,
            HttpFailure::InvalidUrl | HttpFailure::InvalidRequest => EXIT_ARGUMENT,
            HttpFailure::HeaderLimit | HttpFailure::BodyLimit => EXIT_VERIFICATION,
            _ => EXIT_NETWORK,
        };
        return Failure::new(
            code,
            format!("{context}: HTTP request failed ({failure:?})"),
        );
    }
    if status != 0 {
        return errno_failure(context, status.unsigned_abs() as u64);
    }
    Failure::network(format!("{context}: HTTP request failed"))
}

fn http_status_failure(url: &str, status: u16) -> Failure {
    match status {
        404 | 410 => Failure::not_found(format!("{url} was not found (HTTP {status})")),
        401 | 403 => Failure::refused(format!("{url} was refused (HTTP {status})")),
        _ => Failure::network(format!("{url} returned HTTP {status}")),
    }
}

fn http_open(url: &str, timeout_ms: u32, range: &str) -> Result<HttpResponse> {
    require_https(url)?;
    let request_id = next_request_id();
    let mut request = vec![0u8; HTTP_REQUEST_BASE_LEN + url.len() + range.len()];
    let length = encode_http_request_with_range(
        request_id,
        HttpMethod::Get,
        timeout_ms,
        url,
        "",
        "",
        range,
        &[],
        &mut request,
    )
    .map_err(|_| Failure::argument(format!("cannot encode a request for {url}")))?;
    let mut reply = vec![0u8; HTTP_REQUEST_RESULT_BASE_LEN + MAX_HTTP_CONTENT_TYPE_LEN];
    let reply_length = ipc_call(&request[..length], &mut reply)?;
    let result = decode_http_request_result(&reply[..reply_length])
        .map_err(|_| Failure::network("network service returned a malformed HTTP request reply"))?;
    if result.request_id != request_id {
        return Err(Failure::network(
            "network service reply did not match the request",
        ));
    }
    if result.status != 0 || result.failure != HttpFailure::None {
        return Err(http_failure(url, result.failure, result.status));
    }
    Ok(HttpResponse {
        request_id,
        handle: result.handle,
        status_code: result.status_code,
        headers_length: result.headers_length as usize,
        body_length: result.body_length as usize,
    })
}

/// Reads one HTTP stream with an expected length and a hard upper bound,
/// passing each chunk to `sink`.
fn read_stream(
    request_id: u64,
    handle: u64,
    stream: HttpStream,
    expected_length: usize,
    maximum: usize,
    mut sink: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    if expected_length > maximum {
        return Err(Failure::verification(format!(
            "HTTP response is too large ({expected_length} bytes, limit {maximum})"
        )));
    }
    if expected_length == 0 {
        return Ok(());
    }
    let mut received = 0usize;
    let mut complete = false;
    while received < expected_length && !complete {
        let chunk = (expected_length - received).min(MAX_HTTP_IPC_DATA_LEN);
        let mut request = [0u8; HTTP_READ_REQUEST_LEN];
        encode_http_read(request_id, handle, chunk as u32, stream, &mut request)
            .map_err(|_| Failure::network("cannot encode an HTTP read"))?;
        let mut reply = vec![0u8; HTTP_READ_RESULT_BASE_LEN + chunk];
        let reply_length = ipc_call(&request, &mut reply)?;
        let (reply_id, status, failure, reply_handle, reply_complete, data) =
            decode_http_read_result(Opcode::HttpReadResult, &reply[..reply_length])
                .map_err(|_| Failure::network("network service returned a malformed HTTP read"))?;
        if reply_id != request_id || reply_handle != handle {
            return Err(Failure::network(
                "network service HTTP reply did not match the stream",
            ));
        }
        if status != 0 || failure != HttpFailure::None {
            return Err(http_failure("HTTP read", failure, status));
        }
        if data.is_empty() && !reply_complete {
            return Err(Failure::network("HTTP response ended unexpectedly"));
        }
        if data.len() > expected_length - received {
            return Err(Failure::network(
                "network service returned more HTTP data than requested",
            ));
        }
        sink(data)?;
        received += data.len();
        complete = reply_complete;
    }
    if received != expected_length || !complete {
        return Err(Failure::network("HTTP response ended unexpectedly"));
    }
    Ok(())
}

fn read_stream_bytes(
    request_id: u64,
    handle: u64,
    stream: HttpStream,
    expected_length: usize,
    maximum: usize,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    read_stream(
        request_id,
        handle,
        stream,
        expected_length,
        maximum,
        |data| {
            output.extend_from_slice(data);
            Ok(())
        },
    )?;
    Ok(output)
}

fn http_close(request_id: u64, handle: u64) -> Result<()> {
    let mut request = [0u8; HTTP_CLOSE_REQUEST_LEN];
    encode_http_close(request_id, handle, &mut request)
        .map_err(|_| Failure::network("cannot encode an HTTP close"))?;
    let mut reply = [0u8; HTTP_READ_RESULT_BASE_LEN];
    let reply_length = ipc_call(&request, &mut reply)?;
    let (reply_id, status, failure, reply_handle, complete, data) =
        decode_http_read_result(Opcode::HttpCloseResult, &reply[..reply_length])
            .map_err(|_| Failure::network("network service returned a malformed HTTP close"))?;
    if reply_id != request_id || reply_handle != handle || !complete || !data.is_empty() {
        return Err(Failure::network(
            "network service HTTP close did not match the stream",
        ));
    }
    if status != 0 || failure != HttpFailure::None {
        return Err(http_failure("HTTP close", failure, status));
    }
    Ok(())
}

fn http_get_bytes(url: &str, maximum: usize, timeout_ms: u32) -> Result<Vec<u8>> {
    let response = http_open(url, timeout_ms, "")?;
    let fetched = (|| {
        if response.status_code != 200 {
            return Err(http_status_failure(url, response.status_code));
        }
        if response.body_length > maximum {
            return Err(Failure::verification(format!(
                "response from {url} is too large ({} bytes, limit {maximum})",
                response.body_length
            )));
        }
        read_stream_bytes(
            response.request_id,
            response.handle,
            HttpStream::Headers,
            response.headers_length,
            MAX_HEADERS_BYTES,
        )?;
        read_stream_bytes(
            response.request_id,
            response.handle,
            HttpStream::Body,
            response.body_length,
            maximum,
        )
    })();
    let closed = http_close(response.request_id, response.handle);
    match (fetched, closed) {
        (Ok(body), Ok(())) => Ok(body),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

/// Downloads a package as bounded HTTPS ranges into `path`, returning its
/// SHA-256. The file is removed on failure.
fn http_download(url: &str, path: &Path, expected_size: u64) -> Result<[u8; 32]> {
    if expected_size == 0 || expected_size > MAX_PACKAGE_BYTES {
        return Err(Failure::verification(format!(
            "package size {expected_size} is outside the supported range"
        )));
    }
    let result = download_ranges(url, path, expected_size);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn download_ranges(url: &str, path: &Path, expected_size: u64) -> Result<[u8; 32]> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| file_failure(path, error))?;
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    while offset < expected_size {
        let length = (expected_size - offset).min(MAX_PACKAGE_CHUNK_BYTES as u64) as usize;
        let range = format!("bytes={offset}-{}", offset + length as u64 - 1);
        let response = http_open(url, HTTP_PACKAGE_TIMEOUT_MS, &range)?;
        let chunk = (|| {
            let accepted = if offset == 0 {
                matches!(response.status_code, 200 | 206)
            } else {
                response.status_code == 206
            };
            if !accepted {
                return Err(http_status_failure(url, response.status_code));
            }
            if response.body_length != length {
                return Err(Failure::network(format!(
                    "package download returned {} bytes for {range}, expected {length}",
                    response.body_length
                )));
            }
            read_stream_bytes(
                response.request_id,
                response.handle,
                HttpStream::Headers,
                response.headers_length,
                MAX_HEADERS_BYTES,
            )?;
            read_stream(
                response.request_id,
                response.handle,
                HttpStream::Body,
                response.body_length,
                length,
                |data| {
                    file.write_all(data)
                        .map_err(|error| file_failure(path, error))?;
                    hasher.update(data);
                    Ok(())
                },
            )
        })();
        let closed = http_close(response.request_id, response.handle);
        chunk?;
        closed?;
        offset += length as u64;
    }
    file.sync_all().map_err(|error| file_failure(path, error))?;
    Ok(hasher.finalize().into())
}

// ---------------------------------------------------------------------------
// Release discovery
// ---------------------------------------------------------------------------

fn fetch_release_versions(repository: &Repository) -> Result<Vec<String>> {
    let url = repository.atom_url();
    let bytes = http_get_bytes(&url, MAX_ATOM_BYTES, HTTP_METADATA_TIMEOUT_MS)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::verification(format!("release feed {url} is not valid UTF-8")))?;
    Ok(parse_atom_release_versions(text, &url))
}

fn select_release(
    package_id: &str,
    requested_version: Option<&str>,
) -> Result<(Repository, String)> {
    let repositories = repositories()?;
    let matching: Vec<&Repository> = repositories
        .iter()
        .filter(|repository| repository.package_id == package_id)
        .collect();
    if matching.is_empty() {
        return Err(Failure::not_found(format!(
            "package {package_id} is not listed in any configured repository"
        )));
    }
    let mut first_failure = None;
    for repository in matching {
        match fetch_release_versions(repository) {
            Ok(versions) => {
                let version = match requested_version {
                    Some(requested) => versions.iter().find(|version| *version == requested),
                    None => latest_version(&versions),
                };
                if let Some(version) = version {
                    return Ok((repository.clone(), version.clone()));
                }
            }
            Err(failure) => {
                if first_failure.is_none() {
                    first_failure = Some(failure);
                }
            }
        }
    }
    // A repository that could not be queried means "not found" cannot be
    // claimed with confidence.
    if let Some(failure) = first_failure {
        return Err(failure);
    }
    Err(Failure::not_found(match requested_version {
        Some(version) => format!("version {version} of {package_id} was not found"),
        None => format!("no release of {package_id} was found"),
    }))
}

const STORE_API: &str = "https://store.mochios.org/api/v1";

fn store_version(version: &str, beta: bool) -> bool {
    let numeric = |part: &str| {
        !part.is_empty()
            && (part == "0" || !part.starts_with('0'))
            && part.bytes().all(|b| b.is_ascii_digit())
    };
    let base = match (version.split_once("-beta."), beta) {
        (Some((base, n)), true) if n != "0" && numeric(n) => base,
        (None, false) => version,
        _ => return false,
    };
    base.split('.').count() == 3 && base.split('.').all(numeric)
}

fn store_release(data: &[u8], id: &str, beta: bool) -> Result<ReleaseMetadata> {
    let invalid = || Failure::verification("invalid AppStore release");
    let Json::Object(root) = parse_json(std::str::from_utf8(data).map_err(|_| invalid())?)
        .map_err(Failure::verification)?
    else {
        return Err(invalid());
    };
    if required_string(&root, "bundle_id").map_err(Failure::verification)? != id {
        return Err(invalid());
    }
    // Only the first generally available release is recommended. Never promote
    // a staged release or silently fall back to another repository.
    let Some(Json::Array(releases)) =
        object_field(&root, "releases").map_err(Failure::verification)?
    else {
        return Err(invalid());
    };
    let Some(first) = releases.first() else {
        return Err(Failure::not_found(format!("no available release for {id}")));
    };
    let Json::Object(item) = first else {
        return Err(invalid());
    };
    let get = |key| required_string(item, key).map_err(Failure::verification);
    let version = get("version")?;
    let sha256 = get("sha256")?;
    let size = required_u64(item, "size").map_err(Failure::verification)?;
    if get("bundle_id")? != id
        || get("architecture")? != PACKAGE_ARCHITECTURE
        || get("abi")? != PACKAGE_ABI
        || get("release_id")?.is_empty()
        || !valid_version(version)
        || version.contains('+')
        || !store_version(version, beta)
        || !valid_sha256_hex(sha256)
        || !(32..=MAX_PACKAGE_BYTES).contains(&size)
    {
        return Err(invalid());
    }
    let Some(Json::Array(stops)) =
        object_field(&root, "withdrawals").map_err(Failure::verification)?
    else {
        return Err(invalid());
    };
    for stop in stops {
        let Json::Object(record) = stop else {
            return Err(invalid());
        };
        if required_string(record, "version").map_err(Failure::verification)? == version {
            return Err(Failure::verification(format!(
                "withdrawn release {version}"
            )));
        }
    }
    Ok(ReleaseMetadata {
        package_id: id.to_owned(),
        name: id.to_owned(),
        version: version.to_owned(),
        sha256: sha256.to_ascii_lowercase(),
        size,
    })
}

fn install_store(mutation: Mutation, id: &str, beta: bool) -> Result<()> {
    if !valid_package_id(id) || id.contains("..") {
        return Err(Failure::argument(format!("invalid AppStore id {id:?}")));
    }
    let channel = if beta { "beta" } else { "stable" };
    let query = format!("architecture={PACKAGE_ARCHITECTURE}&abi={PACKAGE_ABI}&channel={channel}");
    let base = format!("{STORE_API}/apps/{id}");
    let bytes = http_get_bytes(
        &format!("{base}/releases?{query}"),
        MAX_RELEASE_JSON_BYTES,
        HTTP_METADATA_TIMEOUT_MS,
    )?;
    let metadata = store_release(&bytes, id, beta)?;
    ensure_not_downgrade(id, &metadata.version, false)?;
    let url = format!("{base}/download?version={}&{query}", metadata.version);
    install_verified(mutation, metadata, &url)
}

fn install_remote(
    mutation: Mutation,
    package_id: &str,
    requested_version: Option<&str>,
    allow_downgrade: bool,
) -> Result<()> {
    let (repository, version) = select_release(package_id, requested_version)?;
    // Install and Update both target an existing package, so both are guarded
    // against an implicit downgrade.
    ensure_not_downgrade(package_id, &version, allow_downgrade)?;
    let tag = format!("v{version}");
    let asset = asset_name(package_id, &version);
    let release_bytes = http_get_bytes(
        &repository.release_url(&tag, "release.json"),
        MAX_RELEASE_JSON_BYTES,
        HTTP_METADATA_TIMEOUT_MS,
    )?;
    let metadata = parse_release_metadata(&release_bytes, package_id, Some(&version))?;
    let checksum_bytes = http_get_bytes(
        &repository.release_url(&tag, &format!("{asset}.sha256")),
        MAX_SHA256_BYTES,
        HTTP_METADATA_TIMEOUT_MS,
    )?;
    let checksum_text = std::str::from_utf8(&checksum_bytes)
        .map_err(|_| Failure::verification(format!("checksum for {asset} is not valid UTF-8")))?;
    let checksum = parse_sha256_file(checksum_text, &asset)?;
    if checksum != metadata.sha256 {
        return Err(Failure::verification(format!(
            "release.json and {asset}.sha256 disagree about the package digest"
        )));
    }

    install_verified(mutation, metadata, &repository.release_url(&tag, &asset))
}

fn install_verified(mutation: Mutation, metadata: ReleaseMetadata, url: &str) -> Result<()> {
    let path = temporary_package_path(&metadata.package_id, &metadata.version);
    println!("Downloading {} {}...", metadata.name, metadata.version);
    let digest = http_download(url, &path, metadata.size)?;
    if !digest_matches(&digest, &metadata.sha256) {
        let _ = fs::remove_file(&path);
        return Err(Failure::verification(format!(
            "downloaded package failed SHA-256 verification (got {})",
            hex(&digest)
        )));
    }
    let path_text = path.to_string_lossy().into_owned();
    let result = mutation.commit(
        &path_text,
        Some(mochios_package_client::Expected {
            package_id: &metadata.package_id,
            version: &metadata.version,
            source_digest: digest,
        }),
    );
    let _ = fs::remove_file(&path);
    result
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Mutation {
    Install,
    Update,
}

impl Mutation {
    fn present_participle(self) -> &'static str {
        match self {
            Self::Install => "Installing",
            Self::Update => "Updating",
        }
    }

    fn completion(self) -> &'static str {
        match self {
            Self::Install => "Installation complete.",
            Self::Update => "Update complete.",
        }
    }

    fn request<'a>(self, path: &'a str) -> Request<'a> {
        match self {
            Self::Install => Request::Install(path),
            Self::Update => Request::Update(path),
        }
    }

    fn commit(
        self,
        path: &str,
        expected: Option<mochios_package_client::Expected<'_>>,
    ) -> Result<()> {
        println!("{} {path}...", self.present_participle());
        match mochios_package_client::mutate(self.request(path), expected) {
            Ok(()) => {
                println!("{}", self.completion());
                Ok(())
            }
            Err(error) => Err(package_failure("package operation failed", error)),
        }
    }
}

fn command_list(json: bool) -> Result<()> {
    let mut packages = mochios_package_client::installed()
        .map_err(|error| package_failure("cannot list installed packages", error))?;
    packages.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.package_id.cmp(&right.package_id))
    });
    let repositories = match repositories() {
        Ok(repositories) => repositories,
        Err(failure) => {
            eprintln!("pkg: warning: {failure}");
            Vec::new()
        }
    };
    if json {
        let entries: Vec<String> = packages
            .iter()
            .map(|package| {
                let repository = repositories
                    .iter()
                    .find(|repository| repository.package_id == package.package_id);
                let source = repository
                    .map(Repository::release_base)
                    .unwrap_or_else(|| String::from("installed"));
                json_entry(
                    &package.package_id,
                    &package.name,
                    &package.version,
                    &package.kind,
                    true,
                    repository.is_some(),
                    &source,
                )
            })
            .collect();
        print_json_entries(&entries);
        return Ok(());
    }
    if packages.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }
    for package in &packages {
        let mut line = format!(
            "{} {} {}",
            package.name, package.version, package.package_id
        );
        if !package.kind.is_empty() {
            line.push_str(&format!(" ({})", package.kind));
        }
        if package.flags & package_protocol::PACKAGE_FLAG_BUILT_IN != 0 {
            line.push_str(" [built-in]");
        }
        println!("{line}");
    }
    Ok(())
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn search_matches(repository: &Repository, version: &str, query: &str) -> bool {
    contains_ignore_ascii_case(&repository.package_id, query)
        || contains_ignore_ascii_case(&repository.name, query)
        || contains_ignore_ascii_case(&format!("{}/{}", repository.owner, repository.repo), query)
        || contains_ignore_ascii_case(version, query)
}

fn command_search(query: &str, json: bool) -> Result<()> {
    let query = query.trim();
    if query.is_empty() {
        return Err(Failure::argument("search query must not be empty"));
    }
    let repositories = repositories()?;
    if repositories.is_empty() {
        return Err(Failure::not_found(
            "no package repositories are configured; see /libraries/mochios-sdk/pkg/repositories.conf",
        ));
    }
    let installed = mochios_package_client::installed()
        .map_err(|error| package_failure("cannot read installed packages", error))?;
    let mut results: Vec<(Repository, String)> = Vec::new();
    let mut first_failure = None;
    let mut any_success = false;
    for repository in &repositories {
        match fetch_release_versions(repository) {
            Ok(versions) => {
                any_success = true;
                for version in versions {
                    if search_matches(repository, &version, query) {
                        results.push((repository.clone(), version));
                    }
                }
            }
            Err(failure) => {
                eprintln!("pkg: warning: {}: {failure}", repository.name);
                if first_failure.is_none() {
                    first_failure = Some(failure);
                }
            }
        }
    }
    if !any_success {
        return Err(first_failure
            .unwrap_or_else(|| Failure::network("no package repository could be queried")));
    }
    results.sort_by(|left, right| {
        left.0
            .package_id
            .cmp(&right.0.package_id)
            .then_with(|| compare_versions(&right.1, &left.1))
            .then_with(|| left.0.name.cmp(&right.0.name))
    });
    let is_installed = |package_id: &str| {
        installed
            .iter()
            .any(|package| package.package_id == package_id)
    };
    if json {
        let entries: Vec<String> = results
            .iter()
            .map(|(repository, version)| {
                json_entry(
                    &repository.package_id,
                    &repository.name,
                    version,
                    "package",
                    is_installed(&repository.package_id),
                    true,
                    &repository.release_base(),
                )
            })
            .collect();
        print_json_entries(&entries);
        return Ok(());
    }
    if results.is_empty() {
        println!("No matching releases.");
        return Ok(());
    }
    for (repository, version) in &results {
        println!(
            "{} {version} {}{}",
            repository.package_id,
            repository.name,
            if is_installed(&repository.package_id) {
                " (installed)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

fn command_info(package_id: &str) -> Result<()> {
    if !valid_package_id(package_id) {
        return Err(Failure::argument(format!(
            "invalid package id {package_id:?}"
        )));
    }
    let installed = mochios_package_client::installed()
        .map_err(|error| package_failure("cannot read installed packages", error))?;
    let repositories = repositories()?;
    let matching: Vec<&Repository> = repositories
        .iter()
        .filter(|repository| repository.package_id == package_id)
        .collect();
    let record = installed
        .iter()
        .find(|package| package.package_id == package_id);
    if record.is_none() && matching.is_empty() {
        return Err(Failure::not_found(format!(
            "package {package_id} is not installed and is not listed in any configured repository"
        )));
    }

    println!("Package: {package_id}");
    match record {
        Some(record) => {
            println!("Installed: {} ({})", record.version, record.kind);
            if record.flags & package_protocol::PACKAGE_FLAG_BUILT_IN != 0 {
                println!("Built-in: yes");
            }
        }
        None => println!("Installed: no"),
    }
    let mut queued = Vec::new();
    let mut any_success = false;
    let mut first_failure = None;
    for repository in matching {
        match fetch_release_versions(repository) {
            Ok(versions) => {
                any_success = true;
                queued.push((repository, versions));
            }
            Err(failure) => {
                eprintln!("pkg: warning: {}: {failure}", repository.name);
                if first_failure.is_none() {
                    first_failure = Some(failure);
                }
            }
        }
    }
    if record.is_none() && !any_success {
        return Err(first_failure
            .unwrap_or_else(|| Failure::network("no package repository could be queried")));
    }
    for (repository, versions) in queued {
        println!(
            "Repository: {} ({})",
            repository.name,
            repository.release_base()
        );
        if versions.is_empty() {
            println!("Available: none");
        } else {
            println!("Available: {}", versions.join(", "));
        }
    }
    Ok(())
}

fn looks_like_path(subject: &str) -> bool {
    subject.ends_with(".mpkg")
        || subject.contains('/')
        || subject.contains('\\')
        || Path::new(subject).is_file()
}

/// Refuses an implicit downgrade of an installed package. Applies to both
/// `install` and `update`: `package.service`'s Install semantics for an
/// already-installed package are not documented here, so an explicit
/// `--allow-downgrade` is required either way.
fn ensure_not_downgrade(package_id: &str, candidate: &str, allow_downgrade: bool) -> Result<()> {
    if allow_downgrade {
        return Ok(());
    }
    let installed = mochios_package_client::installed()
        .map_err(|error| package_failure("cannot read installed packages", error))?;
    let Some(current) = installed
        .iter()
        .find(|package| package.package_id == package_id)
    else {
        return Ok(());
    };
    if compare_versions(candidate, &current.version) == Ordering::Less {
        return Err(Failure::refused(format!(
            "{package_id} {candidate} is older than the installed {}; pass --allow-downgrade to proceed",
            current.version
        )));
    }
    Ok(())
}

fn command_mutate(mutation: Mutation, subject: &str, allow_downgrade: bool) -> Result<()> {
    if let Some(id) = subject.strip_prefix("store:") {
        return install_store(mutation, id, false);
    }
    if let Some(id) = subject.strip_prefix("store-beta:") {
        return install_store(mutation, id, true);
    }
    if looks_like_path(subject) {
        let path = absolute_package_path(Path::new(subject))
            .map_err(|error| Failure::argument(format!("cannot resolve {subject:?}: {error}")))?;
        if !path.is_file() {
            return Err(Failure::not_found(format!(
                "package file {} does not exist",
                path.display()
            )));
        }
        let package = inspect_local_package(&path)?;
        ensure_not_downgrade(&package.package_id, &package.version, allow_downgrade)?;
        let path = path
            .to_str()
            .ok_or_else(|| Failure::argument("package path must be valid UTF-8"))?;
        return mutation.commit(
            path,
            Some(mochios_package_client::Expected {
                package_id: &package.package_id,
                version: &package.version,
                source_digest: package.digest,
            }),
        );
    }
    let (package_id, version) = parse_package_subject(subject)?;
    install_remote(mutation, &package_id, version.as_deref(), allow_downgrade)
}

fn command_remove(package_id: &str) -> Result<()> {
    if !valid_package_id(package_id) {
        return Err(Failure::argument(format!(
            "invalid package id {package_id:?}"
        )));
    }
    println!("Removing {package_id}...");
    match mochios_package_client::mutate(Request::Remove(package_id), None) {
        Ok(()) => {
            println!("Removal complete.");
            Ok(())
        }
        Err(error) => Err(package_failure("package operation failed", error)),
    }
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

fn parse_arguments(
    arguments: &[String],
    required_positionals: usize,
    allow_json: bool,
) -> Result<(Vec<String>, bool)> {
    let mut positionals = Vec::new();
    let mut json = false;
    for argument in arguments {
        match argument.as_str() {
            "--json" if allow_json => json = true,
            flag if flag.starts_with('-') => {
                return Err(Failure::argument(format!("unknown option {flag:?}")));
            }
            value => positionals.push(value.to_owned()),
        }
    }
    if positionals.len() != required_positionals {
        return Err(Failure::argument(USAGE));
    }
    Ok((positionals, json))
}

fn parse_mutation_arguments(arguments: &[String]) -> Result<(String, bool)> {
    let mut allow_downgrade = false;
    let mut positionals = Vec::new();
    for argument in arguments {
        match argument.as_str() {
            "--allow-downgrade" => allow_downgrade = true,
            flag if flag.starts_with('-') => {
                return Err(Failure::argument(format!("unknown option {flag:?}")));
            }
            value => positionals.push(value.to_owned()),
        }
    }
    if positionals.len() != 1 {
        return Err(Failure::argument(USAGE));
    }
    Ok((positionals.remove(0), allow_downgrade))
}

fn run() -> Result<()> {
    let arguments = coreutils::args()
        .into_iter()
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| Failure::argument("arguments must be valid UTF-8"))
        })
        .collect::<Result<Vec<_>>>()?;
    let Some((command, rest)) = arguments.split_first() else {
        return Err(Failure::argument(USAGE));
    };
    match command.as_str() {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        "list" => {
            let (_, json) = parse_arguments(rest, 0, true)?;
            command_list(json)
        }
        "search" => {
            let (positionals, json) = parse_arguments(rest, 1, true)?;
            command_search(&positionals[0], json)
        }
        "info" => {
            let (positionals, _) = parse_arguments(rest, 1, false)?;
            command_info(&positionals[0])
        }
        "install" => {
            let (subject, allow_downgrade) = parse_mutation_arguments(rest)?;
            command_mutate(Mutation::Install, &subject, allow_downgrade)
        }
        "update" => {
            let (subject, allow_downgrade) = parse_mutation_arguments(rest)?;
            command_mutate(Mutation::Update, &subject, allow_downgrade)
        }
        "remove" => {
            let (positionals, _) = parse_arguments(rest, 1, false)?;
            command_remove(&positionals[0])
        }
        other => Err(Failure::argument(format!(
            "unknown command {other:?}\n{USAGE}"
        ))),
    }
}

fn main() {
    match run() {
        Ok(()) => std::process::exit(EXIT_SUCCESS),
        Err(failure) => {
            eprintln!("pkg: {failure}");
            std::process::exit(failure.code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_lines_are_parsed_with_defaults_and_comments() {
        let repositories = parse_repositories(
            "# name package-id owner/repo [base-url]\n\
             mochi-test org.mochios.hello mochiOS/app-distribution-test\n\
             \n\
             local org.mochios.hello mochiOS/app-distribution-test http://127.0.0.1:8080 # ignored\n",
        );
        assert_eq!(repositories.unwrap_err().code, EXIT_REFUSED);

        let repositories = parse_repositories(
            "# name package-id owner/repo [base-url]\n\
             mochi-test org.mochios.hello mochiOS/app-distribution-test\n\
             mirror org.mochios.hello mochiOS/app-distribution-test https://example.test/mirror/\n",
        )
        .unwrap();
        assert_eq!(repositories.len(), 2);
        assert_eq!(
            repositories[0].release_base(),
            "https://github.com/mochiOS/app-distribution-test"
        );
        assert_eq!(
            repositories[1].release_base(),
            "https://example.test/mirror/mochiOS/app-distribution-test"
        );
        assert_eq!(
            repositories[0].atom_url(),
            "https://github.com/mochiOS/app-distribution-test/releases.atom"
        );
    }

    #[test]
    fn malformed_repository_lines_are_rejected() {
        for line in [
            "only-two fields",
            "name bad/id owner/repo",
            "name org.example.pkg owner",
            "name org.example.pkg owner/repo/sub",
            "name org.example.pkg owner/repo ftp://example.test",
        ] {
            assert!(
                parse_repositories(line).is_err(),
                "{line:?} must be rejected"
            );
        }
    }

    #[test]
    fn atom_feed_titles_are_strictly_validated_and_deduplicated() {
        let feed = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry><title>v1.2.0</title><link href="https://github.com/o/r/releases/tag/v1.2.0"/></entry>
  <entry><title>v1.10.0</title></entry>
  <entry><title>v1.10.0</title></entry>
  <entry><title>not-a-version</title></entry>
  <entry><title>v1.2.0/../../evil</title></entry>
  <entry><title>v2.0.0-beta.1</title></entry>
  <entry><title>v&amp;bad</title></entry>
</feed>"#;
        assert_eq!(
            parse_atom_release_versions(feed, "https://github.com/o/r/releases.atom"),
            vec![
                String::from("2.0.0-beta.1"),
                String::from("1.10.0"),
                String::from("1.2.0"),
            ]
        );
    }

    #[test]
    fn atom_links_are_resolved_and_must_agree_with_the_title() {
        let feed = r#"<feed>
  <entry><title>v1.0.0</title><link href="/o/r/releases/tag/v1.0.0"/></entry>
  <entry><title>v2.0.0</title><link href="https://github.com/o/r/releases/tag/v9.9.9"/></entry>
  <entry><title>v3.0.0</title><link href="http://github.com/o/r/releases/tag/v3.0.0"/></entry>
</feed>"#;
        assert_eq!(
            parse_atom_release_versions(feed, "https://github.com/o/r/releases.atom"),
            vec![String::from("3.0.0"), String::from("1.0.0")]
        );
        assert_eq!(
            resolve_url(
                "https://github.com/o/r/releases.atom",
                "/o/r/releases/tag/v1.0.0"
            )
            .unwrap(),
            "https://github.com/o/r/releases/tag/v1.0.0"
        );
        assert_eq!(
            resolve_url(
                "https://github.com/o/r/releases.atom",
                "releases/tag/v1.0.0"
            )
            .unwrap(),
            "https://github.com/o/r/releases/tag/v1.0.0"
        );
        assert_eq!(
            resolve_url("https://github.com/o/r/releases.atom", "http://x/y"),
            None
        );
        assert_eq!(
            resolve_url("https://github.com/o/r/releases.atom", "../../../../x"),
            None
        );
    }

    #[test]
    fn versions_follow_the_shared_package_rule() {
        for valid in ["1.2.3", "dev", "v1.2.0", "1.0.0-beta.1+build", "snapshot_1"] {
            assert!(valid_version(valid), "{valid:?} must be accepted");
        }
        for invalid in ["", ".", "..", "1..0", "1.0/2", "1 0", "a\\b"] {
            assert!(!valid_version(invalid), "{invalid:?} must be rejected");
        }
        assert!(valid_version(&"1".repeat(128)));
        assert!(!valid_version(&"1".repeat(129)));
    }

    #[test]
    fn store_selects_only_compatible_available_releases() {
        let data = r#"{"bundle_id":"a.b","withdrawals":[],"releases":[{"bundle_id":"a.b","release_id":"r","architecture":"x86_64","abi":"mochios-1","version":"1.0.1","size":512,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
        assert!(store_release(data.as_bytes(), "a.b", false).is_ok());
        assert!(store_release(data.as_bytes(), "a.b", true).is_err());
        assert!(store_release(data.as_bytes(), "b.c", false).is_err());
        let beta = data.replace("1.0.1", "1.0.2-beta.1");
        assert!(store_release(beta.as_bytes(), "a.b", true).is_ok());
        for bad in [
            data.replace("x86_64", "arm64"),
            data.replace("512", "0"),
            data.replace("[]", r#"[{"version":"1.0.1"}]"#),
            data.replace("releases", "staged_release"),
        ] {
            assert!(store_release(bad.as_bytes(), "a.b", false).is_err());
        }
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(compare_versions("1.0.0-beta.10", "1.0.0-beta.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.10.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("2.0", "1.99.99"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.0-beta.1"), Ordering::Greater);
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        let versions = vec![
            String::from("1.9.9"),
            String::from("1.10.0"),
            String::from("1.10.0-rc.1"),
        ];
        assert_eq!(latest_version(&versions).unwrap(), "1.10.0");
    }

    #[test]
    fn checksum_files_are_strict() {
        let digest = "a".repeat(64);
        assert_eq!(
            parse_sha256_file(
                &format!("{digest}  hello-1.0.0-x86_64.mpkg"),
                "hello-1.0.0-x86_64.mpkg"
            )
            .unwrap(),
            digest
        );
        assert_eq!(
            parse_sha256_file(&digest, "hello-1.0.0-x86_64.mpkg").unwrap(),
            digest
        );
        assert!(
            parse_sha256_file(&format!("{digest}  other.mpkg"), "hello-1.0.0-x86_64.mpkg").is_err()
        );
        assert!(parse_sha256_file("not-a-digest", "hello-1.0.0-x86_64.mpkg").is_err());
        assert!(parse_sha256_file(&format!("{digest} a b"), "hello-1.0.0-x86_64.mpkg").is_err());
    }

    #[test]
    fn json_parser_accepts_strict_documents_and_rejects_the_rest() {
        assert_eq!(
            parse_json(r#"{"a":[1,true,null,"x\u00e9"],"b":-1.5e2}"#).unwrap(),
            Json::Object(vec![
                (
                    String::from("a"),
                    Json::Array(vec![
                        Json::Number(String::from("1")),
                        Json::Bool(true),
                        Json::Null,
                        Json::String(String::from("xé")),
                    ])
                ),
                (String::from("b"), Json::Number(String::from("-1.5e2"))),
            ])
        );
        for text in [
            "",
            "{",
            "{\"a\":1,}",
            "[1,]",
            "01",
            "1.",
            "\"unterminated",
            "\"bad\\escape\"",
            "\"\\ud800\"",
            "{} trailing",
        ] {
            assert!(parse_json(text).is_err(), "{text:?} must be rejected");
        }
    }

    fn release_json() -> String {
        format!(
            r#"{{
                "format": 1,
                "package_id": "org.mochios.hello",
                "name": "hello",
                "version": "1.2.0",
                "architecture": "x86_64",
                "abi": "mochios-1",
                "sha256": "{}",
                "size": 4096,
                "tag": "v1.2.0",
                "asset": "org.mochios.hello-1.2.0-x86_64.mpkg",
                "requires": [],
                "min_os_version": "1.0.0"
            }}"#,
            "a".repeat(64)
        )
    }

    #[test]
    fn release_metadata_is_checked_against_the_selection() {
        let metadata = parse_release_metadata(
            release_json().as_bytes(),
            "org.mochios.hello",
            Some("1.2.0"),
        )
        .unwrap();
        assert_eq!(metadata.version, "1.2.0");
        assert_eq!(metadata.size, 4096);
        assert!(
            parse_release_metadata(
                release_json().as_bytes(),
                "org.mochios.other",
                Some("1.2.0")
            )
            .is_err()
        );
        assert!(
            parse_release_metadata(
                release_json().as_bytes(),
                "org.mochios.hello",
                Some("1.3.0")
            )
            .is_err()
        );
        let wrong_asset =
            release_json().replace("org.mochios.hello-1.2.0", "org.mochios.hello-9.9.9");
        assert!(
            parse_release_metadata(wrong_asset.as_bytes(), "org.mochios.hello", Some("1.2.0"))
                .is_err()
        );
        let wrong_abi = release_json().replace("mochios-1", "mboot-linux-1");
        assert!(
            parse_release_metadata(wrong_abi.as_bytes(), "org.mochios.hello", Some("1.2.0"))
                .is_err()
        );
        let oversized = release_json().replace("\"size\": 4096", "\"size\": 999999999999");
        assert!(
            parse_release_metadata(oversized.as_bytes(), "org.mochios.hello", Some("1.2.0"))
                .is_err()
        );
    }

    #[test]
    fn package_subjects_are_split_and_validated() {
        assert_eq!(
            parse_package_subject("org.mochios.hello@1.2.0").unwrap(),
            (
                String::from("org.mochios.hello"),
                Some(String::from("1.2.0"))
            )
        );
        assert_eq!(
            parse_package_subject("org.mochios.hello").unwrap(),
            (String::from("org.mochios.hello"), None)
        );
        for subject in ["", "org.mochios.hello@", "org.mochios.hello@../x", "bad id"] {
            assert!(parse_package_subject(subject).is_err(), "{subject:?}");
        }
    }

    #[test]
    fn package_names_and_temporary_paths_stay_in_one_component() {
        assert_eq!(
            asset_name("org.mochios.hello", "1.2.0"),
            "org.mochios.hello-1.2.0-x86_64.mpkg"
        );
        assert_eq!(
            temporary_package_name("org.mochios.hello", "1.2.0", 42, 7),
            "/tmp/pkg-org.mochios.hello-1.2.0-42-7.mpkg"
        );
        assert_ne!(
            temporary_package_name("org.mochios.hello", "1.2.0", 42, 7),
            temporary_package_name("org.mochios.hello", "1.2.0", 42, 8)
        );
        assert_eq!(safe_component("a/../b"), "a_.._b");
    }

    #[test]
    fn tar_octal_fields_are_strict() {
        assert_eq!(parse_tar_octal(b"00000000144\0"), Some(100));
        assert_eq!(parse_tar_octal(b"0\0"), Some(0));
        assert_eq!(parse_tar_octal(b"\0"), Some(0));
        assert_eq!(parse_tar_octal(b"9\0"), None);
        assert_eq!(parse_tar_octal(b"18"), None);
    }

    #[test]
    fn manifest_identity_uses_only_the_package_table() {
        let manifest = "[package]\nid = \"org.mochios.hello\" # comment\nname = \"hello\"\nversion = \"1.2.0\"\n\n[build]\nid = \"ignored\"\n";
        assert_eq!(
            manifest_package_identity(manifest).unwrap(),
            (String::from("org.mochios.hello"), String::from("1.2.0"))
        );
        assert!(manifest_package_identity("[package]\nid = \"a\"\nid = \"b\"\n").is_err());
        assert!(manifest_package_identity("id = \"outside\"\n").is_err());
        assert!(manifest_package_identity("[package]\nid = \"escaped\\\"\"\n").is_err());
        assert!(manifest_package_identity("[package]\nid = \"only\"\n").is_err());
    }

    fn tar_block(name: &str, size: usize, typeflag: u8) -> [u8; TAR_BLOCK_BYTES] {
        let mut block = [0u8; TAR_BLOCK_BYTES];
        block[..name.len()].copy_from_slice(name.as_bytes());
        let size_field = format!("{size:011o}\0");
        block[124..136].copy_from_slice(size_field.as_bytes());
        block[156] = typeflag;
        block
    }

    fn local_mpkg(manifest: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        tar.extend_from_slice(&tar_block("manifest.toml", manifest.len(), b'0'));
        tar.extend_from_slice(manifest);
        tar.resize(tar.len().div_ceil(TAR_BLOCK_BYTES) * TAR_BLOCK_BYTES, 0);
        tar.extend_from_slice(&[0u8; 2 * TAR_BLOCK_BYTES]);
        let mut package = Vec::new();
        package.extend_from_slice(b"MPKG");
        package.extend_from_slice(&1u16.to_le_bytes());
        package.extend_from_slice(&0u16.to_le_bytes());
        package.extend_from_slice(&(MPKG_HEADER_BYTES as u16).to_le_bytes());
        package.push(0);
        package.push(0);
        package.extend_from_slice(&(tar.len() as u64).to_le_bytes());
        package.extend_from_slice(&[0u8; 12]);
        package.extend_from_slice(&tar);
        package
    }

    #[test]
    fn local_manifest_size_matches_the_package_parser() {
        let path = std::env::temp_dir().join(format!(
            "mochios-pkg-manifest-limit-{}.mpkg",
            std::process::id()
        ));
        let mut manifest = b"[package]\nid = \"org.example.tools\"\nversion = \"1.0.0\"\n#".to_vec();
        manifest.resize(mochios_package_manifest::MAX_MANIFEST_LEN, b'x');
        std::fs::write(&path, local_mpkg(&manifest)).unwrap();
        let accepted = inspect_local_package(&path);
        manifest.push(b'x');
        std::fs::write(&path, local_mpkg(&manifest)).unwrap();
        let rejected = inspect_local_package(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(accepted.unwrap().package_id, "org.example.tools");
        assert!(rejected.is_err());
    }

    #[test]
    fn local_mpkg_manifest_is_read_and_the_file_is_hashed() {
        let manifest =
            b"[package]\nid = \"org.mochios.hello\"\nname = \"hello\"\nversion = \"1.2.0\"\n";
        let package = local_mpkg(manifest);
        let path = std::env::temp_dir().join(format!(
            "mochios-pkg-inspect-test-{}.mpkg",
            std::process::id()
        ));
        std::fs::write(&path, &package).unwrap();
        let inspected = inspect_local_package(&path);
        std::fs::remove_file(&path).unwrap();
        let inspected = inspected.unwrap();
        assert_eq!(inspected.package_id, "org.mochios.hello");
        assert_eq!(inspected.version, "1.2.0");
        let expected: [u8; 32] = Sha256::digest(&package).into();
        assert_eq!(inspected.digest, expected);

        // msign rejects any MPKG v1 header with a non-zero minor version.
        let mut unsupported = package.clone();
        unsupported[6..8].copy_from_slice(&1u16.to_le_bytes());
        let path = std::env::temp_dir().join(format!(
            "mochios-pkg-inspect-minor-test-{}.mpkg",
            std::process::id()
        ));
        std::fs::write(&path, &unsupported).unwrap();
        let inspected = inspect_local_package(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(inspected.is_err());

        let path = std::env::temp_dir().join(format!(
            "mochios-pkg-inspect-invalid-test-{}.mpkg",
            std::process::id()
        ));
        std::fs::write(&path, b"not a package").unwrap();
        let inspected = inspect_local_package(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(inspected.is_err());
    }

    #[test]
    fn digests_compare_as_hex() {
        let digest = Sha256::digest(b"mochiOS");
        assert!(digest_matches(&digest, &hex(&digest)));
        assert!(digest_matches(
            &digest,
            "9F6F72AA042FC8677BDB3730C950EC73AE0C9BCBAC22D286BA66B53623637A69"
        ));
        assert!(!digest_matches(&digest, &"0".repeat(64)));
        assert!(!digest_matches(&digest, "short"));
    }

    #[test]
    fn json_entries_escape_untrusted_text() {
        let entry = json_entry(
            "org.example",
            "quote\"line\n",
            "1.0",
            "application",
            true,
            false,
            "installed",
        );
        assert_eq!(
            entry,
            "{\"package_id\":\"org.example\",\"name\":\"quote\\\"line\\n\",\"version\":\"1.0\",\"kind\":\"application\",\"installed\":true,\"available\":false,\"source\":\"installed\"}"
        );
    }
}
