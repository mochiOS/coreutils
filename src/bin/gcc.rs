use mochios_file_publication::PrivateDirectory;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use mboot_protocol::{
    Argument, Body, Destination, ErrorCode, KnownCommand, Message, MessageType, decode_line,
    encode_to_string,
};
use mochi_user_platform as platform;

const AGENT_NAME: &str = "mboot-agent.service";
const MAX_SOURCE_SIZE: usize = 1024 * 1024;
const TRANSFER_CHUNK_SIZE: usize = 1024;
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gcc: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments == ["--version"] {
        println!("gcc (mochiOS mBoot broker) 1.0");
        return Ok(());
    }
    let invocation = Invocation::parse(&arguments)?;
    let input = fs::File::open(&invocation.source)?;
    check_output(&input, &invocation.output)?;
    let source = read_source(input)?;
    let agent = find_agent()?;
    let transaction = allocate_request_id();
    request_ok(
        agent,
        KnownCommand::DeveloperBegin,
        vec![
            Argument::new("transaction", transaction.to_string()),
            Argument::new("size", source.len().to_string()),
        ],
    )
    .map_err(begin_error)?;
    let result = compile_transaction(agent, transaction, &source, &invocation.output);
    let _ = request_ok(
        agent,
        KnownCommand::DeveloperCancel,
        vec![Argument::new("transaction", transaction.to_string())],
    );
    result
}

fn begin_error(error: io::Error) -> io::Error {
    if error.kind() != io::ErrorKind::NotConnected {
        return error;
    }
    io::Error::new(
        error.kind(),
        "mBoot compiler not connected. For native builds, install org.mochios.development-tools and use /libraries/mochios-sdk/bin/clang",
    )
}

fn read_source(input: impl Read) -> io::Result<Vec<u8>> {
    let mut source = Vec::new();
    input
        .take(MAX_SOURCE_SIZE as u64 + 1)
        .read_to_end(&mut source)?;
    if source.is_empty() || source.len() > MAX_SOURCE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source must contain between 1 byte and 1 MiB",
        ));
    }
    Ok(source)
}

fn check_output(input: &fs::File, path: &Path) -> io::Result<()> {
    let output = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let source = input.metadata()?;
    if !output.is_file() || (source.dev(), source.ino()) == (output.dev(), output.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output must be a regular file distinct from the source",
        ));
    }
    Ok(())
}

fn publish_executable(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = PrivateDirectory::new_in(parent, "gcc")?;
    let mut file = stage.create_file("program")?;
    write(&mut file)?;
    file.set_permissions(fs::Permissions::from_mode(0o755))?;
    stage.publish("program", &file, path)
}

fn compile_transaction(
    agent: u64,
    transaction: u64,
    source: &[u8],
    output_path: &Path,
) -> io::Result<()> {
    for (index, chunk) in source.chunks(TRANSFER_CHUNK_SIZE).enumerate() {
        request_ok(
            agent,
            KnownCommand::DeveloperChunk,
            vec![
                Argument::new("transaction", transaction.to_string()),
                Argument::new("offset", (index * TRANSFER_CHUNK_SIZE).to_string()),
                Argument::new("data", encode_hex(chunk)),
            ],
        )?;
    }
    let response = request_ok(
        agent,
        KnownCommand::DeveloperCompile,
        vec![Argument::new("transaction", transaction.to_string())],
    )?;
    let status = response_i32(&response, "status")?;
    let output_size = response_usize(&response, "output_size")?;
    let diagnostics_size = response_usize(&response, "diagnostics_size")?;
    if diagnostics_size != 0 {
        download(
            agent,
            transaction,
            "diagnostics",
            diagnostics_size,
            &mut io::stderr().lock(),
        )?;
    }
    if status != 0 {
        return Err(io::Error::other(format!(
            "mBoot GCC exited with status {status}"
        )));
    }
    if output_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mBoot GCC returned an empty executable",
        ));
    }
    publish_executable(output_path, |file| {
        download(agent, transaction, "output", output_size, file)
    })
}

fn download(
    agent: u64,
    transaction: u64,
    stream: &str,
    size: usize,
    output: &mut impl Write,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < size {
        let response = request_ok(
            agent,
            KnownCommand::DeveloperRead,
            vec![
                Argument::new("transaction", transaction.to_string()),
                Argument::new("stream", stream),
                Argument::new("offset", offset.to_string()),
                Argument::new("maximum", TRANSFER_CHUNK_SIZE.to_string()),
            ],
        )?;
        let total = response_usize(&response, "total_size")?;
        if total != size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mBoot stream size changed during transfer",
            ));
        }
        let data = response
            .argument("data")
            .ok_or_else(invalid_response)
            .and_then(decode_hex)?;
        if data.is_empty() || data.len() > TRANSFER_CHUNK_SIZE || data.len() > size - offset {
            return Err(invalid_response());
        }
        output.write_all(&data)?;
        offset += data.len();
    }
    Ok(())
}

fn request_ok(agent: u64, command: KnownCommand, arguments: Vec<Argument>) -> io::Result<Message> {
    let request_id = allocate_request_id();
    let request = Message::command(
        Destination::Mboot,
        MessageType::Request,
        request_id,
        command,
        arguments,
    );
    let encoded = encode_to_string(&request).map_err(|_| invalid_response())?;
    let mut reply = [0u8; mboot_protocol::MAX_MESSAGE_LEN];
    let received = call_with_wait(agent, encoded.as_bytes(), &mut reply)?;
    let length = (received & 0xffff_ffff) as usize;
    let response = reply
        .get(..length)
        .ok_or_else(invalid_response)
        .and_then(|bytes| decode_line(bytes).map_err(|_| invalid_response()))?;
    if response.destination != Destination::Mochios
        || response.message_type != MessageType::Response
        || response.request_id != request_id
    {
        return Err(invalid_response());
    }
    match &response.body {
        Body::Ok => Ok(response),
        Body::Error(error) => Err(protocol_error(*error)),
        Body::Command(_) => Err(invalid_response()),
    }
}

fn call_with_wait(destination: u64, request: &[u8], reply: &mut [u8]) -> io::Result<u64> {
    platform::ipc::call(destination, request, reply).map_err(syscall_error)
}

fn find_agent() -> io::Result<u64> {
    for _ in 0..64 {
        if let Ok(endpoint) = platform::process::find_by_name(AGENT_NAME)
            && endpoint != 0
        {
            return Ok(endpoint);
        }
        platform::thread::yield_now();
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "mboot-agent.service is unavailable",
    ))
}

fn response_usize(response: &Message, key: &str) -> io::Result<usize> {
    response
        .argument(key)
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid_response)
}

fn response_i32(response: &Message, key: &str) -> io::Result<i32> {
    response
        .argument(key)
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid_response)
}

fn allocate_request_id() -> u64 {
    loop {
        let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_hex(value: &str) -> io::Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        return Err(invalid_response());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_digit(pair[0]).ok_or_else(invalid_response)?;
            let low = hex_digit(pair[1]).ok_or_else(invalid_response)?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn protocol_error(error: ErrorCode) -> io::Error {
    let kind = match error {
        ErrorCode::PermissionDenied => io::ErrorKind::PermissionDenied,
        ErrorCode::Busy => io::ErrorKind::WouldBlock,
        ErrorCode::InvalidArgument => io::ErrorKind::InvalidInput,
        ErrorCode::InvalidState => io::ErrorKind::NotConnected,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("mBoot developer service returned {error:?}"))
}

fn syscall_error(error: mochi_user_syscall::SysError) -> io::Error {
    io::Error::from_raw_os_error(error.errno().unwrap_or(mochi_user_syscall::EIO) as i32)
}

fn invalid_response() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid mBoot developer response",
    )
}

struct Invocation {
    source: PathBuf,
    output: PathBuf,
}

impl Invocation {
    fn parse(arguments: &[String]) -> io::Result<Self> {
        let mut source = None;
        let mut output = PathBuf::from("a.out");
        let mut index = 0;
        while index < arguments.len() {
            if arguments[index] == "-o" {
                index += 1;
                let value = arguments.get(index).ok_or_else(usage_error)?;
                output = PathBuf::from(value);
            } else if arguments[index].starts_with('-') || source.is_some() {
                return Err(usage_error());
            } else {
                source = Some(PathBuf::from(&arguments[index]));
            }
            index += 1;
        }
        Ok(Self {
            source: source.ok_or_else(usage_error)?,
            output,
        })
    }
}

fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: gcc INPUT.c [-o OUTPUT]",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_gcc_invocation() {
        let invocation =
            Invocation::parse(&["hello.c".into(), "-o".into(), "hello".into()]).unwrap();
        assert_eq!(invocation.source, PathBuf::from("hello.c"));
        assert_eq!(invocation.output, PathBuf::from("hello"));
    }

    #[test]
    fn oversized_input_stops_after_one_excess_byte() {
        let mut input = io::repeat(42).take(2 * MAX_SOURCE_SIZE as u64);
        assert_eq!(
            read_source(&mut input).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(input.limit(), MAX_SOURCE_SIZE as u64 - 1);
        assert_eq!(
            read_source(io::repeat(42).take(MAX_SOURCE_SIZE as u64))
                .unwrap()
                .len(),
            MAX_SOURCE_SIZE
        );
        assert!(read_source(io::empty()).is_err());
    }

    #[test]
    fn output_cannot_overwrite_the_source_and_failed_transfer_keeps_old_build() {
        let dir = PrivateDirectory::new_in(&env::temp_dir(), "gcc-test").unwrap();
        let source = dir.create_file("source.c").unwrap();
        let output = dir.path().join("program");
        fs::hard_link(dir.path().join("source.c"), &output).unwrap();
        assert!(check_output(&source, &output).is_err());
        fs::remove_file(&output).unwrap();
        fs::write(&output, b"previous").unwrap();
        check_output(&source, &output).unwrap();
        let result = publish_executable(&output, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("transfer interrupted"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        publish_executable(&output, |file| file.write_all(b"complete")).unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"complete");
        assert_eq!(fs::metadata(&output).unwrap().mode() & 0o777, 0o755);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn only_missing_compiler_sessions_suggest_native_tools() {
        let error = begin_error(protocol_error(ErrorCode::InvalidState));
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(error.to_string().contains("mochios-sdk/bin/clang"));
        for code in [
            ErrorCode::Busy,
            ErrorCode::PermissionDenied,
            ErrorCode::InvalidArgument,
        ] {
            assert_eq!(
                begin_error(protocol_error(code)).to_string(),
                protocol_error(code).to_string()
            );
        }
    }

    #[test]
    fn hex_round_trip() {
        let input = [0, 1, 0x7f, 0x80, 0xff];
        assert_eq!(decode_hex(&encode_hex(&input)).unwrap(), input);
    }
}
