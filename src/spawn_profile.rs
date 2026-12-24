//! Single-threaded timing for direct creation and fork followed by exec.
use mochi_user_platform as p;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

const SLOT_COUNT: usize = 15;
static CLOCKS: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());

// Called only by the statically linked runtime in this executable.
#[unsafe(no_mangle)]
pub extern "C" fn __mochios_spawn_mark(index: usize) {
    let clocks = CLOCKS.load(Ordering::Acquire);
    if clocks.is_null() || index >= SLOT_COUNT {
        return;
    }
    if let Ok(now) = p::time::monotonic_nanoseconds() {
        // SAFETY: the page is aligned, held across spawn and wait, and
        // contains disjoint atomic slots shared with this child.
        unsafe { (*clocks.add(index)).store(now + 1, Ordering::Release) };
    }
}

pub fn run(detail: bool) -> Result<(), String> {
    let object = p::memory_object::MemoryObject::create(4096).map_err(|e| format!("{e:?}"))?;
    let mut mapping = object
        .map(0, 4096, mnu_abi::MEMORY_ACCESS_READ | mnu_abi::MEMORY_ACCESS_WRITE)
        .map_err(|e| format!("{e:?}"))?;
    let ptr = mapping.as_mut_ptr().cast::<AtomicU64>();
    // SAFETY: the mapping owns a writable, aligned page until run returns.
    let slots = unsafe { std::slice::from_raw_parts(ptr, SLOT_COUNT) };
    if !detail {
        println!("us prepare setup open image hash auth fds launch wait");
    }
    for round in 0..5 {
        for (path, code) in [("/system/bin/true", 0), ("/system/bin/false", 1)] {
            for slot in slots {
                slot.store(0, Ordering::Relaxed);
            }
            let mut command = Command::new(path);
            CLOCKS.store(ptr, Ordering::Release);
            __mochios_spawn_mark(0);
            let child = command.spawn();
            __mochios_spawn_mark(8);
            CLOCKS.store(std::ptr::null_mut(), Ordering::Release);
            let mut child = child.map_err(|error| {
                let marks: Vec<_> = slots.iter().enumerate()
                    .filter_map(|(index, slot)| (slot.load(Ordering::Acquire) != 0).then_some(index))
                    .collect();
                format!("{path}: spawn: {error}, marks {marks:?}")
            })?;
            let status = child.wait().map_err(|error| format!("{path}: wait: {error}"))?;
            record_exit(slots)?;
            if status.code() != Some(code) {
                return Err(format!("{path}: {status}"));
            }
            let mut times: Vec<_> = slots.iter().map(|s| s.load(Ordering::Acquire)).collect();
            let direct = times[10] == 0;
            if detail && round == 0 && code == 0 {
                if direct {
                    println!("us prepare setup open image hash auth fds launch wait");
                } else {
                    println!("us clone writer attrs prep rpc publish actions rest wait");
                }
            }
            if detail && !direct {
                // A spawn without attributes has no signal-default phase.
                let defaults = if times[11] == 0 { times[12] } else { times[11] };
                // Command resets SIGPIPE. With multiple resets the RPC
                // markers delimit only the last disposition request.
                let (begin, end) = match (times[13], times[14]) {
                    (0, 0) => (defaults, defaults),
                    pair => pair,
                };
                times = vec![
                    times[0], times[1], times[10], defaults, begin, end,
                    times[12], times[2], times[8], times[9],
                ];
            } else {
                times.truncate(10);
            }
            if times[0] == 0 || !times.is_sorted() {
                return Err(format!("invalid marks: {times:?}"));
            }
            print!("{code}");
            for pair in times.windows(2) {
                print!(" {}", (pair[1] - pair[0]) / 1000);
            }
            println!();
        }
    }
    Ok(())
}

// The initial APIC ID is a sample of the guest CPU, not a host CPU or
// a migration counter. Keep CPUID out of the ordinary timing runs.
fn sample_apic_id(enabled: bool) -> Option<u8> {
    #[cfg(target_arch = "x86_64")]
    if enabled {
        return Some((std::arch::x86_64::__cpuid(1).ebx >> 24) as u8);
    }
    None
}

pub fn exit_stamp(failure: bool, sample_cpu: bool) -> i32 {
    let cpu = sample_apic_id(sample_cpu);
    let Ok(now) = p::time::monotonic_nanoseconds() else {
        return 2;
    };
    let mut output = std::io::stdout().lock();
    let mut message = [0; 9];
    message[..8].copy_from_slice(&now.to_le_bytes());
    let length = if let Some(id) = cpu {
        message[8] = id;
        9
    } else {
        8
    };
    if output.write_all(&message[..length]).and_then(|_| output.flush()).is_err() {
        return 2;
    }
    i32::from(failure)
}

fn observe(pid: u32) -> Result<libc::siginfo_t, String> {
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: waitid writes one siginfo_t on success. WNOWAIT leaves the
    // event available to Child::wait, including when the child already exited.
    let result = unsafe {
        libc::waitid(libc::P_PID, pid, info.as_mut_ptr(), libc::WEXITED | libc::WNOWAIT)
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(unsafe { info.assume_init() })
}

// Separate experiment: a timestamped child and a non-consuming observation
// add work, so never fold these samples into the ordinary spawn profile.
pub fn wait_profile(sample_cpu: bool) -> Result<(), String> {
    let now = || p::time::monotonic_nanoseconds().map_err(|e| format!("{e:?}"));
    let suffix = if sample_cpu { " start spawned child_cpu notified" } else { "" };
    println!("us spawn child notify reap overlap{suffix}");
    for code in [0, 1].into_iter().cycle().take(10) {
        let mut command = Command::new("/system/bin/os-test");
        let mode = if sample_cpu { "--exit-cpu" } else { "--exit-stamp" };
        command.args([mode, if code == 0 { "0" } else { "1" }]);
        command.stdout(Stdio::piped());
        let start_cpu = sample_apic_id(sample_cpu);
        let start = now()?;
        let mut child = command.spawn().map_err(|e| e.to_string())?;
        let spawned = now();
        let spawned_cpu = sample_apic_id(sample_cpu);
        let observed = observe(child.id());
        let notified = now();
        let notified_cpu = sample_apic_id(sample_cpu);
        let status = child.wait().map_err(|e| e.to_string())?;
        let reaped = now()?;
        let info = observed?;
        if info.si_pid != child.id() as i32 || info.si_code != libc::CLD_EXITED
            || info.si_status != code || status.code() != Some(code)
        {
            return Err(format!("inconsistent child status: {status}"));
        }

        // Read after both waits so the pipe never substitutes for exit observation.
        let mut input = child.stdout.take().ok_or("missing timestamp pipe")?;
        let mut bytes = [0; 8];
        input.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let placement = match (start_cpu, spawned_cpu, notified_cpu) {
            (Some(start), Some(spawned), Some(notified)) => {
                let mut id = [0];
                input.read_exact(&mut id).map_err(|e| e.to_string())?;
                format!(" {start} {spawned} {} {notified}", id[0])
            }
            _ => String::new(),
        };
        let stamp = u64::from_le_bytes(bytes);
        let (spawned, notified) = (spawned?, notified?);
        if !(start <= spawned && spawned <= notified && notified <= reaped)
            || !(start..=notified).contains(&stamp)
        {
            return Err("invalid wait timestamps".into());
        }
        println!("{code} {} {} {} {} {}{placement}",
            (spawned - start) / 1000,
            stamp.saturating_sub(spawned) / 1000,
            (notified - spawned.max(stamp)) / 1000,
            (reaped - notified) / 1000,
            spawned.saturating_sub(stamp) / 1000,
        );
    }
    Ok(())
}

fn record_exit(slots: &[AtomicU64]) -> Result<(), String> {
    let now = p::time::monotonic_nanoseconds().map_err(|e| format!("{e:?}"))?;
    slots[9].store(now + 1, Ordering::Release);
    Ok(())
}

// A pipe would require spawn file actions and select the fork path.
// Keep 0..3 for failures and reject samples spanning a full clock period.
const PERIOD_MS: u64 = 120;
const MS: u64 = 1_000_000;

pub fn exit_clock() -> i32 {
    match p::time::monotonic_nanoseconds() {
        Ok(now) => 4 + ((now / MS) % PERIOD_MS) as i32,
        Err(_) => 2,
    }
}

pub fn direct_wait(mode: &str) -> Result<(), String> {
    let timed = mode != "--wait-reap";
    let peek = mode != "--wait-direct";
    let now = || p::time::monotonic_nanoseconds().map_err(|e| format!("{e:?}"));
    let mut slots = [const { AtomicU64::new(0) }; SLOT_COUNT];
    println!("us spawn child remaining reap overlap");
    for code in [0, 1].into_iter().cycle().take(10) {
        let mut command = if timed {
            let mut probe = Command::new("/system/bin/os-test");
            probe.arg("--exit-clock");
            probe
        } else {
            Command::new(if code == 0 { "/system/bin/true" } else { "/system/bin/false" })
        };

        // Only direct creation records image preparation in the parent.
        slots[7].store(0, Ordering::Relaxed);
        CLOCKS.store(slots.as_mut_ptr(), Ordering::Release);
        let start = now();
        let child = command.spawn();
        let spawned = now();
        CLOCKS.store(std::ptr::null_mut(), Ordering::Release);
        let mut child = child.map_err(|e| e.to_string())?;
        let observed = peek.then(|| (observe(child.id()), now()));
        let status = child.wait().map_err(|e| e.to_string())?;
        let reaped = now()?;
        let (start, spawned) = (start?, spawned?);
        if slots[7].load(Ordering::Acquire) == 0 {
            return Err("expected direct creation".into());
        }
        let exit = status.code().ok_or("abnormal exit")?;
        let end = if let Some((info, timestamp)) = observed {
            let info = info?;
            if info.si_pid != child.id() as i32 || info.si_code != libc::CLD_EXITED
                || info.si_status != exit
            {
                return Err("inconsistent exit observation".into());
            }
            timestamp?
        } else {
            reaped
        };

        if !(start <= spawned && spawned <= end && end <= reaped) {
            return Err("invalid parent timestamps".into());
        }
        let stamp = if timed {
            let base = start / MS;
            if !(4..4 + PERIOD_MS as i32).contains(&exit) || end / MS - base >= PERIOD_MS {
                return Err("invalid or ambiguous exit clock".into());
            }
            let offset = (exit as u64 - 4 + PERIOD_MS - base % PERIOD_MS) % PERIOD_MS;
            let stamp = ((base + offset) * MS).max(start);
            if stamp > end {
                return Err("exit clock outside sample".into());
            }
            stamp
        } else {
            if exit != code {
                return Err(format!("unexpected exit: {status}"));
            }
            spawned
        };
        println!("{code} {} {} {} {} {}",
            (spawned - start) / 1000,
            stamp.saturating_sub(spawned) / 1000,
            (end - spawned.max(stamp)) / 1000,
            (reaped - end) / 1000,
            spawned.saturating_sub(stamp) / 1000,
        );
    }
    Ok(())
}
