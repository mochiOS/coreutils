//! Single-threaded process timing. The child records its own milestones
//! before exec replaces the inherited mapping. No I/O on the measured path.
use mochi_user_platform as p;
use std::process::Command;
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
    if detail {
        println!("us clone writer attrs prep rpc publish actions rest wait");
    } else {
        println!("us clone setup open image hash auth fds exec wait");
    }
    for _ in 0..5 {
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
            let status = child.and_then(|mut c| c.wait()).map_err(|e| e.to_string())?;
            record_exit(slots)?;
            if status.code() != Some(code) {
                return Err(format!("{path}: {status}"));
            }
            let mut times: Vec<_> = slots.iter().map(|s| s.load(Ordering::Acquire)).collect();
            if detail {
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

fn record_exit(slots: &[AtomicU64]) -> Result<(), String> {
    let now = p::time::monotonic_nanoseconds().map_err(|e| format!("{e:?}"))?;
    slots[9].store(now + 1, Ordering::Release);
    Ok(())
}
