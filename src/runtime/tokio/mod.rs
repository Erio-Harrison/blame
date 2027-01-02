//! tokio: the id of the task being polled is in the `CONTEXT` thread-local.
//! Its place comes from the symbol table and the TLS segment, the layout
//! from the tokio version, which panic locations spell out.
//!
//! A binary that also has the `h2` crate in it (an HTTP/2 server such as
//! tonic's) gets probes on tokio's poll and spawn functions (see
//! `bpf/runtime/tokio_tasks.h`): hyper serves every stream in a task of its
//! own, and those tasks touch no socket.

use crate::wire::{
    PROC_F_PARK, PROC_F_SPAWN, PROC_F_TOKIO_BLOCKING, PROC_F_UNIT_PROBES, ProcCfg, RT_TOKIO,
};

use super::{
    Inspected, Probe, ProbeAt,
    elf::{Elf, find},
};
use crate::arch::Arch;

pub(crate) mod kernel;

/// A point in a tokio binary where the kernel side wants a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// A `task::raw::poll` function; probed at entry and at return.
    Poll,
    /// The same, for a task of the blocking pool.
    PollBlocking,
    /// The multi-thread scheduler's `Handle::schedule_task`, where a
    /// woken task is put back on a run queue.
    Wake,
    /// The I/O driver's `Driver::turn`; probed at entry and at return.
    IoTurn,
    /// The time driver's `Handle::process_at_time`, which fires
    /// timers; probed at entry and at return.
    Timers,
    /// The time driver's `Handle::reregister`, which puts a timer on
    /// the wheel (when it is due and its entry the third and fourth
    /// arguments). Only with `--where`.
    TimerSet,
    /// The time driver's `Handle::clear_entry`, which takes a dropped
    /// timer off the wheel (its entry the second argument). Only with
    /// `--where`.
    TimerClear,
    /// `runtime::task::waker::clone_waker`, where a copy of a task's
    /// waker is made for what will wake it. Only with `--where`.
    WakerClone,
    /// `<Arc<Handle> as task::Schedule>::release` (one per scheduler
    /// flavour), where the scheduler lets go of a task that is over, however
    /// it ended (the task the second argument).
    Release,
    /// `scheduler::defer::Defer::defer`, where a task leaves its
    /// waker with the runtime to be run again (`yield_now`, a used-up budget).
    Defer,
    /// `AtomicWaker::register`, where a task says where it is to be
    /// woken for what a channel gets.
    Listen,
    /// `AtomicWaker::wake`, where a task has put something into a
    /// channel, whether or not the listener is then woken.
    HandOver,
    /// `OwnedTasks::bind_inner`, where a spawned task is registered.
    Spawn,
    /// `blocking::pool::Spawner::spawn_task`, where a closure given
    /// to `spawn_blocking` (and so every `tokio::fs` call) becomes a task.
    SpawnBlocking,
    /// Rust h2: `server::Peer::convert_poll_message`, with a request's
    /// decoded headers.
    RsRequest,
    /// Rust h2: `Prioritize::queue_frame`, with every frame a stream sends,
    /// a response's headers and trailers among them.
    RsQueueFrame,
    /// Rust h2: `OpaqueStreamRef::new`, with each stream h2 hands to the
    /// server, right before the server spawns the stream's task.
    RsStreamOut,
    /// Rust h2: `Recv::clear_expired_reset_streams`, where a task polls a
    /// connection.
    RsConnPoll,
    /// Rust h2: the drop of a `RecvStream`, where a task lets go of the
    /// answer on a stream it was given.
    RsStreamDrop,
}

/// The probes for following tasks, if the binary has everything they need:
/// the `h2` crate, the functions every task is polled through, and the
/// function that registers a spawned task (one per scheduler flavour).
fn task_probes(elf: &Elf) -> Vec<Probe> {
    let at = |probe, parts: &[&str]| -> Vec<Probe> {
        elf.functions(parts)
            .into_iter()
            .filter_map(|addr| elf.file_offset(addr))
            .map(|offset| Probe { at: probe, offset })
            .collect()
    };
    // Both manglings spell the path as length-prefixed names. The blocking
    // pool's tasks have poll functions of their own kind of task.
    let poll_fns = |blocking: bool| -> Vec<Probe> {
        elf.functions_where(|name| {
            find(name, b"5tokio").is_some()
                && find(name, b"4task3raw4poll").is_some()
                && find(name, b"12BlockingTask").is_some() == blocking
        })
        .into_iter()
        .filter_map(|addr| elf.file_offset(addr))
        .map(|offset| Probe {
            at: if blocking {
                ProbeAt::Tokio(At::PollBlocking)
            } else {
                ProbeAt::Tokio(At::Poll)
            },
            offset,
        })
        .collect()
    };
    let mut polls = poll_fns(false);
    polls.extend(poll_fns(true));
    let releases = elf
        .functions_where(is_release)
        .into_iter()
        .filter_map(|addr| elf.file_offset(addr))
        .map(|offset| Probe {
            at: ProbeAt::Tokio(At::Release),
            offset,
        });
    let spawns = at(
        ProbeAt::Tokio(At::Spawn),
        &["5tokio", "OwnedTasks", "10bind_inner"],
    );
    if polls.is_empty() || spawns.is_empty() {
        return Vec::new();
    }
    polls.into_iter().chain(spawns).chain(releases).collect()
}

/// What tells why a task waits (`bpf/runtime/tokio_tasks.h`): where each
/// scheduler puts a woken task back on a run queue (the multi-thread one's
/// `Handle::schedule_task`, the current-thread one's `Schedule::schedule`,
/// both with the task the second argument), the I/O driver's turn and the
/// time driver's firing of timers. At least one of the first two and both
/// of the others, or none; and for which runtimes.
///
/// The multi-thread `Schedule::schedule` and `Schedule::yield_now` only jump
/// to `schedule_task`, the task left where it is. A build can inline
/// `schedule_task` into them and leave no function of that name (the shop
/// demo's gateway did once it used `tokio::fs`); then those two are probed
/// instead. Never both: a wake would count twice.
fn wake_probes(elf: &Elf) -> (Vec<Probe>, &'static str) {
    // A function of its own, not generic: in the v0 mangling a plain path
    // (`_RNv`), so neither a closure in it (`_RNC`), an instance of a
    // generic function whose type arguments spell the path (an LTO build
    // has drop glue that does), nor `with_scheduler`'s instance for it.
    // The name is any one of a list of spellings: a method of a trait impl
    // is spelled one way in each mangling (see `impl_method`).
    let one = |at: ProbeAt, spellings: &[Vec<Vec<u8>>]| -> Option<Probe> {
        let found = elf.functions_where(|name| {
            spellings
                .iter()
                .any(|parts| parts.iter().all(|part| find(name, part).is_some()))
                && (name.starts_with(b"_RNv") || !name.starts_with(b"_R"))
                && find(name, b"closure").is_none()
                && find(name, b"drop_in_place").is_none()
        });
        match found.as_slice() {
            [addr] => elf.file_offset(*addr).map(|offset| Probe { at, offset }),
            _ => None,
        }
    };
    let multi: Option<Vec<Probe>> = match one(
        ProbeAt::Tokio(At::Wake),
        &[path(&[
            b"5tokio",
            b"12multi_thread",
            b"6worker",
            b"13schedule_task",
        ])],
    ) {
        Some(probe) => Some(vec![probe]),
        None => [b"8schedule".as_slice(), b"9yield_now"]
            .iter()
            .map(|name| {
                one(
                    ProbeAt::Tokio(At::Wake),
                    &impl_method(
                        b"12multi_thread",
                        &[b"6Handle"],
                        b"multi_thread..handle..Handle",
                        name,
                    ),
                )
            })
            .collect(),
    };
    let current = one(
        ProbeAt::Tokio(At::Wake),
        &impl_method(
            b"14current_thread",
            &[],
            b"current_thread..Handle",
            b"8schedule",
        ),
    );
    let io = one(
        ProbeAt::Tokio(At::IoTurn),
        &[path(&[b"5tokio", b"2io", b"6driver", b"6Driver", b"4turn"])],
    );
    let timers = one(
        ProbeAt::Tokio(At::Timers),
        &[path(&[b"5tokio", b"4time", b"15process_at_time"])],
    );
    let which = match (&multi, &current) {
        (Some(_), Some(_)) => "multi-thread and current-thread runtimes",
        (Some(_), None) => "multi-thread runtimes",
        (None, Some(_)) => "current-thread runtimes",
        (None, None) => return (Vec::new(), ""),
    };
    match (io, timers) {
        (Some(io), Some(timers)) => (
            multi
                .into_iter()
                .flatten()
                .chain([current, Some(io), Some(timers)].into_iter().flatten())
                .collect(),
            which,
        ),
        _ => (Vec::new(), ""),
    }
}

/// Where a copy of a task's waker is made: `runtime::task::waker::clone_waker`,
/// the waker's own function for it (every instance, where a tokio version
/// has it generic over the kind of task).
fn waker_clones(elf: &Elf) -> Vec<Probe> {
    elf.functions(&["5tokio", "4task", "5waker", "11clone_waker"])
        .into_iter()
        .filter_map(|addr| elf.file_offset(addr))
        .map(|offset| Probe {
            at: ProbeAt::Tokio(At::WakerClone),
            offset,
        })
        .collect()
}

/// Where a task leaves its waker with the runtime, to be woken after its
/// poll: `runtime::scheduler::defer::Defer::defer` (tokio 1.29 and later;
/// `bpf/runtime/tokio_tasks.h`).
fn defer_probes(elf: &Elf) -> Vec<Probe> {
    // The method itself: `Defer`, then `defer` (not what drops a `Defer`).
    elf.functions_where(|name| {
        find(name, b"5tokio").is_some()
            && find(name, b"9scheduler").is_some()
            && find(name, b"5Defer5defer").is_some()
    })
    .into_iter()
    .filter_map(|addr| elf.file_offset(addr))
    .map(|offset| Probe {
        at: ProbeAt::Tokio(At::Defer),
        offset,
    })
    .collect()
}

/// Where a task says where it listens and where another hands it something:
/// `AtomicWaker::register` (`register_by_ref` in tokio) and `AtomicWaker::wake`
/// of tokio's `sync::task::atomic_waker`, and of the `atomic-waker` and
/// `futures-core` crates, which channels are built on. A channel's address
/// ties the two (`bpf/runtime/tokio_tasks.h`); both of a crate or neither: a
/// build can inline one of them (tokio's `wake`, into its channels), and the
/// other crate's would then stand in for it, seeing none of its channels'
/// hand-overs while its listeners pile up.
fn listener_probes(elf: &Elf) -> Vec<Probe> {
    let mut probes = Vec::new();
    for register in [&b"15register_by_ref"[..], b"8register"] {
        let crates = std::cell::RefCell::new(std::collections::BTreeSet::new());
        elf.functions_where(|name| {
            if let Some(krate) = atomic_waker_crate(name, register) {
                crates.borrow_mut().insert(krate.to_vec());
            }
            false
        });
        for krate in crates.into_inner() {
            let of = |method: &[u8]| -> Vec<u64> {
                elf.functions_where(|name| atomic_waker_crate(name, method) == Some(&krate[..]))
                    .into_iter()
                    .filter_map(|addr| elf.file_offset(addr))
                    .collect()
            };
            let (listens, hands) = (of(register), of(b"4wake"));
            if listens.is_empty() || hands.is_empty() {
                continue;
            }
            for (at, offsets) in [
                (ProbeAt::Tokio(At::Listen), listens),
                (ProbeAt::Tokio(At::HandOver), hands),
            ] {
                for offset in offsets {
                    if !probes.iter().any(|p: &Probe| p.offset == offset) {
                        probes.push(Probe { at, offset });
                    }
                }
            }
        }
    }
    probes
}

/// The crate of `name` if it is the method `method` (length-prefixed) of an
/// `AtomicWaker` itself, in either mangling: not a closure in it nor an
/// instance of a generic function under it (`do_register::<&Waker>`). The
/// crate as its symbols spell it: with the disambiguator in v0, which tells
/// two versions of one crate apart.
fn atomic_waker_crate<'a>(name: &'a [u8], method: &[u8]) -> Option<&'a [u8]> {
    let name = without_llvm_suffix(name);
    let tail = [&b"11AtomicWaker"[..], method].concat();
    // Where the crate begins and where its name does.
    let (path, start, root) = if name.starts_with(b"_ZN") {
        // `17h`, the hash, `E`.
        let hashed = name.get(..name.len().checked_sub(17)?)?;
        if !legacy_exact(name, hashed) || !hashed.ends_with(b"17h") {
            return None;
        }
        (&hashed[..hashed.len() - 3], 3, 3)
    } else if name.starts_with(b"_RNv") {
        // The crate root: `C`, its disambiguator (`s..._`), its name.
        let at = find(name, b"Cs")?;
        (
            name,
            at,
            at + 1 + name[at..].iter().position(|&b| b == b'_')?,
        )
    } else {
        return None;
    };
    if !path.ends_with(&tail) || find(path, b"12atomic_waker").is_none() {
        return None;
    }
    let digits = name[root..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let len: usize = std::str::from_utf8(&name[root..root + digits])
        .ok()?
        .parse()
        .ok()?;
    name.get(start..root + digits + len)
}

/// Where the time driver says when a task's timer is due and when it is no
/// longer the task's (`bpf/runtime/tokio_tasks.h`): `Handle::reregister` and
/// `Handle::clear_entry`, in `runtime::time` (tokio 1.22 and later; before
/// that the module is `time::driver` and `reregister` has other arguments).
/// Both or neither: a build can inline either (fat LTO does), and one says
/// nothing alone.
fn timer_probes(elf: &Elf) -> Vec<Probe> {
    let one = |at: ProbeAt, parts: &[&[u8]]| -> Option<Probe> {
        let found = elf.functions_where(|name| {
            parts.iter().all(|part| find(name, part).is_some())
                && (name.starts_with(b"_RNv") || !name.starts_with(b"_R"))
                && find(name, b"closure").is_none()
                && find(name, b"drop_in_place").is_none()
        });
        match found.as_slice() {
            [addr] => elf.file_offset(*addr).map(|offset| Probe { at, offset }),
            _ => None,
        }
    };
    let set = one(
        ProbeAt::Tokio(At::TimerSet),
        &[
            b"5tokio",
            b"7runtime",
            b"4time",
            b"6Handle",
            b"10reregister",
        ],
    );
    let clear = one(
        ProbeAt::Tokio(At::TimerClear),
        &[
            b"5tokio",
            b"7runtime",
            b"4time",
            b"6Handle",
            b"11clear_entry",
        ],
    );
    match (set, clear) {
        (Some(set), Some(clear)) => vec![set, clear],
        _ => Vec::new(),
    }
}

/// A name spelled the same in both manglings: length-prefixed parts.
fn path(parts: &[&[u8]]) -> Vec<Vec<u8>> {
    parts.iter().map(|part| part.to_vec()).collect()
}

/// How a method of tokio's `impl task::Schedule for Arc<Handle>` in the
/// scheduler module `module` is spelled, in each mangling.
///
/// v0 names the impl's self type and the trait as paths, each part
/// length-prefixed (`6Handle`, `8Schedule`; `self_v0` the parts of the self
/// type past the module). The legacy mangling spells the whole impl as one
/// part, `<impl tokio::runtime::task::Schedule for alloc::sync::Arc<...>>`
/// with its punctuation escaped, so neither has a prefix there; the
/// self type is `self_legacy` inside it, closed by the two `>`. In both the
/// method keeps its prefix (`8schedule`).
fn impl_method<'a>(
    module: &'a [u8],
    self_v0: &[&'a [u8]],
    self_legacy: &'a [u8],
    method: &'a [u8],
) -> [Vec<Vec<u8>>; 2] {
    let mut v0: Vec<Vec<u8>> = vec![b"5tokio".to_vec(), module.to_vec()];
    v0.extend(self_v0.iter().map(|part| part.to_vec()));
    v0.extend([b"8Schedule".to_vec(), method.to_vec()]);
    let mut legacy_self = self_legacy.to_vec();
    legacy_self.extend_from_slice(b"$GT$$GT$");
    let legacy = vec![
        b"5tokio".to_vec(),
        module.to_vec(),
        b"$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$".to_vec(),
        legacy_self,
        method.to_vec(),
    ];
    [v0, legacy]
}

/// Where closures given to `spawn_blocking` become tasks:
/// `blocking::pool::Spawner::spawn_task`, the new task's header its second
/// argument (seen in the code of 1.54 at every call: the pointer `Cell::new`
/// returned). Not the generic `ShardedImpl::spawn_task` it calls, whose
/// mangled name spells the same path in its type arguments.
fn blocking_spawns(elf: &Elf) -> Vec<Probe> {
    elf.functions_where(|name| {
        [
            &b"5tokio"[..],
            b"8blocking",
            b"4pool",
            b"7Spawner",
            b"10spawn_task",
        ]
        .iter()
        .all(|part| find(name, part).is_some())
            && find(name, b"ShardedImpl").is_none()
    })
    .into_iter()
    .filter_map(|addr| elf.file_offset(addr))
    .map(|offset| Probe {
        at: ProbeAt::Tokio(At::SpawnBlocking),
        offset,
    })
    .collect()
}

/// Whether the multi-thread scheduler's `OwnedTasks::bind_inner` is a
/// function of its own in the binary, where the spawn probe can be.
fn multi_thread_spawns(elf: &Elf) -> bool {
    !elf.functions_where(|name| {
        [
            &b"5tokio"[..],
            b"OwnedTasks",
            b"10bind_inner",
            b"12multi_thread",
        ]
        .iter()
        .all(|part| find(name, part).is_some())
    })
    .is_empty()
}

/// The `rustc` that built the binary, from the comment section a build
/// leaves unless it is stripped: `rustc version 1.97.1 (...)` -> (97, "1.97.1").
fn rustc_version(image: &[u8]) -> Option<(u32, String)> {
    const NEEDLE: &[u8] = b"rustc version 1.";
    let at = find(image, NEEDLE)? + NEEDLE.len();
    let rest = &image[at..image.len().min(at + 16)];
    let end = rest
        .iter()
        .position(|b| !(b.is_ascii_digit() || *b == b'.'))
        .unwrap_or(rest.len());
    let text = String::from_utf8_lossy(&rest[..end]).into_owned();
    let minor = text.split('.').next()?.parse().ok()?;
    Some((minor, format!("1.{text}")))
}

/// Where `http::HeaderMap` keeps the pointer and the length of its entries,
/// for a `rustc` minor version: (pointer, length). Read from the debug
/// information of the type as built by 1.78, 1.80, 1.84, 1.97 and a 1.101
/// nightly (the same in all of them), and run on the last two; 1.75 and
/// earlier differ; 1.76 and 1.77 were not looked at.
fn header_map_entries(minor: u32) -> Option<(u16, u16)> {
    (minor >= RUSTC_MIN_MINOR).then_some((32, 40))
}

/// The oldest rustc whose `http::HeaderMap` layout is known (above).
const RUSTC_MIN_MINOR: u32 = 78;

/// A symbol's name without the `.llvm.<digits>` an LTO build may give a
/// function it made local.
fn without_llvm_suffix(name: &[u8]) -> &[u8] {
    match find(name, b".llvm.") {
        Some(at) if name[at + 6..].iter().all(u8::is_ascii_digit) => &name[..at],
        _ => name,
    }
}

/// Where the scheduler lets go of a task that is over: tokio's own impls of
/// `task::Schedule::release` (each scheduler's, the blocking pool's), in
/// either mangling. The legacy one spells the impl as one part, in one of
/// two ways: `<impl tokio::runtime::task::Schedule for alloc::sync::Arc<..>>`
/// when the self type is not a path of tokio's (see `impl_method`), and
/// `<tokio::..::BlockingSchedule as tokio::runtime::task::Schedule>` when it
/// is. The trait is private to tokio, so either names one of these impls;
/// the method closes the name.
fn is_release(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    let tail = b"$GT$7release17h";
    let legacy = name.starts_with(b"_ZN")
        && (find(
            name,
            b"$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$",
        )
        .is_some()
            || find(name, b"$u20$as$u20$tokio..runtime..task..Schedule$GT$").is_some())
        && name.len() > 17 + tail.len()
        && name[name.len() - 17 - tail.len()..].starts_with(tail)
        && legacy_exact(name, &name[..name.len() - 17]);
    legacy || (find(name, b"5tokio").is_some() && find(name, b"4task8Schedule7release").is_some())
}

/// A legacy-mangled name that is `prefix`, a hash and nothing after:
/// not a closure, drop glue or a static under the function's path.
fn legacy_exact(name: &[u8], prefix: &[u8]) -> bool {
    name.starts_with(prefix)
        && name.len() == prefix.len() + 17
        && name[prefix.len()..name.len() - 1]
            .iter()
            .all(u8::is_ascii_hexdigit)
        && name.ends_with(b"E")
}

/// h2's `<server::Peer as Peer>::convert_poll_message`, given each request's
/// decoded headers (one function; not the client's, not `Dyn`'s, not its
/// closures), in either mangling.
fn is_request(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    let legacy =
        b"$LT$h2..server..Peer$u20$as$u20$h2..proto..peer..Peer$GT$20convert_poll_message17h";
    (name.starts_with(b"_RNvX")
        && name.ends_with(b"4Peer20convert_poll_message")
        && find(name, b"2h26serverNtB").is_some())
        || find(name, legacy).is_some_and(|at| legacy_exact(name, &name[..at + legacy.len()]))
}

/// h2's `Prioritize::queue_frame` (generic: one instance per body type),
/// through which every frame a stream sends goes, in either mangling.
fn is_queue_frame(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    (name.starts_with(b"_RINvM")
        && find(name, b"2h25proto7streams10prioritizeNtB").is_some()
        && find(name, b"10Prioritize11queue_frame").is_some())
        || legacy_exact(
            name,
            b"_ZN2h25proto7streams10prioritize10Prioritize11queue_frame17h",
        )
}

/// h2's `OpaqueStreamRef::new`, which makes the reference to each stream h2
/// hands out, in either mangling.
fn is_stream_out(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    (name.starts_with(b"_RNvM")
        && find(name, b"2h25proto7streams7streamsNtB").is_some()
        && name.ends_with(b"15OpaqueStreamRef3new"))
        || legacy_exact(
            name,
            b"_ZN2h25proto7streams7streams15OpaqueStreamRef3new17h",
        )
}

/// The drop of h2's `RecvStream`, in either mangling.
fn is_stream_drop(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    (name.starts_with(b"_RNvX")
        && find(name, b"2h25shareNtB").is_some()
        && find(name, b"_10RecvStreamNt").is_some()
        && name.ends_with(b"4core3ops4drop4Drop4drop"))
        || legacy_exact(
            name,
            b"_ZN63_$LT$h2..share..RecvStream$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",
        )
}

/// h2's `OpaqueStreamRef::clear_recv_buffer`, which that drop alone calls,
/// in either mangling.
fn is_stream_clear(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    (name.starts_with(b"_RNvM")
        && find(name, b"2h25proto7streams7streamsNtB").is_some()
        && name.ends_with(b"15OpaqueStreamRef17clear_recv_buffer"))
        || legacy_exact(
            name,
            b"_ZN2h25proto7streams7streams15OpaqueStreamRef17clear_recv_buffer17h",
        )
}

/// h2's `Recv::clear_expired_reset_streams`, which every poll of a
/// connection begins with, in either mangling.
fn is_conn_poll(name: &[u8]) -> bool {
    let name = without_llvm_suffix(name);
    (name.starts_with(b"_RNvM")
        && find(name, b"2h25proto7streams4recvNtB").is_some()
        && name.ends_with(b"4Recv27clear_expired_reset_streams"))
        || legacy_exact(
            name,
            b"_ZN2h25proto7streams4recv4Recv27clear_expired_reset_streams17h",
        )
}

/// The probes that say whose call a stream of h2's client is: where a task
/// polls a connection and where a task lets an answer go (the drop itself,
/// or where a build has it inside its callers, the one function it calls);
/// none unless the build has both.
fn call_probes(elf: &Elf) -> Vec<Probe> {
    let at = |probe, found: Vec<u64>| -> Vec<Probe> {
        found
            .into_iter()
            .filter_map(|addr| elf.file_offset(addr))
            .map(|offset| Probe { at: probe, offset })
            .collect()
    };
    let poll = at(
        ProbeAt::Tokio(At::RsConnPoll),
        elf.functions_where(is_conn_poll),
    );
    let mut drop = at(
        ProbeAt::Tokio(At::RsStreamDrop),
        elf.functions_where(is_stream_drop),
    );
    if drop.is_empty() {
        drop = at(
            ProbeAt::Tokio(At::RsStreamDrop),
            elf.functions_where(is_stream_clear),
        );
    }
    if poll.is_empty() || drop.is_empty() {
        return Vec::new();
    }
    poll.into_iter().chain(drop).collect()
}

/// The probe that says which stream the task a connection spawns next is
/// for; none if the build has no such function.
fn stream_out_probes(elf: &Elf) -> Vec<Probe> {
    elf.functions_where(is_stream_out)
        .into_iter()
        .filter_map(|addr| elf.file_offset(addr))
        .map(|offset| Probe {
            at: ProbeAt::Tokio(At::RsStreamOut),
            offset,
        })
        .collect()
}

/// The probes that read decoded headers, and where the entries are in a
/// header map; the note says what was done and why not.
fn header_probes(elf: &Elf) -> (Vec<Probe>, Option<(u16, u16)>, String) {
    let Some((minor, rustc)) = rustc_version(elf.image) else {
        return (
            Vec::new(),
            None,
            "headers of older connections not read: rustc version not found".to_string(),
        );
    };
    let Some(entries) = header_map_entries(minor) else {
        return (
            Vec::new(),
            None,
            format!("headers of older connections not read: rustc {rustc} not supported"),
        );
    };
    let at = |probe, found: Vec<u64>| -> Vec<Probe> {
        found
            .into_iter()
            .filter_map(|addr| elf.file_offset(addr))
            .map(|offset| Probe { at: probe, offset })
            .collect()
    };
    let request = at(
        ProbeAt::Tokio(At::RsRequest),
        elf.functions_where(is_request),
    );
    let queue = at(
        ProbeAt::Tokio(At::RsQueueFrame),
        elf.functions_where(is_queue_frame),
    );
    if request.is_empty() || queue.is_empty() {
        return (
            Vec::new(),
            None,
            format!(
                "headers of older connections not read: h2 functions not found (rustc {rustc})"
            ),
        );
    }
    (
        request.into_iter().chain(queue).collect(),
        Some(entries),
        format!(
            "headers of older connections read in the process where what is read there holds together (rustc {rustc}; h2_process_unread counts what did not)"
        ),
    )
}

/// The oldest tokio whose current-task id is a plain integer at the offset
/// used here; older layouts differ and have not been wired up.
const TOKIO_MIN_MINOR: u32 = 48;
/// The newest tokio the offset was checked on.
const TOKIO_MAX_MINOR: u32 = 54;
/// `Context.current_task_id` within the `CONTEXT` thread-local.
const TOKIO_CURRENT_TASK_ID: u64 = 0x30;

/// `tokio-1.52.1/src/` in a panic location -> (52, "1.52.1").
fn tokio_version(image: &[u8]) -> Option<(u32, String)> {
    const NEEDLE: &[u8] = b"/tokio-1.";
    let mut from = 0;
    while let Some(at) = find(&image[from..], NEEDLE) {
        let start = from + at + NEEDLE.len();
        let rest = &image[start..image.len().min(start + 16)];
        let end = rest
            .iter()
            .position(|b| !(b.is_ascii_digit() || *b == b'.'))
            .unwrap_or(rest.len());
        if rest[end..].starts_with(b"/src/") {
            let text = String::from_utf8_lossy(&rest[..end]).into_owned();
            let minor = text.split('.').next()?.parse().ok()?;
            return Some((minor, format!("1.{text}")));
        }
        from = start;
    }
    None
}

/// `None`: no sign of tokio in the binary.
pub(super) fn inspect(elf: &Elf) -> Option<Inspected> {
    // Both manglings spell the path as length-prefixed names.
    let context = elf.tls_symbol("5tokio7runtime7context7CONTEXT");
    let version = tokio_version(elf.image);
    let (minor, version) = match (context, version) {
        (None, None) => return None,
        (None, Some((_, version))) => {
            return Some(Inspected::threads(Some(format!(
                "tokio {version} without symbols: not supported, thread-level"
            ))));
        }
        (Some(_), None) => {
            return Some(Inspected::unsupported(
                "tokio of unknown version: not supported, thread-level".to_string(),
                "the tokio version could not be read: requests are attributed by thread, not by task"
                    .to_string(),
            ));
        }
        (Some(_), Some(version)) => version,
    };
    if !(TOKIO_MIN_MINOR..=TOKIO_MAX_MINOR).contains(&minor) {
        return Some(Inspected::unsupported(
            format!("tokio {version}: not supported, thread-level"),
            format!(
                "tokio {version} is not one of the versions blame knows (1.{TOKIO_MIN_MINOR} to 1.{TOKIO_MAX_MINOR}): requests are attributed by thread, not by task"
            ),
        ));
    }
    let offset = elf.tls.as_ref().and_then(|tls| {
        Arch::of(elf)?.tls_from_thread_pointer(tls, context? + TOKIO_CURRENT_TASK_ID)
    });
    Some(match offset {
        Some(tokio_task_id) => {
            let cfg = ProcCfg {
                runtime: RT_TOKIO,
                tokio_task_id,
                ..ProcCfg::default()
            };
            let plain = format!("tokio {version}: task-level");
            // The probes on task polls say which task a thread runs at every
            // switch. Without them it is read at kernel events only, and a
            // task that waits and is polled again on the same thread before
            // the next event gets the CPU of the tasks polled in between
            // (only 40% of handlers' CPU right, measured). The spawn probe
            // finds HTTP/2 handlers and spawned tasks.
            let h2 = find(elf.image, b"/h2-0.").is_some();
            let mut probes = task_probes(elf);
            let mut headers_note = String::new();
            let mut unsupported = Vec::new();
            let mut cfg_with_headers = cfg;
            let mut handlers = false;
            let mut client_note = "";
            if h2 && !probes.is_empty() {
                let stream_out = stream_out_probes(elf);
                handlers = !stream_out.is_empty();
                probes.extend(stream_out);
                if !handlers {
                    unsupported.push(
                        "h2's function that hands a stream to the server is not in this build (inlined, or no symbols): HTTP/2 calls of this process have no handler and no time"
                            .to_string(),
                    );
                }
                let (header, entries, note) = header_probes(elf);
                if handlers {
                    let calls = call_probes(elf);
                    client_note = if calls.is_empty() {
                        "; HTTP/2 client streams not followed (h2's functions that poll a connection and let go of an answer are not both in this build)"
                    } else {
                        "; HTTP/2 client streams followed"
                    };
                    probes.extend(calls);
                }
                probes.extend(header);
                if let Some((ptr, len)) = entries {
                    cfg_with_headers.rs_entries_ptr = ptr;
                    cfg_with_headers.rs_entries_len = len;
                }
                headers_note = format!("; {note}");
                if let Some((minor, rustc)) = rustc_version(elf.image)
                    && header_map_entries(minor).is_none()
                {
                    unsupported.push(format!(
                        "rustc {rustc} is older than the versions blame knows (1.{RUSTC_MIN_MINOR} and later): names and trace ids of HTTP/2 calls on connections opened before blame attached are not read"
                    ));
                }
            }
            if probes.is_empty() {
                let not_spawned = "; task functions not found: task switches are inferred (CPU can go to the wrong task), spawned tasks not followed";
                Inspected {
                    cfg,
                    note: Some(format!("{plain}{not_spawned}")),
                    probes,
                    fallback: None,
                    spawn_skip: Vec::new(),
                    go_wait_kinds: Vec::new(),
                    go_park_base: 0,
                    go_sema_callers: Vec::new(),
                    http2_handlers: false,
                    unsupported,
                }
            } else {
                let blocking = blocking_spawns(elf);
                // The legacy mangling leaves a poll function's type
                // arguments out, so the blocking pool's are not told apart
                // by name: its tasks are then told by being seen spawned.
                let blocking_by_spawn = !blocking.is_empty()
                    && !probes
                        .iter()
                        .any(|p| p.at == ProbeAt::Tokio(At::PollBlocking));
                let blocking_note = if blocking.is_empty() {
                    " (not spawn_blocking: where it spawns was not found)"
                } else {
                    " (spawn_blocking too)"
                };
                probes.extend(blocking);
                let (wakes, which) = wake_probes(elf);
                let (park_flag, park_note) = if wakes.is_empty() {
                    (
                        0,
                        "; why tasks wait not followed: the schedulers' or the drivers' functions not found"
                            .to_string(),
                    )
                } else {
                    (
                        PROC_F_PARK
                            | if blocking_by_spawn {
                                PROC_F_TOKIO_BLOCKING
                            } else {
                                0
                            },
                        format!("; why tasks wait followed (by what woke them, on {which})"),
                    )
                };
                // Where a task waits (`--where`): only where why it waits is
                // followed, whose time it is the place of.
                if park_flag != 0 {
                    probes.extend(listener_probes(elf));
                    probes.extend(defer_probes(elf));
                    probes.extend(waker_clones(elf));
                    probes.extend(timer_probes(elf));
                }
                probes.extend(wakes);
                let spawn_note = if multi_thread_spawns(elf) {
                    format!("; spawned tasks followed{blocking_note}")
                } else {
                    // No bind_inner of the multi-thread scheduler's own: an
                    // optimised build may have merged it with the
                    // current-thread one, whose probe then sees both (the
                    // LTO builds of tokio_truth and Qdrant: every task id
                    // given out was a spawn seen), or inlined it into its
                    // callers, whose spawns are then not seen. Which, the
                    // binary does not say.
                    format!(
                        "; spawned tasks followed{blocking_note} (the multi-thread runtime's spawn has no function of its own in this build: if it was merged with the current-thread one its spawns are seen, if inlined they are not)"
                    )
                };
                let h2_note = if handlers {
                    format!("; HTTP/2 handlers followed{client_note}{headers_note}")
                } else if h2 {
                    format!("; HTTP/2 handlers not followed{headers_note}")
                } else {
                    String::new()
                };
                let lost = if h2 {
                    "HTTP/2 handlers and spawned tasks not followed, task switches inferred"
                } else {
                    "spawned tasks not followed, task switches inferred"
                };
                Inspected {
                    cfg: ProcCfg {
                        flags: PROC_F_UNIT_PROBES | PROC_F_SPAWN | park_flag,
                        ..cfg_with_headers
                    },
                    note: Some(format!("{plain}{h2_note}{spawn_note}{park_note}")),
                    probes,
                    fallback: Some((
                        cfg,
                        format!("{plain}; probes could not be attached, {lost}"),
                    )),
                    spawn_skip: Vec::new(),
                    go_wait_kinds: Vec::new(),
                    go_park_base: 0,
                    go_sema_callers: Vec::new(),
                    http2_handlers: handlers,
                    unsupported,
                }
            }
        }
        None => Inspected::threads(Some(format!(
            "tokio {version}: thread-locals not found, thread-level"
        ))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `name` is one of the spellings, as `wake_probes` matches.
    fn spelled(name: &[u8], spellings: &[Vec<Vec<u8>>]) -> bool {
        spellings
            .iter()
            .any(|parts| parts.iter().all(|part| find(name, part).is_some()))
    }

    // tokio 1.54.1 built by rustc 1.93 (x86_64), with its default (legacy)
    // mangling and with `-C symbol-mangling-version=v0`.
    const MULTI_SCHEDULE: [&[u8]; 2] = [
        b"_ZN5tokio7runtime9scheduler12multi_thread6handle140_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..multi_thread..handle..Handle$GT$$GT$8schedule17h3200935486d1d146E",
        b"_RNvXs_NtNtNtNtCshh3s9bXguEK_5tokio7runtime9scheduler12multi_thread6handleINtNtCshQKOepsJxml_5alloc4sync3ArcNtB4_6HandleENtNtBa_4task8Schedule8schedule",
    ];
    const MULTI_YIELD: [&[u8]; 2] = [
        b"_ZN5tokio7runtime9scheduler12multi_thread6handle140_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..multi_thread..handle..Handle$GT$$GT$9yield_now17h5ee4e3c4aed3bafbE",
        b"_RNvXs_NtNtNtNtCshh3s9bXguEK_5tokio7runtime9scheduler12multi_thread6handleINtNtCshQKOepsJxml_5alloc4sync3ArcNtB4_6HandleENtNtBa_4task8Schedule9yield_now",
    ];
    const CURRENT_SCHEDULE: [&[u8]; 2] = [
        b"_ZN5tokio7runtime9scheduler14current_thread134_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..current_thread..Handle$GT$$GT$8schedule17h245274b7979a3647E",
        b"_RNvXs5_NtNtNtCshh3s9bXguEK_5tokio7runtime9scheduler14current_threadINtNtCshQKOepsJxml_5alloc4sync3ArcNtB5_6HandleENtNtB9_4task8Schedule8schedule",
    ];

    #[test]
    fn schedule_impls_are_found_in_either_mangling() {
        let multi = |method| {
            impl_method(
                b"12multi_thread",
                &[b"6Handle"],
                b"multi_thread..handle..Handle",
                method,
            )
        };
        let current = impl_method(
            b"14current_thread",
            &[],
            b"current_thread..Handle",
            b"8schedule",
        );
        for name in MULTI_SCHEDULE {
            assert!(spelled(name, &multi(b"8schedule")));
            assert!(!spelled(name, &multi(b"9yield_now")));
            assert!(!spelled(name, &current));
        }
        for name in MULTI_YIELD {
            assert!(spelled(name, &multi(b"9yield_now")));
            assert!(!spelled(name, &multi(b"8schedule")));
        }
        for name in CURRENT_SCHEDULE {
            assert!(spelled(name, &current));
            assert!(!spelled(name, &multi(b"8schedule")));
        }
    }

    #[test]
    fn an_atomic_waker_s_methods_are_paired_within_their_crate() {
        let tokio = b"_RNvMs0_NtNtNtCs6i0L8eOqzfs_5tokio4sync4task12atomic_wakerNtB5_11AtomicWaker";
        let v0 = |method: &[u8]| [&tokio[..], method].concat();
        assert_eq!(
            atomic_waker_crate(&v0(b"15register_by_ref"), b"15register_by_ref"),
            Some(&b"Cs6i0L8eOqzfs_5tokio"[..])
        );
        assert_eq!(
            atomic_waker_crate(&v0(b"4wake"), b"4wake"),
            Some(&b"Cs6i0L8eOqzfs_5tokio"[..])
        );
        // Another crate's wake is not tokio's (a build where tokio's was
        // inlined had it stand in).
        assert_eq!(
            atomic_waker_crate(
                b"_RNvMCs2xJwxBHTUXa_12atomic_wakerNtB2_11AtomicWaker4wake",
                b"4wake"
            ),
            Some(&b"Cs2xJwxBHTUXa_12atomic_waker"[..])
        );
        assert_eq!(
            atomic_waker_crate(
                b"_RNvMNtNtNtCsgEKn4Sdis3n_12futures_core4task10___internal12atomic_wakerNtB2_11AtomicWaker4wake",
                b"4wake"
            ),
            Some(&b"CsgEKn4Sdis3n_12futures_core"[..])
        );
        assert_eq!(
            atomic_waker_crate(
                b"_ZN5tokio4sync4task12atomic_waker11AtomicWaker15register_by_ref17h941a8039c2757b18E",
                b"15register_by_ref"
            ),
            Some(&b"5tokio"[..])
        );
        // Not the method itself: another one, a closure in it, an instance
        // of a generic function under it whose name has `4wake` in it (a
        // debug build has two dozen of those, and they were taken for wake).
        assert_eq!(atomic_waker_crate(&v0(b"4wake"), b"8register"), None);
        assert_eq!(
            atomic_waker_crate(
                b"_RNCNvMs0_NtNtNtCs6i0L8eOqzfs_5tokio4sync4task12atomic_wakerNtB7_11AtomicWaker4wake0B9_",
                b"4wake"
            ),
            None
        );
        assert_eq!(
            atomic_waker_crate(
                b"_RINvMs0_NtNtNtCs9oebhkTNvyK_5tokio4sync4task12atomic_wakerNtB6_11AtomicWaker11do_registerRNtNtNtCs8uuN1nrGffB_4core4task4wake5WakerEBc_",
                b"4wake"
            ),
            None
        );
        assert_eq!(
            atomic_waker_crate(
                b"_RNCINvMs0_NtNtNtCs9oebhkTNvyK_5tokio4sync4task12atomic_wakerNtB8_11AtomicWaker11do_registerRNtNtNtCs8uuN1nrGffB_4core4task4wake5WakerE0Be_",
                b"4wake"
            ),
            None
        );
        assert_eq!(
            atomic_waker_crate(
                b"_ZN5tokio4sync4task12atomic_waker11AtomicWaker4wake28_$u7b$$u7b$closure$u7d$$u7d$17h5a32033538c875b7E",
                b"4wake"
            ),
            None
        );
    }

    #[test]
    fn release_impls_are_found_in_either_mangling() {
        // tokio 1.54.1 by rustc 1.93 with the legacy mangling, and by 1.97
        // with v0 (its default).
        let releases: [&[u8]; 4] = [
            b"_ZN5tokio7runtime9scheduler12multi_thread6handle140_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..multi_thread..handle..Handle$GT$$GT$7release17hdef6c183be2bf75bE",
            b"_ZN5tokio7runtime9scheduler14current_thread134_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..current_thread..Handle$GT$$GT$7release17hbf7ba007334ca95fE",
            // The blocking pool's as that build spells its `schedule`.
            b"_ZN103_$LT$tokio..runtime..blocking..schedule..BlockingSchedule$u20$as$u20$tokio..runtime..task..Schedule$GT$7release17h765f54c0f446403dE",
            b"_RNvXs_NtNtNtNtCshh3s9bXguEK_5tokio7runtime9scheduler12multi_thread6handleINtNtCshQKOepsJxml_5alloc4sync3ArcNtB4_6HandleENtNtBa_4task8Schedule7release",
        ];
        for name in releases {
            assert!(is_release(name));
        }
        // The same impls' other methods, and a closure inside release.
        for name in MULTI_SCHEDULE.iter().chain(&CURRENT_SCHEDULE) {
            assert!(!is_release(name));
        }
        assert!(!is_release(
            b"_ZN103_$LT$tokio..runtime..blocking..schedule..BlockingSchedule$u20$as$u20$tokio..runtime..task..Schedule$GT$8schedule17h765f54c0f446403dE"
        ));
        assert!(!is_release(
            b"_ZN5tokio7runtime9scheduler14current_thread134_$LT$impl$u20$tokio..runtime..task..Schedule$u20$for$u20$alloc..sync..Arc$LT$tokio..runtime..scheduler..current_thread..Handle$GT$$GT$7release28_$u7b$$u7b$closure$u7d$$u7d$17hbf7ba007334ca95fE"
        ));
    }

    #[test]
    fn rustc_version_comes_from_the_comment_section() {
        let image = b"GCC: (Ubuntu 13.3.0)\0rustc version 1.97.1 (8bab26f4f 2026-07-14)\0";
        assert_eq!(rustc_version(image), Some((97, "1.97.1".to_string())));
        let nightly = b"rustc version 1.101.0-nightly (92b5b8c87 2026-10-29)";
        assert_eq!(rustc_version(nightly), Some((101, "1.101.0".to_string())));
        assert_eq!(rustc_version(b"no compiler here"), None);
    }

    #[test]
    fn the_header_map_is_known_from_rustc_1_78() {
        assert_eq!(header_map_entries(97), Some((32, 40)));
        assert_eq!(header_map_entries(78), Some((32, 40)));
        assert_eq!(header_map_entries(77), None);
        assert_eq!(header_map_entries(75), None);
    }

    #[test]
    fn h2_functions_are_told_from_their_closures_and_glue() {
        let request = b"_RNvXsc_NtCsdM6mQcSP6jh_2h26serverNtB5_4PeerNtNtNtB7_5proto4peer4Peer20convert_poll_message";
        assert!(is_request(request));
        // Made local by LTO.
        assert!(is_request(
            b"_RNvXsc_NtCsdM6mQcSP6jh_2h26serverNtB5_4PeerNtNtNtB7_5proto4peer4Peer20convert_poll_message.llvm.512521666128096454"
        ));
        // The client's, `Dyn`'s, and a closure in it.
        assert!(!is_request(
            b"_RNvXse_NtCsdM6mQcSP6jh_2h26clientNtB5_4PeerNtNtNtB7_5proto4peer4Peer20convert_poll_message"
        ));
        assert!(!is_request(
            b"_RNvMNtNtCs59ZrB36NNY5_2h25proto4peerNtB2_3Dyn20convert_poll_message"
        ));
        assert!(!is_request(
            b"_RNCNvXsc_NtCsdM6mQcSP6jh_2h26serverNtB7_4PeerNtNtNtB9_5proto4peer4Peer20convert_poll_messages0_0B9_"
        ));
        let queue = b"_RINvMNtNtNtCsdM6mQcSP6jh_2h25proto7streams10prioritizeNtB3_10Prioritize11queue_frameINtNtNtCs6XXGbUYLpGa_5hyper5proto2h27SendBufNtNtCsdA98wz12ABL_5bytes5bytes5BytesEECs5NKRXVsIRGr_6qdrant";
        assert!(is_queue_frame(queue));
        // tracing's static for the function's events: data, under its path.
        assert!(!is_queue_frame(
            b"_RNvNvMNtNtNtCs3qDEvan1Rmb_2h25proto7streams10prioritizeNtB4_10Prioritize11queue_frame10___CALLSITE"
        ));
        // The older mangling: the name, a hash, and nothing after.
        assert!(is_request(
            b"_ZN85_$LT$h2..server..Peer$u20$as$u20$h2..proto..peer..Peer$GT$20convert_poll_message17h20938fa9c4ebce10E"
        ));
        assert!(!is_request(
            b"_ZN85_$LT$h2..client..Peer$u20$as$u20$h2..proto..peer..Peer$GT$20convert_poll_message17h20938fa9c4ebce10E"
        ));
        assert!(!is_request(
            b"_ZN85_$LT$h2..server..Peer$u20$as$u20$h2..proto..peer..Peer$GT$20convert_poll_message28_$u7b$$u7b$closure$u7d$$u7d$17h20938fa9c4ebce10E"
        ));
        assert!(is_queue_frame(
            b"_ZN2h25proto7streams10prioritize10Prioritize11queue_frame17h4ca579d4202438afE"
        ));
        assert!(!is_queue_frame(
            b"_ZN2h25proto7streams10prioritize10Prioritize11queue_frame10__CALLSITE17hd8e0dd3021355e0eE"
        ));
    }

    #[test]
    fn tokio_version_comes_from_a_source_path() {
        let image = b"..tokio-rustls-0.2/..cargo/registry/src/x/tokio-1.52.1/src/runtime/mod.rs..";
        assert_eq!(tokio_version(image), Some((52, "1.52.1".to_string())));
        assert_eq!(tokio_version(b"/tokio-1.x/src/"), None);
        assert_eq!(tokio_version(b"nothing here"), None);
    }
    #[test]
    fn the_function_that_hands_a_stream_out_is_told_by_name() {
        assert!(is_stream_out(
            b"_RNvMs7_NtNtNtCs3qDEvan1Rmb_2h25proto7streams7streamsNtB5_15OpaqueStreamRef3new"
        ));
        assert!(is_stream_out(
            b"_RNvMs7_NtNtNtCsipMywyYNhsu_2h25proto7streams7streamsNtB5_15OpaqueStreamRef3new.llvm.1234"
        ));
        assert!(is_stream_out(
            b"_ZN2h25proto7streams7streams15OpaqueStreamRef3new17h0123456789abcdefE"
        ));
        // Other functions of the type, and the same name elsewhere.
        assert!(!is_stream_out(
            b"_RNvMs7_NtNtNtCs3qDEvan1Rmb_2h25proto7streams7streamsNtB5_15OpaqueStreamRef9stream_id"
        ));
        assert!(!is_stream_out(
            b"_ZN2h25proto7streams7streams15OpaqueStreamRef3new28_$u7b$$u7b$closure$u7d$$u7d$17h0123456789abcdefE"
        ));
        assert!(!is_stream_out(
            b"_RNvMs7_NtNtNtCs3qDEvan1Rmb_2h25proto7streams5storeNtB5_3Ptr3new"
        ));
    }
}
