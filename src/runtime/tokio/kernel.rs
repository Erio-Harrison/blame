//! What the kernel side is given for a tokio process: the programs its
//! probes run, and the rules its stacks are walked by.

use std::path::Path;

use libbpf_rs::ProgramMut;

use super::At;
use crate::{
    bpf::Skel,
    runtime::{Probe, ProbeAt},
    unwind::Unwinds,
};

/// The programs that go on at a probe, each at the function's entry
/// (`false`) or where it returns (`true`). None for a probe only
/// `--where` (`wait_places`) wants, without it.
pub fn programs(at: At, skel: &Skel, wait_places: bool) -> Vec<(&ProgramMut<'_>, bool)> {
    let progs = &skel.progs;
    match at {
        At::Spawn => vec![(&progs.up_tokio_spawn, false)],
        At::SpawnBlocking => vec![(&progs.up_tokio_spawn_blocking, false)],
        At::RsRequest => vec![(&progs.up_rs_request, false)],
        At::RsQueueFrame => vec![(&progs.up_rs_queue_frame, false)],
        At::RsStreamOut => vec![(&progs.up_rs_stream_out, false)],
        At::RsStreamDrop => vec![(&progs.up_rs_stream_drop, false)],
        At::RsConnPoll => vec![(&progs.up_rs_conn_poll, false)],
        At::Poll => vec![
            (&progs.up_tokio_poll, false),
            (&progs.up_tokio_poll_ret, true),
        ],
        At::PollBlocking => vec![
            (&progs.up_tokio_poll_blocking, false),
            (&progs.up_tokio_poll_blocking_ret, true),
        ],
        At::Wake => vec![(&progs.up_tokio_wake, false)],
        At::Defer => vec![(&progs.up_tokio_defer, false)],
        At::Release => vec![(&progs.up_tokio_release, false)],
        At::Listen => vec![(&progs.up_tokio_aw_register, false)],
        At::HandOver => vec![(&progs.up_tokio_aw_wake, false)],
        At::WakerClone if wait_places => vec![(&progs.up_tokio_waker_clone, false)],
        At::TimerSet if wait_places => vec![(&progs.up_tokio_timer_set, false)],
        At::TimerClear if wait_places => vec![(&progs.up_tokio_timer_clear, false)],
        At::WakerClone | At::TimerSet | At::TimerClear => Vec::new(),
        At::IoTurn => vec![
            (&progs.up_tokio_io_turn, false),
            (&progs.up_tokio_io_turn_ret, true),
        ],
        At::Timers => vec![
            (&progs.up_tokio_timers, false),
            (&progs.up_tokio_timers_ret, true),
        ],
    }
}

/// With `--where` on x86-64, where a Rust binary keeps no frame pointers
/// unless built to: give the kernel side the rules the stacks of `pid` are
/// walked by, if its probes take stacks. Without them the kernel's own
/// walk, by frame pointers, is what there is.
pub fn stack_rules(
    unwinds: &mut Unwinds,
    skel: &Skel,
    wait_places: bool,
    pid: u32,
    probes: &[Probe],
) {
    if cfg!(target_arch = "x86_64")
        && wait_places
        && probes
            .iter()
            .any(|probe| probe.at == ProbeAt::Tokio(At::WakerClone))
        && let Err(err) = unwinds.give(skel, Path::new("/proc"), pid)
    {
        eprintln!("blame: pid {pid}: stacks are walked by frame pointers only: {err:#}");
    }
}
