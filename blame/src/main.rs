//! blame: where the time of a service's requests went, from eBPF, without
//! changing or restarting the service.
//!
//! `slow` is the tool: each HTTP/1.1 request and HTTP/2 or gRPC call the
//! traced processes serve, split into time on a CPU, waiting for one, and
//! blocked on the disk, a downstream call, a file service and the like, by
//! thread, goroutine or tokio task. `top` shows how long runnable threads wait
//! for a CPU, per service and (`--histogram`) for the machine. Without a
//! subcommand the agent streams process starts: a check that the path from
//! the kernel to user space works and says what it drops.

// The description of the JSON fields (`slow --json-fields`) is one `json!`
// of more entries than the default limit lets the macro expand.
#![recursion_limit = "256"]

mod arch;
mod bpf;
mod cgroupfs;
mod clock;
mod cmd;
mod hist;
mod identity;
mod procfs;
mod proto;
mod runtime;
mod stats;
mod tls;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use cmd::{exec, slow, top};

#[derive(Debug, Parser)]
#[clap(about = "eBPF tail-latency attribution agent")]
struct Opt {
    #[clap(flatten)]
    exec: exec::ExecOpt,

    /// BTF file to relocate the programs against instead of the running
    /// kernel's, for kernels built without BTF (e.g. one from BTFHub).
    #[clap(long, global = true, value_name = "PATH")]
    btf: Option<PathBuf>,

    #[clap(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show run-queue latency per service, container or pod.
    Top(top::TopOpt),
    /// Show slow requests (HTTP/1.1, HTTP/2, gRPC) and where their time went.
    Slow(slow::SlowOpt),
}

#[tokio::main]
async fn main() -> Result<()> {
    // Rust has SIGPIPE ignored, and `println!` panics when what reads the
    // output has gone (`blame slow --json | head -1`): end as other tools
    // do. The agent writes to nothing else that can close on it.
    // SAFETY: sets a signal's disposition back to the default.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let opt = Opt::parse();
    env_logger::init();
    bpf::init_logging();
    if let Some(path) = &opt.btf {
        bpf::set_target_btf(path.clone());
    }

    match opt.command {
        Some(Command::Top(top_opt)) => top::run(top_opt).await,
        Some(Command::Slow(slow_opt)) => slow::run(slow_opt).await,
        None => exec::run(opt.exec).await,
    }
}
