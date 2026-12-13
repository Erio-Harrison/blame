//! blame: where the time of a service's requests went, from eBPF, without
//! changing or restarting the service.
//!
//! Each HTTP/1.1 request and HTTP/2 or gRPC call the traced processes serve, split into time on a CPU, waiting for one, and
//! blocked on the disk, a downstream call, a file service and the like, by
//! thread, goroutine or tokio task.

// The description of the JSON fields (`--json-fields`) is one `json!`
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
use clap::Parser;
use cmd::slow;

#[derive(Debug, Parser)]
#[clap(about = "Where the time of a service's requests went, from eBPF")]
struct Opt {
    #[clap(flatten)]
    slow: slow::SlowOpt,

    /// BTF file to relocate the programs against instead of the running
    /// kernel's, for kernels built without BTF (e.g. one from BTFHub).
    #[clap(long, value_name = "PATH")]
    btf: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Rust has SIGPIPE ignored, and `println!` panics when what reads the
    // output has gone (`blame --json | head -1`): end as other tools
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

    slow::run(opt.slow).await
}
