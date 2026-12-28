use std::{env, path::PathBuf};

use anyhow::Context as _;
use libbpf_cargo::SkeletonBuilder;

const SRC_DIR: &str = "src/bpf";
const SRC: &str = "src/bpf/blame.bpf.c";

/// Compile the eBPF programs with clang and generate the Rust skeleton that
/// embeds the object and gives typed access to its maps, programs and globals.
/// The object is kept beside it, for the test of its stack (src/bpf_stack.rs).
/// BPF_CLANG names the clang to compile with, if not the one on the PATH: CI
/// checks the stack of what each of several versions makes.
fn main() -> anyhow::Result<()> {
    let out = PathBuf::from(env::var_os("OUT_DIR").context("OUT_DIR not set")?);
    let mut builder = SkeletonBuilder::new();
    builder
        .source(SRC)
        .obj(out.join("blame.bpf.o"))
        .clang_args(["-Wall", "-Werror", "-mcpu=v3"]);
    if let Some(clang) = env::var_os("BPF_CLANG") {
        builder.clang(clang);
    }
    builder
        .build_and_generate(out.join("blame.skel.rs"))
        .context("building the eBPF object and its skeleton (needs clang, and rustfmt in the Rust toolchain)")?;
    println!("cargo:rerun-if-changed={SRC_DIR}");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    Ok(())
}
