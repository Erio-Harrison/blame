// h2names runs the kernel side's HTTP/2 frame parser as it is: built here
// from tests/fuzz/h2k.c, with libFuzzer's coverage when the fuzz targets are.
fn main() {
    let src = "../h2k.c";
    println!("cargo:rerun-if-changed={src}");
    println!("cargo:rerun-if-changed=../h2_shim.h");
    println!("cargo:rerun-if-changed=../../../src/bpf/proto/http2.h");
    println!("cargo:rerun-if-changed=../../../src/bpf/proto/iov.h");
    let mut b = cc::Build::new();
    b.file(src)
        .compiler("clang")
        .opt_level(1)
        .debug(true)
        .warnings(false)
        .flag("-w");
    if std::env::var_os("CARGO_CFG_FUZZING").is_some() {
        b.flag("-fsanitize=fuzzer-no-link");
    }
    b.compile("h2k");
}
