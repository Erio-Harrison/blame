//! HTTP/2 in user space: what the kernel side (`bpf/proto/http2.h`) passes
//! on of a connection's header blocks, decoded into what a request is.

pub mod h2meta;
mod hpack;
