//! The requests in flight, as the kernel side has them when asked
//! (`bpf/request/flight.h`): a record each, as for one that ended, of what it
//! has come to so far.

use std::{
    io::Read as _,
    os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd},
    ptr::NonNull,
};

use libbpf_rs::{AsRawLibbpf as _, Link};

use crate::{
    bpf::Skel,
    wire::{EVENT_VERSION, RequestEvent},
};

/// The records of the requests that are in flight now. None, if the kernel
/// side cannot be read.
pub fn read(skel: &Skel) -> Vec<RequestEvent> {
    let mut map = libbpf_sys::bpf_iter_link_info::default();
    map.map.map_fd = skel.maps.REQ_TABLE.as_fd().as_raw_fd() as u32;
    let options = libbpf_sys::bpf_iter_attach_opts {
        sz: size_of::<libbpf_sys::bpf_iter_attach_opts>() as libbpf_sys::size_t,
        link_info: &raw mut map,
        link_info_len: size_of::<libbpf_sys::bpf_iter_link_info>() as u32,
        ..Default::default()
    };
    let program = skel.progs.flight_requests.as_libbpf_object();
    // SAFETY: a loaded program of the object; the options outlive the call.
    let link =
        unsafe { libbpf_sys::bpf_program__attach_iter(program.as_ptr(), &raw const options) };
    let Some(link) = NonNull::new(link) else {
        return Vec::new();
    };
    // SAFETY: a link libbpf just made, owned by no one else.
    let link = unsafe { Link::from_ptr(link) };
    // SAFETY: the link is a map iterator's; the descriptor is ours to close.
    let fd = unsafe { libbpf_sys::bpf_iter_create(link.as_fd().as_raw_fd()) };
    if fd < 0 {
        return Vec::new();
    }
    // SAFETY: a descriptor the kernel just gave, owned by no one else.
    let mut output = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // Reading is what runs the program, once per request.
    let mut records = Vec::new();
    if output.read_to_end(&mut records).is_err() {
        return Vec::new();
    }
    records
        .as_chunks::<{ size_of::<RequestEvent>() }>()
        .0
        .iter()
        // SAFETY: `RequestEvent` is plain data, and the chunk is as long.
        .map(|record| unsafe { record.as_ptr().cast::<RequestEvent>().read_unaligned() })
        .filter(|event| event.hdr.version == EVENT_VERSION)
        .collect()
}
