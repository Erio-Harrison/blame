//! What the ring buffer brings in, kept for the main loop.

use crate::wire::{
    CgroupMkdirEvent, ConnClosedEvent, EVENT_VERSION, EventHeader, EventKind, H2Fields, H2Headers,
    RequestEvent,
};

use super::methods::Methods;
use crate::proto::h2meta::H2Meta;

/// What the ring buffer callback hands to the main loop.
#[derive(Default)]
pub(super) struct Inbox {
    pub(super) requests: Vec<RequestEvent>,
    pub(super) cgroups: Vec<CgroupMkdirEvent>,
    /// What HTTP/2 streams are, from their header blocks.
    pub(super) meta: H2Meta,
    /// HTTP/2 requests summed up by service and method.
    pub(super) methods: Methods,
    /// Slow requests seen: each is listed.
    pub(super) slow: u64,
    /// Records that are not a known event of this build's version.
    pub(super) rejected: u64,
}

pub(super) fn receive(inbox: &mut Inbox, record: &[u8]) {
    let kind = EventHeader::parse(record)
        .filter(|header| header.version == EVENT_VERSION)
        .and_then(|header| EventKind::from_raw(header.kind));
    match kind {
        Some(EventKind::Request) => match RequestEvent::parse(record) {
            Some(event) => inbox.requests.push(*event),
            None => inbox.rejected += 1,
        },
        Some(EventKind::CgroupMkdir) => match CgroupMkdirEvent::parse(record) {
            Some(event) => inbox.cgroups.push(*event),
            None => inbox.rejected += 1,
        },
        Some(EventKind::H2Headers) => match H2Headers::parse(record) {
            Some((head, data)) => inbox.meta.on_headers(head, data),
            None => inbox.rejected += 1,
        },
        Some(EventKind::ConnClosed) => match ConnClosedEvent::parse(record) {
            Some(event) => inbox.meta.on_closed(event.conn),
            None => inbox.rejected += 1,
        },
        Some(EventKind::H2Fields) => match H2Fields::parse(record) {
            Some(event) => inbox.meta.on_fields(event),
            None => inbox.rejected += 1,
        },
        None => inbox.rejected += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_event::event;

    #[test]
    fn records_of_other_versions_or_kinds_are_rejected() {
        let e = event("GET /a");
        // SAFETY: `RequestEvent` is plain data.
        let bytes = unsafe {
            std::slice::from_raw_parts((&raw const e).cast::<u8>(), size_of::<RequestEvent>())
        };
        // Aligned copy, as the ring buffer hands records out.
        let mut aligned = vec![0u64; bytes.len().div_ceil(8)];
        // SAFETY: the destination is at least as long as the source.
        let record = unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast(), bytes.len());
            std::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), bytes.len())
        };
        let mut inbox = Inbox::default();
        receive(&mut inbox, record);
        assert_eq!((inbox.requests.len(), inbox.rejected), (1, 0));
        receive(&mut inbox, &record[..40]);
        assert_eq!(inbox.rejected, 1);
        record[0] = 99; // version
        receive(&mut inbox, record);
        assert_eq!(inbox.rejected, 2);
    }
}
