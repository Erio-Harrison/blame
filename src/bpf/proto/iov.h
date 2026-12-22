/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * One entry of the vector of a call the parsers walk. The caller's own
 * iovec array, in its memory; or a copy the kernel side keeps of buffers
 * handed to a TLS library (`kern`: the list rustls is given is gone by
 * the time the write that sends them returns, tls/rustls.h).
 */
#ifndef BLAME_PROTO_IOV_H
#define BLAME_PROTO_IOV_H

static __always_inline long iov_entry(struct iovec *v, u64 iov, u64 i, u64 kern)
{
	void *at = (void *)(iov + i * sizeof(*v));

	if (kern)
		return bpf_probe_read_kernel(v, sizeof(*v), at);
	return bpf_probe_read_user(v, sizeof(*v), at);
}

#endif
