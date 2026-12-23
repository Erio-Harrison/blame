/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Go's own HTTP/2 server (net/http's, and golang.org/x/net/http2, which is
 * the same code): which goroutine serves each stream.
 *
 * One goroutine reads the connection, frame after frame; another (serve)
 * takes each frame from it and starts a goroutine per request, which runs
 * the handler; the response is written by yet others. So the goroutine that
 * runs a handler touches no socket, and is pointed out here:
 *
 * - (*serverConn).readFrames(sc) is all the goroutine that reads the
 *   connection runs, and (*Framer).ReadFrame(fr) what it calls for every
 *   frame: that goroutine reads for the server connection `sc` and for the
 *   framer `fr` (GO_H2_READERS), and the connection it reads is known
 *   where its frames are followed (UNIT_READS). Both: a connection open
 *   before the probes were attached is in the middle of its only call of
 *   the first, and a build can have the second inside the first, with no
 *   call to probe.
 * - (*serverConn).runHandler(sc, rw, req, handler) runs in the goroutine
 *   that serves the request. Its stream is behind `rw`
 *   (responseWriter{rws}, responseWriterState{stream, ...}, stream{sc, id,
 *   ...}: each the first field of the one before, and the stream names the
 *   server connection it is of, which must be `sc` or nothing is read);
 *   the framer is one of the first fields of `sc`, found by being a framer
 *   a goroutine was seen to read for, whichever field it is in this
 *   version. Server connection (-> framer) -> reading goroutine ->
 *   connection, kept by the server connection from then on
 *   (GO_TRANSPORTS); (connection, stream id) -> request: the goroutine is
 *   bound to it.
 *
 * The handler's goroutine hands every frame of its response to the serve
 * goroutine and waits until it is written, so what its thread has measured
 * is the request's before the request can end.
 */
#ifndef BLAME_RUNTIME_GO_HTTP2_H
#define BLAME_RUNTIME_GO_HTTP2_H

/* A server connection or a framer -> the goroutine that reads frames for it. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct transport_key);
	__type(value, u64);
} GO_H2_READERS SEC(".maps");

/* How far into a server connection its framer is looked for, in words. */
#define GO_H2S_SCAN 24
/* stream{sc *serverConn; id uint32; ...} */
#define GO_H2S_STREAM_ID 8

SEC("uprobe")
int up_go_h2s_read(struct pt_regs *ctx)
{
	struct transport_key key = {};
	struct proc_cfg *cfg;
	u64 goid, *was;

	key.tgid = cur_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &key.tgid);
	if (!cfg || cfg->runtime != RT_GO)
		return 0;
	key.addr = go_arg(ctx, 0);
	goid = go_current_goid(ctx, cfg);
	if (!key.addr || !goid)
		return 0;
	was = bpf_map_lookup_elem(&GO_H2_READERS, &key);
	if (!was || *was != goid)
		bpf_map_update_elem(&GO_H2_READERS, &key, &goid, BPF_ANY);
	return 0;
}

/* The connection of the server connection at `sc`, if it is known and open. */
static __noinline int go_h2s_conn(u32 tgid, u64 sc, struct conn_ref *out)
{
	struct transport_key key = {}, fkey = {};
	struct conn_ref *ref;

	if (!out)
		return 0;
	key.tgid = fkey.tgid = tgid;
	key.addr = sc;
	ref = bpf_map_lookup_elem(&GO_TRANSPORTS, &key);
	if (ref && conn_of(ref)) {
		*out = *ref;
		return 1;
	}
	/* Itself, then what its first fields point to. */
	for (u32 i = 0; i <= GO_H2S_SCAN; i++) {
		struct unit_key reader;
		u64 *goid;

		fkey.addr = i ? user_u64(sc + (i - 1) * 8) : sc;
		if (!fkey.addr)
			continue;
		goid = bpf_map_lookup_elem(&GO_H2_READERS, &fkey);
		if (!goid)
			continue;
		reader = goroutine(tgid, *goid);
		ref = bpf_map_lookup_elem(&UNIT_READS, &reader);
		if (!ref || !conn_of(ref))
			return 0;
		*out = *ref;
		bpf_map_update_elem(&GO_TRANSPORTS, &key, out, BPF_ANY);
		return 1;
	}
	return 0;
}

SEC("uprobe")
int up_go_h2s_handle(struct pt_regs *ctx)
{
	struct stream_key skey = {};
	struct conn_ref ref = {};
	struct unit_key unit;
	struct proc_cfg *cfg;
	struct carrier *cr;
	u64 sc, rw, rws, stream, goid, *req_id;
	u32 tgid = cur_pid_tgid() >> 32, sid = 0;

	cfg = bpf_map_lookup_elem(&REQ_PROCS, &tgid);
	if (!cfg || cfg->runtime != RT_GO)
		return 0;
	sc = go_arg(ctx, 0);
	rw = go_arg(ctx, 1);
	rws = rw ? user_u64(rw) : 0;
	stream = rws ? user_u64(rws) : 0;
	/* Not laid out as said above: nothing of it is believed. */
	if (!sc || !stream || user_u64(stream) != sc)
		return 0;
	if (bpf_probe_read_user(&sid, sizeof(sid), (void *)(stream + GO_H2S_STREAM_ID)))
		return 0;
	goid = go_current_goid(ctx, cfg);
	if (!goid || !go_h2s_conn(tgid, sc, &ref))
		return 0;
	skey.sk = ref.sk;
	skey.sid = sid;
	req_id = bpf_map_lookup_elem(&REQ_STREAMS, &skey);
	if (!req_id) {
		if (!h2_stream_plausible(skey.sk, sid))
			bump(GRPC_HANDOFF_UNMATCHED);
		return 0;
	}
	unit = goroutine(tgid, goid);
	bind_handler(&unit, *req_id, skey.sk);
	/* The goroutine is already running: take the binding over now. */
	cr = carrier_of_current(true);
	if (cr) {
		carrier_cfg(cr);
		unit_set(cr, &unit, bpf_ktime_get_boot_ns());
	}
	return 0;
}

#endif
