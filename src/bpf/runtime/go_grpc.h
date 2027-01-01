/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Go, with probes: which goroutine a thread runs, exactly, and which
 * goroutine a grpc-go server hands each HTTP/2 stream to.
 *
 * - runtime.execute(gp) is where the scheduler puts a goroutine on a
 *   thread. With a probe there the thread's unit is known from the moment
 *   it changes; without, only at the next socket call or switch-out (go.h).
 * - (*Server).addConn(addr, st) registers a new connection's transport. It
 *   runs in the goroutine that has just read the client's preface off the
 *   socket, so that goroutine's connection (UNIT_READS) is the transport's.
 *   The library goes on using a transport after its connection is closed
 *   (streams it had read are handed to their handlers, which answer):
 *   what is kept for it names which connection it was (struct conn_ref),
 *   and is not used once that one is gone.
 *   (The goroutine that reads the connection from then on is another one,
 *   and the first requests may already have been read by this one.)
 * - (*Server).handleStream(t, stream) runs in the goroutine that will serve
 *   the stream. The stream id is read behind `stream`, at a place that
 *   depends on the grpc-go version (user space knows it; GRPC_ID_*).
 *   transport -> connection, (connection, stream id) -> request: the
 *   goroutine is bound to it.
 * - (*http2Server).writeStatus(...) is how a handler's goroutine ends the
 *   stream. The frame itself is written by another goroutine, possibly on
 *   another thread at once, and the request is over when it is: what the
 *   handler's thread has measured so far is handed in here, before that.
 *
 * A stream id read at the wrong place finds no open stream on the
 * connection and binds nothing. If it could not even be a stream that is
 * over already (reset before its handler got to it), that is counted
 * (GRPC_HANDOFF_UNMATCHED).
 *
 * A connection that was open before the probes were attached was never
 * seen being registered. (*http2Server).operateHeaders(frame, ...) runs for
 * every HEADERS frame in the goroutine that reads the connection, which by
 * then is the only one that does: a transport not known yet is tied to that
 * goroutine's connection there.
 *
 * A connection that was not followed from its first byte has header blocks
 * that cannot be decoded here (the compression state is unknown). The
 * process has decoded them: operateHeaders is given the frame with the
 * decoded fields (names and values), writeStatus the status. Both are read
 * there and sent as an h2_fields_event, for the connection the transport
 * belongs to. Where the fields are is the same in every grpc-go version
 * that has the probes (x/net's MetaHeadersFrame and hpack.HeaderField,
 * genproto's Status); which register holds the frame is not
 * (proc_cfg.grpc_frame_arg).
 *
 * Arguments are in the registers of Go's internal ABI: R0.. on arm64,
 * AX, BX, CX, DI, SI on x86-64. The current g is in R28 / R14.
 */
#ifndef BLAME_RUNTIME_GO_GRPC_H
#define BLAME_RUNTIME_GO_GRPC_H

/* A grpc-go server transport: one per connection. */
struct transport_key {
	u64 addr;
	u32 tgid;
	u32 _pad;
};

/*
 * grpc-go's client: the request a stream is a call of, by the stream's
 * address: said by the goroutine that makes the call when it writes a
 * message of it (up_go_grpcc_write), and kept until the stream is closed
 * (up_go_grpcc_close), when its id is known whichever goroutine gave it one.
 */
struct grpc_call_key {
	u64 stream;
	u32 tgid;
	u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct grpc_call_key);
	__type(value, u64);
} GRPC_CALLS SEC(".maps");

/* grpc-go: transport -> its connection (a server's; a client's, once its reader handled a frame). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct transport_key);
	__type(value, struct conn_ref);
} GO_TRANSPORTS SEC(".maps");

/* The goroutine running the probed function. */
static __always_inline u64 go_current_goid(struct pt_regs *regs, const struct proc_cfg *cfg)
{
	u64 g = go_g(regs);

	return g ? user_u64(g + cfg->go_g_goid) : 0;
}

static __always_inline struct unit_key goroutine(u32 tgid, u64 goid)
{
	struct unit_key unit = {};

	unit.tgid = tgid;
	unit.kind = UNIT_GOROUTINE;
	unit.id = goid;
	return unit;
}

/* Go's MetaHeadersFrame{*HeadersFrame; Fields []hpack.HeaderField; ...}, HeaderField{Name, Value string; Sensitive bool}. */
#define GO_FRAME_FIELDS 8
#define GO_HEADERS_FRAME_STREAM_ID 8
#define GO_HEADER_FIELD_SIZE 40
/* status.Status{s *spb.Status}; spb.Status{state, sizeCache, unknownFields, Code int32, ...}. */
#define GO_STATUS_CODE 40
/* Header fields looked at per request, from the first. */
#define H2F_MAX_FIELDS 24
/* The length of "traceparent" and "grpc-status" */
#define H2F_NAME11 11

static __always_inline bool is_traceparent(const char *n)
{
	return n[0] == 't' && n[1] == 'r' && n[2] == 'a' && n[3] == 'c' && n[4] == 'e' &&
	       n[5] == 'p' && n[6] == 'a' && n[7] == 'r' && n[8] == 'e' && n[9] == 'n' &&
	       n[10] == 't';
}

/* Whether the header blocks of a connection cannot be decoded by the agent: the process's own view of a stream is sent. */
static __always_inline bool h2_undecoded(const struct conn *c)
{
	return c && !c->fresh;
}

static __always_inline struct h2_fields_event *h2_fields_begin(u32 tgid, u64 conn, u32 sid, u8 what)
{
	struct h2_fields_event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);

	if (!e) {
		bump(RINGBUF_FULL);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->hdr.version = EVENT_VERSION;
	e->hdr.kind = EVENT_H2_FIELDS;
	e->hdr.ts_boot_ns = bpf_ktime_get_boot_ns();
	e->hdr.pid = tgid;
	e->hdr.tid = (u32)cur_pid_tgid();
	e->conn = conn;
	e->sid = sid;
	e->what = what;
	return e;
}

/*
 * operateHeaders: the request's decoded headers. The stream id is in the
 * frame header, the trace id in the "traceparent" field, the method in the
 * ":path" pseudo-header.
 */
static __always_inline void go_request_fields(struct pt_regs *ctx, const struct proc_cfg *cfg,
					      u32 tgid, const struct conn *c)
{
	struct h2_fields_event *e;
	u64 frame, fields, n, headers_frame;
	u32 sid = 0;
	int i;

	if (!h2_undecoded(c))
		return;
	frame = go_arg(ctx, cfg->grpc_frame_arg);
	if (!frame)
		return;
	fields = user_u64(frame + GO_FRAME_FIELDS);
	n = user_u64(frame + GO_FRAME_FIELDS + 8);
	headers_frame = user_u64(frame);
	if (!fields || !n || !headers_frame ||
	    bpf_probe_read_user(&sid, sizeof(sid),
				(void *)(headers_frame + GO_HEADERS_FRAME_STREAM_ID)) ||
	    !sid)
		return;
	e = h2_fields_begin(tgid, c->ref.id, sid, H2F_REQUEST);
	if (!e)
		return;
#pragma unroll
	for (i = 0; i < H2F_MAX_FIELDS; i++) {
		struct {
			u64 name, name_len, value, value_len;
		} f;
		char name[H2F_NAME11];

		if (i >= n)
			break;
		if (bpf_probe_read_user(&f, sizeof(f),
					(void *)(fields + (u64)i * GO_HEADER_FIELD_SIZE)))
			break;
		if (f.name_len == H2F_NAME11) {
			if (bpf_probe_read_user(name, sizeof(name), (void *)f.name))
				continue;
			/* 00-<32 hex>-<16 hex>-<2 hex>: the trace id is at 3. */
			if (is_traceparent(name) && f.value_len >= 55 &&
			    !bpf_probe_read_user(e->trace, sizeof(e->trace), (void *)(f.value + 3)))
				e->has_trace = 1;
		} else if (f.name_len == 5) {
			char p5[5];

			if (bpf_probe_read_user(p5, sizeof(p5), (void *)f.name))
				continue;
			if (p5[0] == ':' && p5[1] == 'p' && p5[2] == 'a' && p5[3] == 't' &&
			    p5[4] == 'h') {
				u64 len = f.value_len;

				if (len > H2F_PATH_LEN)
					len = H2F_PATH_LEN;
				if (len && !bpf_probe_read_user(e->path, len, (void *)f.value))
					e->path_len = len;
			}
		}
	}
	bpf_ringbuf_submit(e, 0);
	bump(EVENTS_PRODUCED);
}

/*
 * A goroutine is put on this thread at `now` (request/path.h). One that parked
 * and was made runnable by no probe was the first netpoll found ready, run
 * by the thread that ran netpoll right away: it was woken by this thread. If
 * it is a request's, what its waker's path waited for a CPU before the wake
 * is taken out of its reason's part (unit_on counts the rest, its wait to
 * be run once woken included, as the reason's). Not for the garbage
 * collector: its workers short of a CPU are the collector's time.
 */
static __always_inline void go_run_path(struct carrier *cr, const struct unit_key *unit, u64 now)
{
	struct unit_path *p = path_of(unit, false);
	struct req_state *req;
	struct binding *b;
	u64 woken, waker, off;
	u8 why;

	if (p && p->park_ns && !p->woken_ns)
		path_wake(unit, NULL, cr, now);
	p = path_run(unit, now, &woken);
	cr->run_at = now;
	cr->run_woken = woken;
	cr->run_unit = unit->id;
	cr->run_queued = p ? p->queued_ns : 0;
	cr->run_spawned = p && p->spawn_seen ? p->spawn_ns : 0;
	cr->utl_last = p ? tl_latest(p) : 0;
	if (!p || !woken)
		return;
	b = bpf_map_lookup_elem(&UNIT_BINDING, unit);
	off = b ? off_since(b) : 0;
	if (!b || b->source == SRC_SPAWN || !off || woken <= off || b->off_why == PARK_QUEUE ||
	    b->off_why == PARK_GC)
		return;
	req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
	waker = path_waker(req, p, off, woken, req ? park_own(req, b, now - off) : 0);
	/*
	 * Counted already: not what another unit did meanwhile (units.h:
	 * park_own). Unless the leave was taken back meanwhile (unit_off): then
	 * it was off no thread, and stays so.
	 */
	if (__sync_val_compare_and_swap(&b->off_ns, off, off + waker) != off)
		return;
	off += waker;
	b->cov0 += waker;
	/*
	 * Woken for data that had arrived (its arrival is known): its wait to be
	 * run since is its process not getting to it either, not its reason's.
	 */
	why = b->off_why;
	if (req && p->data_clip && now > woken && off <= woken && why < PARK_MAX) {
		u64 own = park_own(req, b, now - off), busy = now - woken;

		if (busy > own)
			busy = own;
		if (busy)
			__sync_fetch_and_add(&req->park[PARK_BUSY], busy);
		if (own > busy) {
			/* Read again: the bound checked above does not survive a spill. */
			u8 w = b->off_why;

			if (w < PARK_MAX)
				__sync_fetch_and_add(&req->park[w], own - busy);
		}
		__sync_val_compare_and_swap(&b->off_ns, off, now);
	}
}

SEC("uprobe")
int up_go_execute(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(true);
	struct unit_key unit;
	u64 gp, goid, now;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO)
		return 0;
	/*
	 * The runtime's own code, on the thread's g0: here the register holds
	 * a g of the thread's m, and if the m found from it does not name
	 * the thread, the offsets are not this runtime's.
	 */
	if (!go_m_seen(&cr->rt, &cr->go_m, &cr->go_tid,
		       (struct task_struct *)bpf_get_current_task(), ctx))
		bump(UNIT_READ_INCONSISTENT);
	gp = go_arg(ctx, 0);
	goid = gp ? user_u64(gp + cr->rt.go_g_goid) : 0;
	if (!goid)
		return 0;
	unit = goroutine(cr->unit.tgid, goid);
	now = bpf_ktime_get_boot_ns();
	if (cr->rt.flags & PROC_F_PARK) {
		/*
		 * Where it parked, before its wait is split by reason, and up to
		 * when it was made runnable (request/waits.h); by no probe: by
		 * this thread, now (go_run_path).
		 */
		struct unit_path *p = path_of(&unit, false);

		wait_back(&unit, now, p && p->woken_ns ? p->woken_ns : now, true);
		go_run_path(cr, &unit, now);
	}
	unit_set(cr, &unit, now);
	/* Its memory names the goroutine a few instructions from here (units.h). */
	cr->go_execute_pc = reg_pc(ctx);
	return 0;
}

/*
 * A Go HTTP/2 client handles a frame (request/h2c.h): grpc-go's
 * (*http2Client).handleData(f *http2.DataFrame) and operateHeaders(frame
 * *http2.MetaHeadersFrame), net/http's (*clientConnReadLoop).processData and
 * processHeaders (the same frame types), in the goroutine reading the
 * connection: the socket that goroutine read last, on whichever thread (it
 * may have moved to this one since). The stream id is at 8 in the frame
 * header (DataFrame starts with it; MetaHeadersFrame with a pointer to the
 * HeadersFrame that does).
 */
static __always_inline int go_grpc_client_frame(struct pt_regs *ctx, bool headers, bool grpc)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key reader;
	struct unit_path *p;
	u64 f, goid;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO || !(cr->rt.flags & PROC_F_PARK))
		return 0;
	goid = go_current_goid(ctx, &cr->rt);
	f = go_arg(ctx, 1);
	if (headers)
		f = f ? user_u64(f) : 0;
	if (!f || !goid)
		return 0;
	reader = goroutine(cr->unit.tgid, goid);
	p = path_of(&reader, false);
	/*
	 * Not seen to read since it was followed: nothing of its is cut short
	 * either. Counted once the programs that see its reads are all on: a
	 * frame handled while they are being attached was read before them.
	 */
	if (!p || !p->rd_sk) {
		if (!req_attaching)
			bump(H2C_UNPLACED);
		return 0;
	}
	h2c_handle(&reader, p->rd_sk, (u32)user_u64(f + 8) & 0x7fffffff);
	if (grpc) {
		/* The transport whose frames this goroutine handles is on the connection it reads. */
		struct transport_key key = { .addr = go_arg(ctx, 0), .tgid = reader.tgid };
		struct conn_ref *known = bpf_map_lookup_elem(&GO_TRANSPORTS, &key);
		u64 sk = p->rd_sk;
		struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &sk);

		if (c && key.addr && (!known || known->id != c->ref.id))
			bpf_map_update_elem(&GO_TRANSPORTS, &key, &c->ref, BPF_ANY);
	}
	return 0;
}

SEC("uprobe")
int up_go_h2c_data(struct pt_regs *ctx)
{
	return go_grpc_client_frame(ctx, false, false);
}

SEC("uprobe")
int up_go_h2c_hdr(struct pt_regs *ctx)
{
	return go_grpc_client_frame(ctx, true, false);
}

SEC("uprobe")
int up_go_grpcc_data(struct pt_regs *ctx)
{
	return go_grpc_client_frame(ctx, false, true);
}

SEC("uprobe")
int up_go_grpcc_hdr(struct pt_regs *ctx)
{
	return go_grpc_client_frame(ctx, true, true);
}

/*
 * grpc-go's client writes a message of a call: (*http2Client).write(s
 * *ClientStream, ...), Write(s *Stream, ...) in older versions, in the
 * goroutine that makes the call. The stream's HEADERS are written by the
 * goroutine that writes all of the connection's; whose call the stream is,
 * is this goroutine's to say.
 */
SEC("uprobe")
int up_go_grpcc_write(struct pt_regs *ctx)
{
	struct grpc_call_key key = {};
	struct proc_cfg *cfg;
	struct unit_key unit;
	struct binding *b;
	u64 goid;

	key.tgid = cur_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &key.tgid);
	if (!cfg || cfg->runtime != RT_GO)
		return 0;
	key.stream = go_arg(ctx, 1);
	goid = go_current_goid(ctx, cfg);
	if (!key.stream || !goid)
		return 0;
	unit = goroutine(key.tgid, goid);
	b = bpf_map_lookup_elem(&UNIT_BINDING, &unit);
	if (b && b->req_id)
		bpf_map_update_elem(&GRPC_CALLS, &key, &b->req_id, BPF_ANY);
	return 0;
}

/*
 * grpc-go's client closes a stream: (*http2Client).closeStream(s, ...), by
 * the goroutine reading the connection when the answer has ended, or by the
 * one that made the call when it gives up. The stream has its id by now: it
 * is the call of the request that wrote its messages, on the connection the
 * transport's frames are read from (request/http2.h: down_stream_claim).
 */
SEC("uprobe")
int up_go_grpcc_close(struct pt_regs *ctx)
{
	struct grpc_call_key key = {};
	struct transport_key tkey = {};
	struct conn_ref *ref;
	struct proc_cfg *cfg;
	struct conn *c;
	u64 stream, *found, req_id;
	u32 sid = 0;

	key.tgid = cur_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &key.tgid);
	if (!cfg || cfg->runtime != RT_GO || cfg->grpc_id_how == GRPC_ID_NONE)
		return 0;
	key.stream = go_arg(ctx, 1);
	found = key.stream ? bpf_map_lookup_elem(&GRPC_CALLS, &key) : NULL;
	if (!found)
		return 0;
	req_id = *found;
	bpf_map_delete_elem(&GRPC_CALLS, &key);
	stream = key.stream;
	if (cfg->grpc_id_how == GRPC_ID_BEHIND_PTR)
		stream = user_u64(stream);
	if (!stream)
		return 0;
	bpf_probe_read_user(&sid, sizeof(sid), (void *)(stream + cfg->grpc_id_off));
	if (!sid)
		return 0;
	tkey.addr = go_arg(ctx, 0);
	tkey.tgid = key.tgid;
	ref = bpf_map_lookup_elem(&GO_TRANSPORTS, &tkey);
	c = ref ? conn_of(ref) : NULL;
	if (c)
		down_stream_claim(c->ref.id, c->h2d_gen, sid, req_id);
	return 0;
}

/*
 * net/http's HTTP/2 client writes a request: (*clientStream).writeRequest,
 * in a goroutine the caller started for this one call. The goroutines of
 * other calls wake it as they pass on the connection's locks, which hands it
 * nothing: what it writes is its own request's.
 */
SEC("uprobe")
int up_go_h2c_write(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key unit;
	struct unit_path *p;
	u64 goid;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO || !(cr->rt.flags & PROC_F_PARK))
		return 0;
	goid = go_current_goid(ctx, &cr->rt);
	if (!goid)
		return 0;
	unit = goroutine(cr->unit.tgid, goid);
	p = path_of(&unit, true);
	if (!p)
		return 0;
	p->own_call = 1;
	if (p->has_for)
		bpf_map_delete_elem(&UNIT_FOR, &unit);
	return 0;
}

SEC("uprobe")
int up_go_grpc_conn(struct pt_regs *ctx)
{
	struct transport_key key = {};
	struct proc_cfg *cfg;
	struct conn_ref *ref;
	struct unit_key unit;
	u64 goid;

	key.tgid = cur_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &key.tgid);
	if (!cfg || cfg->runtime != RT_GO)
		return 0;
	/* The transport is an interface value: its data word is the pointer. */
	key.addr = go_arg(ctx, 4);
	goid = go_current_goid(ctx, cfg);
	if (!key.addr || !goid)
		return 0;
	unit = goroutine(key.tgid, goid);
	ref = bpf_map_lookup_elem(&UNIT_READS, &unit);
	if (ref && conn_of(ref))
		bpf_map_update_elem(&GO_TRANSPORTS, &key, ref, BPF_ANY);
	else
		/* A new transport where an earlier one was: what was kept is not its. */
		bpf_map_delete_elem(&GO_TRANSPORTS, &key);
	return 0;
}

SEC("uprobe")
int up_go_grpc_headers(struct pt_regs *ctx)
{
	struct transport_key key = {};
	struct proc_cfg *cfg;
	struct conn_ref *ref;
	struct unit_key unit;
	struct conn *c;
	u64 goid;

	key.tgid = cur_pid_tgid() >> 32;
	key.addr = go_arg(ctx, 0);
	if (!key.addr)
		return 0;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &key.tgid);
	if (!cfg || cfg->runtime != RT_GO)
		return 0;
	ref = bpf_map_lookup_elem(&GO_TRANSPORTS, &key);
	c = ref ? conn_of(ref) : NULL;
	if (!c) {
		/* Not registered, nor seen in an earlier frame: the goroutine that reads the connection is its. */
		goid = go_current_goid(ctx, cfg);
		if (!goid)
			return 0;
		unit = goroutine(key.tgid, goid);
		ref = bpf_map_lookup_elem(&UNIT_READS, &unit);
		c = ref ? conn_of(ref) : NULL;
		if (!c)
			return 0;
		bpf_map_update_elem(&GO_TRANSPORTS, &key, ref, BPF_ANY);
	}
	if (cfg->grpc_frame_arg)
		go_request_fields(ctx, cfg, key.tgid, c);
	return 0;
}

SEC("uprobe")
int up_go_grpc_handle(struct pt_regs *ctx)
{
	struct transport_key tkey = {};
	struct stream_key skey = {};
	struct conn_ref *ref;
	struct unit_key unit;
	struct proc_cfg *cfg;
	struct carrier *cr;
	u64 stream, goid, *req_id;
	u32 sid = 0;

	tkey.tgid = cur_pid_tgid() >> 32;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &tkey.tgid);
	if (!cfg || cfg->runtime != RT_GO || cfg->grpc_id_how == GRPC_ID_NONE)
		return 0;
	tkey.addr = go_arg(ctx, 2);
	stream = go_arg(ctx, 3);
	if (cfg->grpc_id_how == GRPC_ID_BEHIND_PTR)
		stream = user_u64(stream);
	if (stream)
		bpf_probe_read_user(&sid, sizeof(sid), (void *)(stream + cfg->grpc_id_off));
	goid = go_current_goid(ctx, cfg);
	/*
	 * A connection the probes have seen nothing of yet, or one that is
	 * closed: its streams are over, and the same ids at its address are
	 * another connection's requests.
	 */
	ref = bpf_map_lookup_elem(&GO_TRANSPORTS, &tkey);
	if (!ref || !conn_of(ref))
		return 0;
	skey.sk = ref->sk;
	skey.sid = sid;
	req_id = bpf_map_lookup_elem(&REQ_STREAMS, &skey);
	if (!req_id || !goid) {
		if (!h2_stream_plausible(skey.sk, sid))
			bump(GRPC_HANDOFF_UNMATCHED);
		return 0;
	}
	unit = goroutine(tkey.tgid, goid);
	bind_handler(&unit, *req_id, skey.sk);
	/* The goroutine is already running: take the binding over now. */
	cr = carrier_of_current(true);
	if (cr) {
		carrier_cfg(cr);
		unit_set(cr, &unit, bpf_ktime_get_boot_ns());
	}
	return 0;
}

/* writeStatus(t, s, st): the status the handler answers with; nil is OK. */
static __always_inline void go_status_field(struct pt_regs *ctx, const struct proc_cfg *cfg,
					    u32 tgid)
{
	struct transport_key tkey = {};
	struct h2_fields_event *e;
	struct conn_ref *ref;
	struct conn *c;
	u64 stream, st, status;
	u32 sid = 0, code = 0;

	tkey.tgid = tgid;
	tkey.addr = go_arg(ctx, 0);
	stream = go_arg(ctx, 1);
	if (!tkey.addr || !stream || cfg->grpc_id_how == GRPC_ID_NONE)
		return;
	ref = bpf_map_lookup_elem(&GO_TRANSPORTS, &tkey);
	c = ref ? conn_of(ref) : NULL;
	if (!h2_undecoded(c))
		return;
	if (cfg->grpc_id_how == GRPC_ID_BEHIND_PTR)
		stream = user_u64(stream);
	if (!stream ||
	    bpf_probe_read_user(&sid, sizeof(sid), (void *)(stream + cfg->grpc_id_off)) || !sid)
		return;
	st = go_arg(ctx, 2);
	status = st ? user_u64(st) : 0;
	if (status && bpf_probe_read_user(&code, sizeof(code), (void *)(status + GO_STATUS_CODE)))
		return;
	e = h2_fields_begin(tgid, c->ref.id, sid, H2F_RESPONSE);
	if (!e)
		return;
	e->has_status = 1;
	e->status = code;
	bpf_ringbuf_submit(e, 0);
	bump(EVENTS_PRODUCED);
}

SEC("uprobe")
int up_go_grpc_end(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct proc_cfg *cfg;
	u32 tgid = cur_pid_tgid() >> 32;
	u64 now;

	cfg = bpf_map_lookup_elem(&REQ_PROCS, &tgid);
	if (cfg && cfg->runtime == RT_GO && cfg->grpc_frame_arg)
		go_status_field(ctx, cfg, tgid);
	if (!cr || !cr->req_id)
		return 0;
	now = bpf_ktime_get_boot_ns();
	settle_cpu(cr, now);
	/* The request has it, and its open stretch starts again here (unit_doing). */
	unit_doing(cr, now, BIND_RUNNING);
	if (cr->req_id)
		req_add(cr->req_id, &cr->acc, cr->source);
	return 0;
}

#endif
