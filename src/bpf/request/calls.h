/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* The socket system calls of traced processes, at entry and at exit. */
#ifndef BLAME_REQUEST_CALLS_H
#define BLAME_REQUEST_CALLS_H

/*
 * What one call moved on a traced socket, handed to the protocol its connection
 * speaks. `tls`: the plaintext of a TLS library's call (tls/tls.h); on a
 * TLS connection the socket calls' own bytes are ciphertext and are passed over.
 */
/*
 * The first bytes a client connection followed from its start sends, read
 * as a TLS handshake record (0x16, version 3.x) or not. Such a connection
 * is left to the TLS library's probes (conn.tls 2: its socket calls carry
 * ciphertext, not looked at), and counted as unread (tls_hello 2) where the
 * process's library is not read; in a process not looked at yet (tls_hello
 * 3), when it closes without a library's probe having shown it. One that kernel TLS takes up later is
 * given back to the socket calls then (req_enter_setsockopt), and counted
 * again (TLS_KERNEL), which user space takes off. True: not to be parsed.
 */
static __noinline bool tls_hello(struct sock *sk, struct conn *c, struct carrier *cr,
				      struct call_data *d)
{
	u8 head[3] = {};

	if (c->tls || c->tls_hello || c->cls != CONN_CLIENT || !c->fresh || c->proto != PROTO_UNKNOWN ||
	    !d->nseg || d->len[0] < 3 || !d->base[0])
		return false;
	c->tls_hello = 1;
	if (bpf_probe_read_user(head, sizeof(head), (void *)d->base[0]) || head[0] != 0x16 ||
	    head[1] != 3 || head[2] > 4)
		return false;
	c->tls = 2;
	if (cr->rt.runtime != RT_UNKNOWN && !(cr->rt.flags & PROC_F_TLS_READ)) {
		bump(TLS_UNREAD);
		c->tls_hello = 2;
	} else if (cr->rt.runtime == RT_UNKNOWN) {
		/* A process user space has not looked at yet: told at the close. */
		c->tls_hello = 3;
	}
	return true;
}

static __always_inline void on_data(struct sock *sk, struct carrier *cr, bool rx,
				    struct call_data *d, bool tls)
{
	u64 key = (u64)sk;
	u64 now = bpf_ktime_get_boot_ns();
	struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &key);

	if (!c) {
		c = conn_new(sk, 0);
		if (!c)
			return;
	}
	if (!tls && rx && tls_hello(sk, c, cr, d)) {
		ready_taken(c);
		return;
	}
	/* Ciphertext is not looked at: a TLS connection's socket calls only in directions kernel TLS has the keys of. */
	if (c->tls != tls && !(c->tls == 2 && !tls && (c->ktls & (rx ? KTLS_RX : KTLS_TX)))) {
		if (rx && !tls)
			ready_taken(c);
		return;
	}
	settle_cpu(cr, now);
	/* What was settled is the request's now: its unit's open stretch starts again here. */
	unit_doing(cr, now, BIND_RUNNING);
	if (c->cls == CONN_DOWN) {
		if (rx)
			on_down_read(c, cr, now);
		else
			on_down_write(sk, c, cr, cr->sc_ns && cr->sc_ns < now ? cr->sc_ns : now);
	} else if (c->proto != PROTO_HTTP1 && h2_call(c, key, cr, rx, d, now)) {
		/* HTTP/2. */
	} else {
		/* Segments with no address to read them at; those of an iovec array are fetched (http_parse). */
		if (d->truncated && !d->iov)
			bump(REQ_IOV_TRUNCATED);
		if (rx)
			on_client_read(c, key, cr, d, now);
		else
			on_client_write(c, cr, d, now);
	}
}

enum {
	NR_READ = 1,
	NR_READV,
	NR_RECVFROM,
	NR_RECVMSG,
	NR_WRITE,
	NR_WRITEV,
	NR_SENDTO,
	NR_SENDMSG,
	NR_SENDFILE,
	/* Into a socket, or out of one (carrier.sc_a3 set: a read). */
	NR_SPLICE,
	NR_CONNECT,
};

static __always_inline int call_enter(struct trace_event_raw_sys_enter *ctx, u8 nr)
{
	struct carrier *cr = carrier_of_current(false);

	if (!cr) {
		if (!traced(cur_pid_tgid() >> 32))
			return 0;
		cr = carrier_of_current(true);
		if (!cr)
			return 0;
	}
	if (cr->rt.runtime > RT_NONE || cr->rt_gen != rt_gen)
		unit_sync(cr, bpf_get_current_task_btf(), bpf_ktime_get_boot_ns(), true);
	cr->sc_nr = nr;
	cr->sc_fd = ctx->args[0];
	cr->sc_a1 = ctx->args[1];
	cr->sc_a2 = ctx->args[2];
	/*
	 * Only recvfrom's flags are wanted. Reading past a call's own arguments
	 * makes the kernel refuse to attach the program, so `nr`, a constant in
	 * each program, keeps the read out of the others.
	 */
	if (nr == NR_RECVFROM)
		cr->sc_a3 = ctx->args[3];
	/* A downstream call starts when its write does, not when that returns. */
	if (nr >= NR_WRITE && nr <= NR_SPLICE)
		cr->sc_ns = bpf_ktime_get_boot_ns();
	return 0;
}

/*
 * A socket call found nothing to read, or no room to write. A unit of a
 * runtime parks on that, and the thread moves on without telling the kernel.
 */
static __always_inline void call_would_block(struct carrier *cr)
{
	struct binding *b;

	if (!unit_moves(&cr->unit))
		return;
	cr->would_block = 1;
	cr->wb_sk = (u64)fd_to_sk((int)cr->sc_fd);
	b = cr->req_id ? bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit) : NULL;
	if (b)
		b->io_parked = 1;
}

/*
 * A unit read data from `sk` (request/path.h): what it wakes from here on
 * was not delayed before that data had all arrived (its latest arrival; now,
 * if that is not known).
 */
static __always_inline void path_read(const struct carrier *cr, u64 sk)
{
	struct unit_path *p;
	u64 arrived;

	if (!(cr->rt.flags & PROC_F_PARK) || !unit_moves(&cr->unit))
		return;
	/*
	 * The reader of an HTTP/2 client connection (request/h2c.h) has one
	 * from its first read: it may hand on frames of many streams before it
	 * ever waits, its first read late with answers that piled up.
	 */
	p = path_of(&cr->unit, !!bpf_map_lookup_elem(&H2C_CONNS, &sk));
	if (!p)
		return;
	p->rd_sk = sk;
	p->rd_run = 1;
	arrived = sk_arrived(sk);
	if (!arrived)
		arrived = bpf_ktime_get_boot_ns();
	p->rd_at = arrived;
	if (arrived > p->data_clip)
		p->data_clip = arrived;
}

/*
 * The user buffers of a vectored call, cut down to the bytes transferred. A
 * segment with no address stands for bytes that are counted but not seen.
 */
static __always_inline void call_iovecs(struct call_data *d, u64 iov, u64 count, u64 total)
{
	u64 left = total;

	for (int i = 0; i < HTTP_SEGS - 1; i++) {
		struct iovec v;

		if (i >= count || !left)
			break;
		if (bpf_probe_read_user(&v, sizeof(v), (void *)(iov + i * sizeof(v))))
			break;
		d->base[i] = (u64)v.iov_base;
		d->len[i] = v.iov_len < left ? v.iov_len : left;
		left -= d->len[i];
		d->nseg = i + 1;
	}
	d->iov = iov;
	d->iovcnt = count;
	if (left) {
		/* Present but not looked at: fine inside a body, a desync in headers. */
		d->truncated = 1;
		d->base[d->nseg & (HTTP_SEGS - 1)] = 0;
		d->len[d->nseg & (HTTP_SEGS - 1)] = left;
		d->nseg++;
	}
}

/* What the socket calls tell the probes of TLS libraries (tls/). */
static __always_inline void go_tls_saw_socket(u64 sk);
static __always_inline void tls_mark(struct sock *sk);
static __noinline int rs_tx_park(struct carrier *cr);
static __noinline int rs_tx_unpark(struct carrier *cr, u64 sk);
static __noinline int rs_tx_unsent(struct carrier *cr, long ret, u64 sk);
extern s64 rs_parked_n;

static __always_inline bool nr_is_write(u8 nr)
{
	return nr >= NR_WRITE && nr <= NR_SENDMSG;
}

static __always_inline bool unit_eq(const struct unit_key *a, const struct unit_key *b)
{
	return a->tgid == b->tgid && a->kind == b->kind && a->id == b->id;
}

/*
 * The socket call after rustls was handed plaintext to send (tls/rustls.h):
 * a write of `sk` that went out (0: anything else). The plaintext went out
 * in it if it is the same unit's: true, with the plaintext in `d`, to be
 * taken instead of the call's ciphertext, if `sk` is a client connection
 * (one the program is a client on is timed from its socket calls).
 */
static __always_inline bool rs_tx_take(struct carrier *cr, u64 sk, struct call_data *d)
{
	u64 key = sk;
	struct conn *c;

	/* Another unit's: it waits for that one's write, if a task's. */
	if (sk && !unit_eq(&cr->rs_tx_unit, &cr->unit)) {
		rs_tx_park(cr);
		return false;
	}
	if (!sk || (cr->rs_tx_wait && cr->rs_tx_p.sk != sk)) {
		/* Not its write: it was for the call after, unless that found its socket full. */
		if (!cr->rs_tx_wait) {
			cr->rs_tx = 0;
			bump(TLS_NO_SOCKET);
		}
		return false;
	}
	cr->rs_tx = 0;
	cr->rs_tx_wait = 0;
	tls_mark((struct sock *)sk);
	c = bpf_map_lookup_elem(&REQ_CONNS, &key);
	if (!c || c->tls != 1)
		return false;
	/* All of it was worked out where it was handed over: one way through here. */
	*d = cr->rs_tx_d;
	return true;
}

/*
 * A sendmsg or recvmsg of a record kernel TLS says is not application data
 * (its first cmsg: the record's type): the handshake's Finished, read and
 * sent after the keys were handed over, or a session ticket. Not HTTP.
 * Kernel TLS never puts records of two types in one call.
 */
static __noinline bool ktls_not_data(u64 control, u64 len)
{
	struct {
		u64 len;
		s32 level;
		s32 type;
		u8 data;
	} cm = {};

	/* A cmsg header (16 bytes) and the one byte of the type. */
	if (!control || len < 17)
		return false;
	if (bpf_probe_read_user(&cm, 17, (void *)control))
		return false;
	return cm.level == SOL_TLS &&
	       (cm.type == TLS_SET_RECORD_TYPE || cm.type == TLS_GET_RECORD_TYPE) &&
	       cm.data != TLS_APPLICATION_DATA;
}

static __always_inline int call_exit(struct trace_event_raw_sys_exit *ctx, u8 nr)
{
	struct carrier *cr = carrier_of_current(false);
	struct call_data *d;
	u32 zero = 0;
	bool plain = false, rd;
	struct sock *sk;
	long ret = ctx->ret;

	if (!cr || cr->sc_nr != nr)
		return 0;
	cr->sc_nr = 0;
	rd = nr <= NR_RECVMSG || (nr == NR_SPLICE && cr->sc_a3);
	if (ret == -EAGAIN)
		call_would_block(cr);
	if (ret <= 0) {
		/* A write the socket did not take: what rustls handed over waits, or is not seen. */
		if (cr->rs_tx && nr_is_write(nr))
			rs_tx_unsent(cr, ret, (u64)fd_to_sk((int)cr->sc_fd));
		return 0;
	}
	sk = fd_to_sk((int)cr->sc_fd);
	if (!sk)
		return 0;
	cr->last_sk = (u64)sk;
	/* Inside a TLS library's call: the socket its session is on (tls/tls.h). */
	if (cr->tls_fn)
		cr->tls_sk = (u64)sk;
	else if (cr->rt.flags & PROC_F_GO_TLS)
		go_tls_saw_socket((u64)sk);
	if (rd) {
		cr->rs_rd_sk = (u64)sk;
		cr->rs_rd_unit = cr->unit;
		path_read(cr, (u64)sk);
	}
	/* rustls: what the unit could not send before, on whichever thread (tls/rustls.h). */
	if (rs_parked_n > 0 && !cr->rs_tx && nr_is_write(nr))
		rs_tx_unpark(cr, (u64)sk);
	d = bpf_map_lookup_elem(&REQ_SCRATCH_CALL, &zero);
	if (!d)
		return 0;
	__builtin_memset(d, 0, sizeof(*d));
	/* rustls: the plaintext it was handed goes out in this write, or is not seen. */
	if (cr->rs_tx && rs_tx_take(cr, nr_is_write(nr) ? (u64)sk : 0, d))
		plain = true;
	else
		switch (nr) {
	case NR_RECVFROM:
		/* A peek leaves the bytes to be read again. */
		if (cr->sc_a3 & MSG_PEEK)
			return 0;
		/* fallthrough */
	case NR_READ:
	case NR_WRITE:
	case NR_SENDTO:
		d->nseg = 1;
		d->base[0] = cr->sc_a1;
		d->len[0] = ret;
		break;
	case NR_READV:
	case NR_WRITEV:
		call_iovecs(d, cr->sc_a1, cr->sc_a2, ret);
		break;
	case NR_RECVMSG:
		if (cr->sc_a2 & MSG_PEEK)
			return 0;
		/* fallthrough */
	case NR_SENDMSG: {
		struct user_msghdr msg;

		if (bpf_probe_read_user(&msg, sizeof(msg), (void *)cr->sc_a1))
			return 0;
		if (ktls_not_data((u64)msg.msg_control, msg.msg_controllen))
			return 0;
		call_iovecs(d, (u64)msg.msg_iov, msg.msg_iovlen, ret);
		break;
	}
	case NR_SPLICE:
	case NR_SENDFILE:
		/* The bytes come from a file or go by a pipe: counted, not seen. */
		d->nseg = 1;
		d->len[0] = ret;
		break;
	}
	if (!plain)
		d->total = ret;
	/* An HTTP/2 client's connection (request/h2c.h): where its frames are. */
	if (rd && (cr->rt.flags & PROC_F_PARK) && d->nseg == 1 && d->base[0] && d->len[0] == ret)
		h2c_read((u64)sk, d->base[0], (u32)ret);
	else if (rd && (cr->rt.flags & PROC_F_H2C))
		h2c_unread((u64)sk);
	else if (!rd && (cr->rt.flags & PROC_F_H2C) && d->nseg && d->base[0])
		h2c_wrote((u64)sk, d->base[0], d->len[0]);
	on_data(sk, cr, rd, d, plain);
	return 0;
}

/*
 * Kernel TLS taking up a direction of a client connection
 * (setsockopt(SOL_TLS, TLS_RX or TLS_TX), during the handshake): from here
 * the socket calls of that direction carry plaintext. The two are handed
 * over apart (OpenSSL: the receiving keys before the client's Finished is
 * read, the sending ones after the session ticket went out as ciphertext),
 * so a connection left to a TLS library at its handshake (conn.tls 2) is
 * given back to its socket calls direction by direction. With its reading
 * it is not unread after all (TLS_KERNEL).
 */
SEC("tracepoint/syscalls/sys_enter_setsockopt")
int req_enter_setsockopt(struct trace_event_raw_sys_enter *ctx)
{
	struct conn *c;
	struct sock *sk;
	u64 key;

	if (ctx->args[1] != SOL_TLS || (ctx->args[2] != TLS_RX && ctx->args[2] != TLS_TX) ||
	    !traced(cur_pid_tgid() >> 32))
		return 0;
	sk = fd_to_sk((int)ctx->args[0]);
	if (!sk)
		return 0;
	key = (u64)sk;
	c = bpf_map_lookup_elem(&REQ_CONNS, &key);
	if (!c || c->tls != 2)
		return 0;
	if (ctx->args[2] == TLS_TX) {
		c->ktls |= KTLS_TX;
		return 0;
	}
	c->ktls |= KTLS_RX;
	if (c->tls_hello == 2) {
		c->tls_hello = 1;
		bump(TLS_KERNEL);
	}
	return 0;
}

#define SOCKET_CALL(name, nr)                                                   \
	SEC("tracepoint/syscalls/sys_enter_" #name)                              \
	int req_enter_##name(struct trace_event_raw_sys_enter *ctx)              \
	{                                                                        \
		return call_enter(ctx, nr);                                      \
	}                                                                        \
	SEC("tracepoint/syscalls/sys_exit_" #name)                               \
	int req_exit_##name(struct trace_event_raw_sys_exit *ctx)                \
	{                                                                        \
		return call_exit(ctx, nr);                                       \
	}

SOCKET_CALL(read, NR_READ)
SOCKET_CALL(readv, NR_READV)
SOCKET_CALL(recvfrom, NR_RECVFROM)
SOCKET_CALL(recvmsg, NR_RECVMSG)
SOCKET_CALL(write, NR_WRITE)
SOCKET_CALL(writev, NR_WRITEV)
SOCKET_CALL(sendto, NR_SENDTO)
SOCKET_CALL(sendmsg, NR_SENDMSG)
SOCKET_CALL(sendfile64, NR_SENDFILE)

/*
 * splice moves bytes between a socket and a pipe without the program seeing
 * them: into a socket as sendfile does (a proxy passing a body on, HAProxy
 * and Go's io.Copy between connections among them), out of one as a read
 * whose bytes are counted, not seen.
 */
SEC("tracepoint/syscalls/sys_enter_splice")
int req_enter_splice(struct trace_event_raw_sys_enter *ctx)
{
	struct carrier *cr;

	call_enter(ctx, NR_SPLICE);
	cr = carrier_of_current(false);
	if (!cr || cr->sc_nr != NR_SPLICE)
		return 0;
	/* splice(fd_in, off_in, fd_out, off_out, len, flags): one of the two is a pipe. */
	cr->sc_a3 = 1;
	if (fd_to_sk((int)ctx->args[2])) {
		cr->sc_fd = ctx->args[2];
		cr->sc_a3 = 0;
	}
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_splice")
int req_exit_splice(struct trace_event_raw_sys_exit *ctx)
{
	return call_exit(ctx, NR_SPLICE);
}

/*
 * Only the return value is needed, so an accept that was already blocked
 * when the agent attached is still seen. A process that accepts a TCP
 * connection is a server: it is traced from here on.
 */
static __always_inline int accepted(struct trace_event_raw_sys_exit *ctx)
{
	u32 tgid = cur_pid_tgid() >> 32;
	struct sock *sk;
	long fd = ctx->ret;

	/* tgid 0: a process outside the agent's PID namespace. */
	if (fd < 0 || !tgid)
		return 0;
	if (req_only_listed && !traced(tgid))
		return 0;
	sk = fd_to_sk(fd);
	if (!sk)
		return 0;
	if (!req_only_listed && !trace_proc(tgid)) {
		bump(REQ_PROC_INSERT_FAILED);
		return 0;
	}
	conn_new(sk, CONN_CLIENT);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int req_exit_accept4(struct trace_event_raw_sys_exit *ctx)
{
	return accepted(ctx);
}

SEC("tracepoint/syscalls/sys_exit_accept")
int req_exit_accept(struct trace_event_raw_sys_exit *ctx)
{
	return accepted(ctx);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int req_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	return call_enter(ctx, NR_CONNECT);
}

SEC("tracepoint/syscalls/sys_exit_connect")
int req_exit_connect(struct trace_event_raw_sys_exit *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct sock *sk;

	if (!cr || cr->sc_nr != NR_CONNECT)
		return 0;
	cr->sc_nr = 0;
	/* A non-blocking connect is still in progress when the call returns. */
	if (ctx->ret != 0 && ctx->ret != -EINPROGRESS)
		return 0;
	if (ctx->ret)
		call_would_block(cr);
	sk = fd_to_sk((int)cr->sc_fd);
	if (sk)
		conn_new(sk, CONN_DOWN);
	return 0;
}

/*
 * Tell the agent a connection it keeps header state of is over. Not woken
 * for it: it is only to let go of what is kept. One that is not told (the
 * buffer is full) keeps it until it is the least recently used.
 */
static __always_inline void conn_closed(const struct conn *c)
{
	struct conn_closed_event e = {};

	fill_header(&e.hdr, EVENT_CONN_CLOSED);
	e.hdr.pid = c->tgid;
	e.conn = c->ref.id;
	if (bpf_ringbuf_output(&EVENTS, &e, sizeof(e), BPF_RB_NO_WAKEUP))
		bump(RINGBUF_FULL);
	else
		bump(EVENTS_PRODUCED);
}

/* Every way a TCP socket with a file goes away ends here. */
SEC("fentry/tcp_close")
int BPF_PROG(req_tcp_close, struct sock *sk)
{
	u64 key = (u64)sk;
	struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &key);

	if (!c)
		return 0;
	if (c->cls == CONN_CLIENT) {
		/*
		 * It began with a handshake in a process not looked at yet, and
		 * no TLS library's probe ever showed it (the process started while
		 * the agent ran, and its connections came before its probes):
		 * unread.
		 */
		if (c->tls == 2 && c->tls_hello == 3 && !c->ktls)
			bump(TLS_UNREAD);
		h2_abort_streams(key, c);
		if (c->h2_told)
			conn_closed(c);
		/* A response without a length ends with the connection. */
		if (c->tx.st == HS_BODY_EOF && c->popped != c->pushed) {
			u64 id = c->queue[c->popped & (REQ_QUEUE - 1)];
			struct carrier *cr = carrier_of_current(false);

			/*
			 * The unit that closes is as a rule the one that answered. It
			 * has given the request its time up to the last write
			 * (on_client_write), which was the request's end: what it did
			 * since is no request's, and it is bound to none from here.
			 */
			if (cr && cr->req_id == id) {
				acc_clear(&cr->acc);
				unbind(cr);
			}
			req_finish(id, c->last_tx_ns, c->tx.status, REQ_F_ENDED_BY_CLOSE, NULL, 0);
			c->popped++;
		}
		conn_abort_pending(c);
	}
	bpf_map_delete_elem(&REQ_CONNS, &key);
	return 0;
}

#endif
