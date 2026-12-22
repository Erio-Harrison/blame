/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* Sockets of traced processes and the connections followed on them. */
#ifndef BLAME_REQUEST_CONN_H
#define BLAME_REQUEST_CONN_H

struct listen_key {
	u32 netns;
	u16 port;
	u16 _pad;
};

/*
 * Ports that were listening when the agent started. A socket first seen with
 * data on it (it was open before the agent attached) is client-facing if its
 * local port is one of them.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct listen_key);
	__type(value, u8);
} REQ_LISTEN SEC(".maps");

static __always_inline bool traced(u32 tgid)
{
	return bpf_map_lookup_elem(&REQ_PROCS, &tgid) != NULL;
}

/* A process found by what it does; user space looks at its binary later. */
static __always_inline bool trace_proc(u32 tgid)
{
	struct proc_cfg cfg = {};
	long err = bpf_map_update_elem(&REQ_PROCS, &tgid, &cfg, BPF_NOEXIST);

	if (!err)
		__sync_fetch_and_or(&proc_bits[(tgid % PROC_BITS) / 64], 1ULL << (tgid % 64));
	return !err || err == -EEXIST;
}

/* The file behind an fd of the current process, by walking its fd table. */
static __always_inline struct file *fd_file(int fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	unsigned int max = BPF_CORE_READ(fdt, max_fds);
	struct file **slots, *file;

	if (fd < 0 || (unsigned int)fd >= max)
		return NULL;
	slots = BPF_CORE_READ(fdt, fd);
	if (bpf_probe_read_kernel(&file, sizeof(file), &slots[fd]))
		return NULL;
	return file;
}

/* The TCP socket behind an fd of the current process. */
static __always_inline struct sock *fd_to_sk(int fd)
{
	struct file *file = fd_file(fd);
	struct socket *sock;
	struct sock *sk;

	if (!file)
		return NULL;
	if ((const void *)BPF_CORE_READ(file, f_op) != &socket_file_ops)
		return NULL;
	sock = BPF_CORE_READ(file, private_data);
	sk = BPF_CORE_READ(sock, sk);
	if (!sk || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return NULL;
	return sk;
}

/*
 * Start tracking a connection. `cls` 0 means it was open before it was first
 * seen: it is classified by its local port, and its parsers wait for a
 * message start. So do those of one that began while the programs were still
 * being attached (req_attaching): its class is known, what it carried so far
 * is not.
 */
static __always_inline struct conn *conn_new(struct sock *sk, u8 cls)
{
	u64 key = (u64)sk;
	u32 zero = 0;
	struct conn *c = bpf_map_lookup_elem(&REQ_SCRATCH_CONN, &zero);

	if (!c)
		return NULL;
	__builtin_memset(c, 0, sizeof(*c));
	c->tgid = cur_pid_tgid() >> 32;
	c->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	c->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (cls && !req_attaching) {
		c->cls = cls;
		c->fresh = 1;
		c->rx.first = 1;
		c->rx.st = HS_START;
		c->tx.st = HS_START;
	} else if (cls) {
		c->cls = cls;
		c->rx.st = HS_UNSYNC;
		c->tx.st = HS_UNSYNC;
	} else {
		struct listen_key lk = {};

		lk.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
		lk.port = c->lport;
		c->cls = bpf_map_lookup_elem(&REQ_LISTEN, &lk) ? CONN_CLIENT : CONN_DOWN;
		c->rx.st = HS_UNSYNC;
		c->tx.st = HS_UNSYNC;
	}
	c->ref.sk = key;
	c->ref.id = __sync_fetch_and_add(&conn_next_id, 1) + 1;
	if (bpf_map_update_elem(&REQ_CONNS, &key, c, BPF_ANY)) {
		bump(REQ_CONN_INSERT_FAILED);
		return NULL;
	}
	return bpf_map_lookup_elem(&REQ_CONNS, &key);
}

/*
 * A read of ciphertext: what it took has been readable since ready_ns, and
 * is the request's the library gives out next. A handshake's records are
 * read the same way and given out to nobody, so the first request's wait
 * starts at its own arrival and not at the handshake's.
 */
static __always_inline void ready_taken(struct conn *c)
{
	if (c->cls != CONN_CLIENT || !c->ready_ns)
		return;
	c->ready_last = c->ready_ns;
	c->ready_ns = 0;
}

/*
 * Since when the bytes a read is giving out were there, once: a TLS
 * library's plaintext is what the last read of ciphertext took, and what
 * arrived since is the next read's.
 */
static __always_inline u64 ready_take(struct conn *c)
{
	u64 ready;

	if (c->tls == 1) {
		ready = c->ready_last;
		c->ready_last = 0;
	} else {
		ready = c->ready_ns;
		c->ready_ns = 0;
	}
	return ready;
}

#endif
