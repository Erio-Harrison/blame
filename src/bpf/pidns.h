/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Pids as the agent's PID namespace numbers them.
 *
 * bpf_get_current_pid_tgid() answers in the kernel's initial namespace.
 * An agent in another one (a WSL2 distribution, a container without the
 * host's PID namespace) knows the same processes by other numbers: those
 * of its procfs, of --pid, of the probes it attaches. So every pid that
 * user space hands in or is handed comes from cur_pid_tgid().
 *
 * User space sets the namespace from /proc/self/ns/pid; ino 0 means it is
 * the initial one, and the constant lets the verifier drop the other branch.
 * A task in a namespace under that one (a container's) has a number in it
 * too. A task outside it has none: 0, which is never a traced process.
 *
 * Pids read from a task_struct other than current (the scheduler hooks)
 * stay in the initial namespace. They only index the kernel side's own
 * tables, and are never compared with these.
 */
#ifndef BLAME_PIDNS_H
#define BLAME_PIDNS_H

const volatile u64 pidns_dev = 0;
const volatile u64 pidns_ino = 0;

/* Namespaces deep a task may be for its number in the agent's to be found. */
#define PIDNS_DEPTH 8

/* `pid`'s number in the agent's namespace; 0: it has none. */
static __always_inline u32 pidns_nr(struct pid *pid)
{
	void *numbers = (void *)pid + bpf_core_field_offset(struct pid, numbers);
	unsigned int level, i;

	if (!pid)
		return 0;
	level = BPF_CORE_READ(pid, level);
	for (i = 0; i < PIDNS_DEPTH && i <= level; i++) {
		void *upid = numbers + i * bpf_core_type_size(struct upid);
		struct pid_namespace *ns = NULL;
		int nr = 0;

		if (bpf_probe_read_kernel(&ns, sizeof(ns),
					  upid + bpf_core_field_offset(struct upid, ns)))
			return 0;
		if (BPF_CORE_READ(ns, ns.inum) != (u32)pidns_ino)
			continue;
		bpf_probe_read_kernel(&nr, sizeof(nr),
				      upid + bpf_core_field_offset(struct upid, nr));
		return nr;
	}
	return 0;
}

/*
 * The current task is not in the agent's namespace itself, which is all
 * bpf_get_ns_current_pid_tgid() answers for. In one under it (a container
 * started from a WSL2 distribution, or from the container the agent is in)
 * it has a number in the agent's all the same, the one the agent's procfs
 * shows: among those of its struct pid. A global function: the verifier
 * checks it once, not at each of the places that call it.
 */
__noinline u64 pidns_nested(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 tgid = pidns_nr(BPF_CORE_READ(task, group_leader, thread_pid));

	if (!tgid)
		return 0;
	return ((u64)tgid << 32) | pidns_nr(BPF_CORE_READ(task, thread_pid));
}

static __always_inline u64 cur_pid_tgid(void)
{
	struct bpf_pidns_info ns;

	if (!pidns_ino)
		return bpf_get_current_pid_tgid();
	if (bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, &ns, sizeof(ns)))
		return pidns_nested();
	return ((u64)ns.tgid << 32) | ns.pid;
}

#endif
