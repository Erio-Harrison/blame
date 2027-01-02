/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Go keeps the running goroutine `g` in a register (R28 on arm64, R14 on
 * x86_64). On the scheduler's or the signal stack that is g0 or gsignal, and
 * the goroutine the thread carries is m.curg; none means the thread is idle
 * or in the scheduler. The field offsets depend on the Go version and come
 * from user space (runtime/go.rs).
 */
#ifndef BLAME_RUNTIME_GO_H
#define BLAME_RUNTIME_GO_H

/*
 * Go: what is read from a binary for its probes to look up. All of it is the
 * binary's (link-time addresses, and what its version's wait reasons are),
 * so it is kept once for each binary, under the number the agent gave it
 * (proc_cfg.go_bin), not for each process: of one binary's 50 processes
 * each had its own 1400 goroutine starts, and the 47th did not fit. The
 * agent deletes a binary's when the last process that runs it is gone.
 */
/* A link-time address in a Go binary. */
struct go_addr_key {
	u64 addr;
	u32 bin;
	u32 _pad;
};

/* Not read: no m of the thread is known. */
#define GO_GOID_UNKNOWN (~0ULL)

/*
 * runtime.execute writes the goroutine into its thread's memory within its
 * first instructions (mp.curg = gp, after the stack check): this many bytes
 * of code are more than those.
 */
#define GO_EXECUTE_HEAD 256

/*
 * Where a thread caught anywhere is in its program; `task` must be current.
 * On its way back from a probe it may be nowhere in it: the kernel steps the
 * instruction the probe stands on in a page of its own, and the thread's pc
 * is there for that one instruction (on x86 the first of runtime.execute is
 * stepped so). Where that instruction is in the program is what the kernel
 * keeps meanwhile.
 * A thread taken off its CPU right after runtime.execute's probe, which is
 * when one short of CPU is, was caught there and not in runtime.execute's
 * first instructions: memory named no goroutine yet, the goroutine was taken
 * off the thread, and what it did until it parked was nobody's, the call it
 * wrote for its request too.
 */
static __always_inline u64 go_user_pc(struct task_struct *task)
{
	if (bpf_core_field_exists(task->utask) &&
	    bpf_core_field_exists(task->utask->active_uprobe) &&
	    bpf_core_field_exists(task->utask->vaddr) && BPF_CORE_READ(task, utask, active_uprobe))
		return BPF_CORE_READ(task, utask, vaddr);
	return reg_pc((struct pt_regs *)bpf_task_pt_regs(task));
}

/*
 * A thread's number as its own process sees it, gettid(): what Go's runtime
 * writes into the m it gives the thread (m.procid, set in minit, the field
 * before m.gsignal in every version from 1.18 to 1.27).
 */
static __always_inline u32 go_tid(u32 *known, struct task_struct *task)
{
	struct pid *pid;
	u32 level;
	int nr = 0;

	if (*known)
		return *known;
	pid = BPF_CORE_READ(task, thread_pid);
	level = BPF_CORE_READ(pid, level);
	bpf_probe_read_kernel(&nr, sizeof(nr),
			      (void *)pid + bpf_core_field_offset(struct pid, numbers) +
				      (u64)level * bpf_core_type_size(struct upid) +
				      bpf_core_field_offset(struct upid, nr));
	*known = nr;
	return nr;
}

/*
 * Whether the register Go keeps the running g in holds a g of this thread's
 * m right now, by the m naming the thread; the m is kept if so. It does not
 * always: C code may use the register for something else for a while (the
 * vDSO's clock functions do, and in a program linked with libc so does
 * pthread_create, by which Go's runtime makes its threads there), and a new
 * thread starts with what the thread that made it had there, which may be
 * that one's g. `own_m`, `own_tid`: where the thread's carrier keeps them;
 * `regs`: the thread's in user space; `task` must be current.
 */
static __always_inline bool go_m_seen(const struct proc_cfg *cfg, u64 *own_m, u32 *own_tid,
				      struct task_struct *task, struct pt_regs *regs)
{
	u64 g = go_g(regs), m, tid = go_tid(own_tid, task);

	m = g ? user_u64(g + cfg->go_g_m) : 0;
	if (!m || !tid || user_u64(m + cfg->go_m_gsignal - 8) != tid)
		return false;
	*own_m = m;
	return true;
}

/*
 * The id of the goroutine `task` is running, as its m says; 0 = none;
 * GO_GOID_UNKNOWN when no m of the thread is known, which is not "none":
 * the register does not lead to one right now (go_m_seen) and none was seen
 * before, as on a thread that has run no Go code yet, or one that is not
 * the runtime's (a C library's own). Once its m is known the register is
 * not needed: the m is the thread's for as long as it names it. Nothing is
 * counted here as not holding together: wrong offsets and foreign code look
 * the same from here, and are told apart where the runtime's own code is
 * known to run (up_go_execute). `task` must be current.
 */
static __always_inline u64 go_goid(const struct proc_cfg *cfg, u64 *own_m, u32 *own_tid,
				   struct task_struct *task)
{
	u64 m, curg;

	if (!go_m_seen(cfg, own_m, own_tid, task, (struct pt_regs *)bpf_task_pt_regs(task))) {
		m = *own_m;
		if (!m || user_u64(m + cfg->go_m_gsignal - 8) != *own_tid)
			return GO_GOID_UNKNOWN;
	}
	curg = user_u64(*own_m + cfg->go_m_curg);
	return curg ? user_u64(curg + cfg->go_g_goid) : 0;
}

#endif
