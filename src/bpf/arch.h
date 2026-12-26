/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * What depends on the processor, kernel side: which of a thread's saved
 * registers holds what. One object runs on arm64 and x86-64: which of the
 * two it is on is told by the fields the running kernel's types have
 * (kernel.h), so every function here is both, and nothing else names a
 * register. The user side is src/arch/ (the instructions).
 *
 * - reg_*: the registers that are what they are whatever the program.
 * - c_*: a function following the C register order.
 * - go_*: one following Go's internal ABI (arguments in R0.. on arm64, in
 *   AX, BX, CX, DI, SI on x86-64), whose current g is in R28 / R14.
 */
#ifndef BLAME_ARCH_H
#define BLAME_ARCH_H

/* Where the thread is in its program: at a probe, the probed instruction. */
static __always_inline u64 reg_pc(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->pc))
		return BPF_CORE_READ(regs, pc);
	return BPF_CORE_READ((struct pt_regs___x86 *)regs, ip);
}

/* The stack pointer: the stack grows down, so a call made inside another has a lower one. */
static __always_inline u64 reg_sp(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, sp);
	return BPF_CORE_READ((struct pt_regs___x86 *)regs, sp);
}

/* The frame pointer (arm64 R29, x86-64 BP), in a program that keeps one. */
static __always_inline u64 reg_fp(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, regs[29]);
	return BPF_CORE_READ((struct pt_regs___x86 *)regs, bp);
}

/*
 * At a function's entry, where it returns to: on arm64 the link register.
 * On x86-64 it is the word the stack pointer is at, not a register: 0.
 */
static __always_inline u64 reg_link(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, regs[30]);
	return 0;
}

/* The thread pointer of `task`, which must be current: where its thread-locals are from. */
static __always_inline u64 task_thread_pointer(struct task_struct *task)
{
	if (bpf_core_field_exists(task->thread.uw.tp_value))
		return task->thread.uw.tp_value;
	return ((struct thread_struct___x86 *)&task->thread)->fsbase;
}

/* The n-th argument (0 to 3) of a function following the C register order. */
static __always_inline u64 c_arg(struct pt_regs *regs, int n)
{
	struct pt_regs___x86 *x86 = (struct pt_regs___x86 *)regs;

	if (bpf_core_field_exists(regs->regs)) {
		switch (n) {
		case 0:
			return BPF_CORE_READ(regs, regs[0]);
		case 1:
			return BPF_CORE_READ(regs, regs[1]);
		case 2:
			return BPF_CORE_READ(regs, regs[2]);
		default:
			return BPF_CORE_READ(regs, regs[3]);
		}
	}
	switch (n) {
	case 0:
		return BPF_CORE_READ(x86, di);
	case 1:
		return BPF_CORE_READ(x86, si);
	case 2:
		return BPF_CORE_READ(x86, dx);
	default:
		return BPF_CORE_READ(x86, cx);
	}
}

/*
 * Where a function following the C register order is told to put a result
 * too large for registers, on a machine that has a register for that
 * (arm64, x8): 0 where it has none (x86-64 passes it as the first argument).
 */
static __always_inline u64 c_result_at(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, regs[8]);
	return 0;
}

/* What a function following the C register order returns. */
static __always_inline u64 c_ret(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, regs[0]);
	return BPF_CORE_READ((struct pt_regs___x86 *)regs, ax);
}

/*
 * The n-th argument (0 to 4) of a function of Go's internal ABI at its
 * entry; at a return instruction, its n-th result.
 */
static __always_inline u64 go_arg(struct pt_regs *regs, int n)
{
	struct pt_regs___x86 *x86 = (struct pt_regs___x86 *)regs;

	if (bpf_core_field_exists(regs->regs)) {
		switch (n) {
		case 0:
			return BPF_CORE_READ(regs, regs[0]);
		case 1:
			return BPF_CORE_READ(regs, regs[1]);
		case 2:
			return BPF_CORE_READ(regs, regs[2]);
		case 3:
			return BPF_CORE_READ(regs, regs[3]);
		default:
			return BPF_CORE_READ(regs, regs[4]);
		}
	}
	switch (n) {
	case 0:
		return BPF_CORE_READ(x86, ax);
	case 1:
		return BPF_CORE_READ(x86, bx);
	case 2:
		return BPF_CORE_READ(x86, cx);
	case 3:
		return BPF_CORE_READ(x86, di);
	default:
		return BPF_CORE_READ(x86, si);
	}
}

/* The g of the goroutine whose registers these are, in Go code. */
static __always_inline u64 go_g(struct pt_regs *regs)
{
	if (bpf_core_field_exists(regs->regs))
		return BPF_CORE_READ(regs, regs[28]);
	return BPF_CORE_READ((struct pt_regs___x86 *)regs, r14);
}

#endif
