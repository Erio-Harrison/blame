package main

// How long a file call took, by a clock read inside the call.
//
// A goroutine that comes back from a blocking call has given up its P: it
// runs again only once the scheduler has one for it, and a clock read in
// Go after the call includes that wait, which is not time in the call (with
// two Ps and handlers that compute, 11% more over a run, 6 to 12 ms on
// single requests when several flushes come back together). So the clock is
// read where the call is: between the runtime's entersyscall and
// exitsyscall, which is all syscall.Syscall is, by a raw clock_gettime.
// The goroutine gives up its P exactly as in os.File's own calls.

import (
	"syscall"
	"unsafe"
	_ "unsafe" // go:linkname
)

//go:linkname runtimeEntersyscall runtime.entersyscall
func runtimeEntersyscall()

//go:linkname runtimeExitsyscall runtime.exitsyscall
func runtimeExitsyscall()

const clockMonotonic = 1

// inCall makes the system call and writes the time at its return to `at`
// (a stack does not move while its goroutine is in a call). Nothing between entersyscall and
// exitsyscall may grow the stack: the raw calls are assembly that does not.
//
//go:nosplit
func inCall(trap, a1, a2, a3 uintptr, at *syscall.Timespec) (uintptr, syscall.Errno) {
	runtimeEntersyscall()
	r, _, e := syscall.RawSyscall(trap, a1, a2, a3)
	syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(at)), 0)
	runtimeExitsyscall()
	return r, e
}

func monotonic() int64 {
	var ts syscall.Timespec
	syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

// writeAndSync appends `b` to the file and flushes it, as f.Write and
// f.Sync would, and returns the time spent in the two calls, in ns.
func writeAndSync(fd uintptr, b []byte) uint64 {
	at := new(syscall.Timespec)
	var in int64
	for len(b) > 0 {
		t0 := monotonic()
		n, e := inCall(syscall.SYS_WRITE, fd, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), at)
		in += at.Nano() - t0
		if e == syscall.EINTR {
			continue
		}
		if e != 0 || n == 0 {
			break
		}
		b = b[n:]
	}
	for {
		t0 := monotonic()
		_, e := inCall(syscall.SYS_FSYNC, fd, 0, 0, at)
		in += at.Nano() - t0
		if e != syscall.EINTR {
			break
		}
	}
	return uint64(in)
}
