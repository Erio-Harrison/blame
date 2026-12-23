// An HTTP/1.1 server on net/http that knows the answer, for the Go runtime
// adapter: it writes the same log as http_truth.c (one record per request:
// first byte read, last byte written, time spent computing, time parked), so
// `blame` can be checked against it with http_check.py.
//
//	go_truth PORT LOGFILE [-b BACKEND_PORT] [-p GOMAXPROCS]
//
// With TLS_CERT and TLS_KEY set (PEM files), it serves HTTPS. With -h2 1 it
// serves HTTP/2 instead and logs otherwise (h2.go).
//
// Query parameters: size=N body bytes, cpu=US spin, sleep=US (time.Sleep: the
// goroutine parks, its thread goes on to other goroutines), d=US (a call to
// the backend, an http_truth server, on a connection of the goroutine's own),
// dp=US (the same call made with net/http's client, on a connection of its
// pool: another goroutine writes the request, a third reads the answer),
// cpu2=US spin after those, in that order. alloc=KB, after cpu: short-lived
// memory, for the garbage collector to have work (not logged).
//
// Parking, after sleep and before d: pch=US waits on a channel a timer closes US
// later, pmu=US for a mutex a timer unlocks US later. For requests that
// sleep, call the backend or do these, a record (type 4) holds how long the
// goroutine waited on each: channel, mutex, sleep, network.
//
// Spawned goroutines, before cpu2: kids=N goroutines, each spinning kcpu=US
// and, with kfsync=KB, appending KB to a file and flushing it to disk; with
// knest=1 each starts one more that does the same. The handler waits for
// them all. bg=US starts one more that waits 5 ms, then spins US: after the
// response, so none of it is the request's, unless the handler was kept
// from answering that long (its goroutine waiting to be run behind others):
// what that one had computed when the response was written is counted with
// the spawned goroutines' CPU, as it happened. For such requests a second
// record (type 3) holds what the spawned goroutines did: the CPU of their
// spins, their write-and-flush time, and how many were started.
//
// Work behind a channel, after the spawned goroutines: wsleep=US, wdisk=KB,
// wdown=US hand a job to one of the goroutines started with the server (not
// by the request) and wait on a channel for its answer; that goroutine
// sleeps US, appends KB to a file and flushes it to disk, or calls the
// backend for US on a connection of its own. The handler's wait is a wait on
// a channel (in the type 4 record); a record of type 7 holds how long the
// goroutine it waited for was flushing, asleep and waiting for the backend.
//
// rbody=1, on a request with a body: one of those goroutines reads the body
// from the client while the handler waits on a channel for it to have read
// it all (as Go's reverse proxy has its transport's goroutine read the body
// it forwards). Both are the request's own then, and both wait: the request
// waits for the client, which the type 4 record says (network).
//
// A handler that is not back when its request ends, last: hsleep=US starts a
// goroutine that sleeps US, then writes and flushes the response itself, and the handler
// waits on a channel for it to be done (a streaming handler does so with the
// goroutine it hands its stream to). The records are those of work behind a
// channel: the handler's wait on the channel up to the response, and the
// sleep of the goroutine it waited for; and that goroutine counts as spawned.
//
// The CPU logged for a request that spins is all its handler's goroutine
// took from the request's first data to the response's last write, not the
// spins alone (see meter); 0 for a request that does not spin. alloc= is
// left out of it, as the collector's.
//
// Wall clock readings go through the vDSO, and the threads' CPU clocks and
// ids are read without the scheduler knowing, so the server makes no
// blocking system calls beyond the ones net/http makes anyway. The log is
// written on SIGTERM or SIGINT.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	recReq  = 1
	recHelp = 3
	recPark = 4
	// What the goroutine the handler waited for on a channel was waiting for.
	recBehind = 7
	// Says of the whole log: its CPU figures are how long the handlers
	// spun, by the clock, not what the kernel counted for their threads
	// (which has the interrupts their CPUs handled meanwhile in it). No
	// longer written: the spins are timed by the threads' CPU clocks.
	recCPUSpin = 8
	fDown      = 8
)

// struct rec of http_truth.c.
type rec struct {
	Type, Label uint8
	Flags       uint16
	Tid         uint32
	T0, T1      uint64
	Port, Seq   uint32
	CPU, Blk    uint64
	TDeq, TDown uint64
	TidRead     uint32
	Outstanding uint32
}

var (
	base       time.Time
	bootAtBase int64
	logMu      sync.Mutex
	logRecs    []rec
	connsMu    sync.Mutex
	conns      = map[*conn]struct{}{}
	backend    string
	body       = bytes.Repeat([]byte("x"), 1<<20)
	logPath    string
	syncFiles  = sync.Pool{New: func() any {
		f, err := os.CreateTemp(filepath.Dir(logPath), filepath.Base(logPath)+".sync")
		if err != nil {
			panic(err)
		}
		os.Remove(f.Name())
		return f
	}}
)

// CLOCK_BOOTTIME, the clock the kernel side stamps events with.
func now() uint64 { return uint64(bootAtBase + int64(time.Since(base))) }

func bootClock() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

// What the handler did for the request being answered.
type work struct {
	cpu, blk, tdeq, tdown uint64
	down                  bool
	// It spun: its CPU is worth comparing.
	computes bool
	// What the goroutines it spawned did; spawned 0: none.
	helpCPU, helpIO, spawned uint64
	// How long the handler's goroutine waited, by why; parked: any of these.
	parkChan, parkSync, parkSleep, parkNet uint64
	parked                                 bool
	// What the worker it waited for on a channel waited for; behind: any.
	behindDisk, behindSleep, behindDown uint64
	behind                              bool
}

// Work for one of the goroutines started with the server, and its answer:
// how long it was flushing to disk, asleep, waiting for the backend.
type job struct {
	sleepUS, diskKB, downUS int
	// A request's body to read to its end.
	body  io.Reader
	reply chan [3]uint64
}

// More workers than the load has connections: a job never waits for one.
const workers = 64

var jobs = make(chan job)

func worker() {
	var down net.Conn
	for j := range jobs {
		var did [3]uint64
		if j.body != nil {
			io.Copy(io.Discard, j.body)
		}
		if j.diskKB > 0 {
			f := syncFiles.Get().(*os.File)
			// The write too: it waits for the disk when too much is yet to be written out.
			t0 := time.Now()
			f.Write(body[:j.diskKB*1024])
			f.Sync()
			did[0] = uint64(time.Since(t0))
			syncFiles.Put(f)
		}
		if j.sleepUS > 0 {
			t0 := time.Now()
			time.Sleep(time.Duration(j.sleepUS) * time.Microsecond)
			did[1] = uint64(time.Since(t0))
		}
		if j.downUS > 0 && backend != "" {
			t0 := time.Now()
			if callOn(&down, j.downUS, nil) {
				did[2] = uint64(time.Since(t0))
			}
		}
		j.reply <- did
	}
}

// What a spawned goroutine does; it adds what it did to `did`.
func kid(did *work, mu *sync.Mutex, cpu, fsyncKB int, nest bool) {
	var child sync.WaitGroup
	if nest {
		mu.Lock()
		did.spawned++
		mu.Unlock()
		child.Add(1)
		go func() {
			defer child.Done()
			kid(did, mu, cpu, fsyncKB, false)
		}()
	}
	c := spin(cpu)
	var io uint64
	if fsyncKB > 0 {
		f := syncFiles.Get().(*os.File)
		var inKernel uint64
		io, inKernel = writeAndSync(f.Fd(), body[:fsyncKB*1024])
		// The CPU the write and the flush took is the goroutine's too.
		c += inKernel
		syncFiles.Put(f)
	}
	child.Wait()
	mu.Lock()
	did.helpCPU += c
	did.helpIO += io
	mu.Unlock()
}

// A client connection that notes when requests start and responses end. A
// request starts at the first read that brings data after the previous
// response; that response ended at the last write before it.
type conn struct {
	net.Conn
	mu        sync.Mutex
	port, seq uint32
	start     uint64
	// Written by the handler's goroutine, read by whoever ends the request:
	// atomic, so that the handler takes no lock of the server's own while
	// it answers (it would be a wait the log does not show).
	lastWrite uint64
	// The handler has returned: the next data is a new request.
	answered bool
	open     bool
	done     work
	// How far the goroutine a bg= request left behind has come (a *uint64,
	// nil for none), and how far it had come at the response's last write:
	// that much of its work was the request's.
	bg        atomic.Value
	bgAtWrite uint64
	// The thread the request's first data was read on and its CPU clock
	// then (no thread if a handler was still running: the read was not its
	// goroutine's), the handler's meter while there is one, and the CPU the
	// handler's goroutine had taken at the response's last write.
	readTid, readCPU int64
	inHandler        int32
	own              atomic.Pointer[meter]
	cpuAtWrite       uint64
	down             net.Conn
	// Records of the requests it has carried.
	recs []rec
}

func (c *conn) finish() {
	if !c.answered {
		return
	}
	cpu := atomic.SwapUint64(&c.cpuAtWrite, 0)
	c.own.Store(nil)
	if !c.done.computes {
		cpu = 0
	} else if cpu == 0 {
		cpu = c.done.cpu
	}
	r := rec{Type: recReq, T0: c.start, T1: atomic.LoadUint64(&c.lastWrite), Port: c.port, Seq: c.seq,
		CPU: cpu, Blk: c.done.blk, TDeq: c.done.tdeq, TDown: c.done.tdown}
	if c.done.down {
		r.Flags = fDown
	}
	// Kept with the connection, under its own lock: a log shared by all
	// connections would make every request that starts while it grows wait
	// on its lock, a wait the log itself does not show.
	c.recs = append(c.recs, r)
	if c.done.parked {
		c.recs = append(c.recs, rec{Type: recPark, Port: c.port, Seq: c.seq,
			CPU: c.done.parkChan, Blk: c.done.parkSync, TDeq: c.done.parkSleep, TDown: c.done.parkNet})
	}
	if c.done.behind {
		c.recs = append(c.recs, rec{Type: recBehind, Port: c.port, Seq: c.seq,
			CPU: c.done.behindDisk, Blk: c.done.behindSleep, TDeq: c.done.behindDown})
	}
	if c.done.spawned > 0 {
		c.recs = append(c.recs, rec{Type: recHelp, Port: c.port, Seq: c.seq,
			CPU: c.done.helpCPU + atomic.SwapUint64(&c.bgAtWrite, 0), Blk: c.done.helpIO, TDeq: c.done.spawned})
	}
	c.bg.Store((*uint64)(nil))
	c.seq++
	c.answered = false
	c.open = false
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		ts := now()
		tid, cpu := int64(0), int64(0)
		if atomic.LoadInt32(&c.inHandler) == 0 {
			tid, cpu = gettid(), threadCPU()
		}
		c.mu.Lock()
		c.finish()
		if !c.open {
			c.open = true
			c.start = ts
			atomic.StoreInt64(&c.readCPU, cpu)
			atomic.StoreInt64(&c.readTid, tid)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	ts := now()
	atomic.StoreUint64(&c.lastWrite, ts)
	if p, _ := c.bg.Load().(*uint64); p != nil {
		atomic.StoreUint64(&c.bgAtWrite, atomic.LoadUint64(p))
	}
	if m := c.own.Load(); m != nil {
		atomic.StoreUint64(&c.cpuAtWrite, m.soFar())
	}
	return n, err
}

func (c *conn) Close() error {
	c.mu.Lock()
	c.finish()
	if c.down != nil {
		c.down.Close()
	}
	c.mu.Unlock()
	// Under connsMu, as the SIGTERM writer takes it: a connection is either
	// still in conns or its records are already in logRecs.
	connsMu.Lock()
	delete(conns, c)
	logMu.Lock()
	logRecs = append(logRecs, c.recs...)
	logMu.Unlock()
	connsMu.Unlock()
	return c.Conn.Close()
}

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := &conn{Conn: raw, port: uint32(raw.RemoteAddr().(*net.TCPAddr).Port)}
	connsMu.Lock()
	conns[c] = struct{}{}
	connsMu.Unlock()
	return c, nil
}

type connKey struct{}

// net/http's client as a service would use it: connections kept and shared.
var pooled = &http.Client{Transport: &http.Transport{MaxIdleConns: 256, MaxIdleConnsPerHost: 256}}

// One call to the backend through the pooled client; false if it failed.
func pooledCall(us int) bool {
	resp, err := pooled.Get(fmt.Sprintf("http://%s/x?sleep=%d&size=100", backend, us))
	if err != nil {
		return false
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return err == nil
}

// One call to the backend on `*down`, dialled if it is not there yet.
// `own`, if there is one, stops counting while the answer is read: a wait.
func callOn(down *net.Conn, us int, own *meter) bool {
	if *down == nil {
		d, err := net.Dial("tcp", backend)
		if err != nil {
			return false
		}
		*down = d
	}
	if _, err := fmt.Fprintf(*down, "GET /x?sleep=%d&size=100 HTTP/1.1\r\nHost: b\r\n\r\n", us); err != nil {
		return false
	}
	buf := make([]byte, 0, 4096)
	for {
		if own != nil {
			own.pause()
		}
		n, err := (*down).Read(buf[len(buf):cap(buf)])
		if own != nil {
			own.resume()
		}
		if n <= 0 || err != nil {
			return false
		}
		buf = buf[:len(buf)+n]
		head := bytes.Index(buf, []byte("\r\n\r\n"))
		if head < 0 {
			continue
		}
		length := 0
		if at := bytes.Index(buf[:head], []byte("Content-Length: ")); at >= 0 {
			rest := buf[at+16 : head]
			if end := bytes.IndexByte(rest, '\r'); end >= 0 {
				rest = rest[:end]
			}
			length, _ = strconv.Atoi(string(rest))
		}
		if len(buf) >= head+4+length {
			return true
		}
	}
}

func param(r *http.Request, name string) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return -1
	}
	return v
}

// Compute for `us` microseconds of the thread's CPU, as the kernel counts
// it; the CPU it took. On one thread throughout (locked to it), so that the
// thread's CPU clock is the goroutine's: preempted (the garbage collector
// takes goroutines off in the middle of a spin), the goroutine leaves the
// thread asleep, not running another goroutine. Not by the wall clock with
// its gaps left out: on a virtual machine the host takes the CPU from under
// a running thread for 100 to 400 us at a time, which the kernel (and so the
// agent, and Go's own tracer) counts as the thread's, and those gaps were
// left out with the waits for a thread.
func spin(us int) uint64 { return spinInto(us, nil) }

// The same, saying in `done` how far it has come (ns of CPU), for whoever
// wants to know while it runs.
func spinInto(us int, done *uint64) uint64 {
	if us <= 0 {
		return 0
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	want := int64(us) * 1000
	start := threadCPU()
	for {
		d := threadCPU() - start
		if done != nil {
			atomic.StoreUint64(done, uint64(d))
		}
		if d >= want {
			return uint64(d)
		}
	}
}

// The current thread's CPU time, in ns: no call into the scheduler, which a
// spin must not make.
func threadCPU() int64 {
	var ts syscall.Timespec
	syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, clockThreadCPU, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

func gettid() int64 {
	tid, _, _ := syscall.RawSyscall(syscall.SYS_GETTID, 0, 0, 0)
	return int64(tid)
}

// The CPU a handler's goroutine takes for its request, all of it and not
// only its spins: reading the request's head, the calls it makes into the
// kernel, starting goroutines and writing the response are the request's
// CPU as much, some 60 to 120 us a request. By the thread's CPU clock, the
// goroutine locked to its thread while it counts (see spin); it lets go of
// the thread around each wait, as a goroutine that waits does. Before the
// handler and after it the goroutine is net/http's and is not locked: what
// the thread took then is counted if the goroutine is still on the thread,
// and it does not wait between its request's first data and the handler,
// nor between the handler and the response.
type meter struct {
	tid, last int64
	total     uint64
	// What the thread takes since `last` is the goroutine's.
	counting bool
}

// The handler starts: with what its thread took since the request was read.
func (m *meter) enter(c *conn) {
	runtime.LockOSThread()
	m.tid, m.last, m.counting = gettid(), threadCPU(), true
	if atomic.LoadInt64(&c.readTid) == m.tid {
		m.total = uint64(m.last - atomic.LoadInt64(&c.readCPU))
	}
}

// Before a wait, and after it.
func (m *meter) pause() {
	m.total += uint64(threadCPU() - m.last)
	m.counting = false
	runtime.UnlockOSThread()
}

func (m *meter) resume() {
	runtime.LockOSThread()
	m.tid, m.last, m.counting = gettid(), threadCPU(), true
}

// The handler returns: the thread goes on counting, for the response
// net/http writes next.
func (m *meter) leave() {
	now := threadCPU()
	m.total += uint64(now - m.last)
	m.last = now
	runtime.UnlockOSThread()
}

// What the goroutine has taken so far, asked by whoever writes the response.
func (m *meter) soFar() uint64 {
	if m.counting && gettid() == m.tid {
		return m.total + uint64(threadCPU()-m.last)
	}
	return m.total
}

// Where alloc= keeps its last pieces, so the compiler cannot drop them.
var allocSink atomic.Pointer[[][]byte]

func handle(w http.ResponseWriter, r *http.Request) {
	c := r.Context().Value(connKey{}).(*conn)
	var did work
	own := new(meter)
	atomic.StoreInt32(&c.inHandler, 1)
	defer atomic.StoreInt32(&c.inHandler, 0)
	own.enter(c)
	c.own.Store(own)
	did.computes = spin(param(r, "cpu")) > 0
	// Allocates KB of short-lived memory in 1 KB pieces: with a small GOGC
	// the goroutine helps the garbage collector, and waits for a cycle to
	// end, with no wait of its own. Not logged: what the collector took is
	// the runtime's, not this server's to know.
	if kb := param(r, "alloc"); kb > 0 {
		own.pause()
		pieces := make([][]byte, 0, kb)
		for i := 0; i < kb; i++ {
			pieces = append(pieces, make([]byte, 1024))
		}
		allocSink.Store(&pieces)
		own.resume()
	}
	if us := param(r, "sleep"); us > 0 {
		own.pause()
		t0 := time.Now()
		time.Sleep(time.Duration(us) * time.Microsecond)
		did.blk += uint64(time.Since(t0))
		did.parkSleep += uint64(time.Since(t0))
		did.parked = true
		own.resume()
	}
	// Waits on a channel that a timer closes US later.
	if us := param(r, "pch"); us > 0 {
		ch := make(chan struct{})
		time.AfterFunc(time.Duration(us)*time.Microsecond, func() { close(ch) })
		own.pause()
		t0 := time.Now()
		<-ch
		did.parkChan += uint64(time.Since(t0))
		did.parked = true
		own.resume()
	}
	// Waits for a mutex that a timer unlocks US later.
	if us := param(r, "pmu"); us > 0 {
		var m sync.Mutex
		m.Lock()
		time.AfterFunc(time.Duration(us)*time.Microsecond, m.Unlock)
		own.pause()
		t0 := time.Now()
		m.Lock()
		did.parkSync += uint64(time.Since(t0))
		did.parked = true
		own.resume()
	}
	if us := param(r, "d"); us >= 0 && backend != "" {
		did.down = true
		did.tdeq = now()
		if callOn(&c.down, us, own) {
			did.tdown = now()
			did.blk += did.tdown - did.tdeq
			did.parkNet += did.tdown - did.tdeq
			did.parked = true
		}
	}
	if us := param(r, "dp"); us >= 0 && backend != "" {
		did.down = true
		own.pause()
		did.tdeq = now()
		if pooledCall(us) {
			did.tdown = now()
			did.blk += did.tdown - did.tdeq
		}
		own.resume()
	}
	if n := param(r, "kids"); n > 0 {
		var all sync.WaitGroup
		var mu sync.Mutex
		cpu, fsyncKB, nest := param(r, "kcpu"), param(r, "kfsync"), param(r, "knest") > 0
		for i := 0; i < n; i++ {
			mu.Lock()
			did.spawned++
			mu.Unlock()
			all.Add(1)
			go func() {
				defer all.Done()
				kid(&did, &mu, cpu, fsyncKB, nest)
			}()
		}
		own.pause()
		all.Wait()
		own.resume()
	}
	if sl, kb, dn := param(r, "wsleep"), param(r, "wdisk"), param(r, "wdown"); sl > 0 || kb > 0 || dn > 0 {
		j := job{sleepUS: sl, diskKB: kb, downUS: dn, reply: make(chan [3]uint64)}
		own.pause()
		t0 := time.Now()
		jobs <- j
		got := <-j.reply
		did.parkChan += uint64(time.Since(t0))
		did.parked = true
		own.resume()
		did.behindDisk, did.behindSleep, did.behindDown = got[0], got[1], got[2]
		did.behind = true
	}
	if param(r, "rbody") > 0 {
		j := job{body: r.Body, reply: make(chan [3]uint64)}
		own.pause()
		t0 := time.Now()
		jobs <- j
		<-j.reply
		did.parkNet += uint64(time.Since(t0))
		did.parked = true
		own.resume()
	}
	if us := param(r, "bg"); us > 0 {
		did.spawned++
		came := new(uint64)
		c.bg.Store(came)
		go func() {
			time.Sleep(5 * time.Millisecond)
			spinInto(us, came)
		}()
	}
	if spin(param(r, "cpu2")) > 0 {
		did.computes = true
	}
	size := param(r, "size")
	if size < 0 {
		size = 64
	}
	if size > len(body) {
		size = len(body)
	}
	w.Header().Set("Content-Length", strconv.Itoa(size))
	if us := param(r, "hsleep"); us > 0 {
		done := make(chan struct{})
		did.spawned++
		// Its CPU up to here: the response is another goroutine's to write.
		own.pause()
		did.cpu = own.total
		t0 := time.Now()
		go func() {
			time.Sleep(time.Duration(us) * time.Microsecond)
			// What the handler waited, as far as the request goes: up to its answer.
			did.behindSleep = uint64(time.Since(t0))
			did.parkChan += uint64(time.Since(t0))
			did.parked, did.behind = true, true
			c.mu.Lock()
			c.done = did
			c.answered = true
			c.mu.Unlock()
			w.Write(body[:size])
			// Out now, not when the handler returns: the request is over with the handler still waiting.
			w.(http.Flusher).Flush()
			close(done)
		}()
		<-done
		return
	}
	// The one lock of the server's own the handler takes: a wait for it is a
	// wait on a sync primitive like the others.
	t0 := time.Now()
	c.mu.Lock()
	if waited := uint64(time.Since(t0)); did.parked {
		did.parkSync += waited
	}
	did.cpu = own.soFar()
	c.done = did
	c.answered = true
	c.mu.Unlock()
	w.Write(body[:size])
	own.leave()
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "h2load" {
		h2load(os.Args[2:])
		return
	}
	h2 := false
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: go_truth PORT LOGFILE [-b BACKEND_PORT] [-p GOMAXPROCS] [-h2 1]")
		os.Exit(2)
	}
	for i := 3; i+1 < len(os.Args); i += 2 {
		switch os.Args[i] {
		case "-b":
			backend = "127.0.0.1:" + os.Args[i+1]
		case "-p":
			n, _ := strconv.Atoi(os.Args[i+1])
			runtime.GOMAXPROCS(n)
		case "-h2":
			h2 = true
		}
	}
	logPath = os.Args[2]
	bootAtBase, base = bootClock(), time.Now()

	for i := 0; i < workers; i++ {
		go worker()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		if h2 {
			writeH2Log(os.Args[2])
			os.Exit(0)
		}
		connsMu.Lock()
		logMu.Lock()
		for c := range conns {
			c.mu.Lock()
			c.finish()
			logRecs = append(logRecs, c.recs...)
			c.mu.Unlock()
		}
		connsMu.Unlock()
		var out bytes.Buffer
		binary.Write(&out, binary.LittleEndian, logRecs)
		os.WriteFile(os.Args[2], out.Bytes(), 0o644)
		os.Exit(0)
	}()

	l, err := net.Listen("tcp", "127.0.0.1:"+os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// HTTP/2 (h2.go): its handlers keep the log themselves.
	if h2 {
		serveH2(l)
	}
	// With TLS_CERT and TLS_KEY: HTTPS. The connection the log is kept by
	// wraps the TLS one, so that a request starts when its plaintext is read
	// and ends when its answer is handed to TLS, as without TLS.
	if crt := os.Getenv("TLS_CERT"); crt != "" {
		cert, err := tls.LoadX509KeyPair(crt, os.Getenv("TLS_KEY"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(handle),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	srv.Serve(listener{l})
}
