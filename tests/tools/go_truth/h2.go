//go:build go1.24

package main

// HTTP/2 as net/http serves it: `go_truth PORT LOGFILE -h2 1`, by prior
// knowledge in the clear or, with TLS_CERT and TLS_KEY, negotiated over
// TLS. And a load for it: `go_truth h2load BASE CONNS STREAMS SECS PATHS`.
//
// net/http reads a connection in one goroutine, starts one per request for
// the handler and writes the response in others, so nothing is told by the
// connection as it is over HTTP/1. The handler logs what it did itself, by
// the trace id the load gives every request, one line a request:
//
//	H TRACE PATH cpu=NS sleep=NS chan=NS sync=NS wg=NS kids=N kidcpu=NS body=NS goid=N
//
// cpu: what the handler's goroutine took up to its response (see meter),
// sleep/chan/sync: how long it was in time.Sleep, waited on a channel a
// timer closes and for a mutex a timer unlocks (sleep=US, pch=US, pmu=US),
// wg: how long it waited for the goroutines it spawned (kids=N, each
// spinning kcpu=US), kidcpu: what those took, body: how long it read the
// request's body, after the first spin, goid: the handler goroutine's number. The body is size=N bytes,
// rep=N times over.

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type h2rec struct {
	trace, path                                     string
	cpu, sleep, ch, sync, wg, kids, kid, body, goid uint64
}

// What the handlers did: handed over without waiting, kept by one goroutine.
var (
	h2recs = make(chan h2rec, 1<<16)
	h2kept []h2rec
	h2mu   sync.Mutex
)

func handleH2(w http.ResponseWriter, r *http.Request) {
	own := new(meter)
	own.resume()
	rec := h2rec{path: r.URL.Path, goid: goid()}
	if tp := r.Header.Get("traceparent"); len(tp) >= 35 {
		rec.trace = tp[3:35]
	}
	spin(param(r, "cpu"))
	if r.ContentLength != 0 {
		own.pause()
		t0 := time.Now()
		io.Copy(io.Discard, r.Body)
		rec.body = uint64(time.Since(t0))
		own.resume()
	}
	if us := param(r, "sleep"); us > 0 {
		own.pause()
		t0 := time.Now()
		time.Sleep(time.Duration(us) * time.Microsecond)
		rec.sleep = uint64(time.Since(t0))
		own.resume()
	}
	if us := param(r, "pch"); us > 0 {
		ch := make(chan struct{})
		time.AfterFunc(time.Duration(us)*time.Microsecond, func() { close(ch) })
		own.pause()
		t0 := time.Now()
		<-ch
		rec.ch = uint64(time.Since(t0))
		own.resume()
	}
	if us := param(r, "pmu"); us > 0 {
		var m sync.Mutex
		m.Lock()
		time.AfterFunc(time.Duration(us)*time.Microsecond, m.Unlock)
		own.pause()
		t0 := time.Now()
		m.Lock()
		rec.sync = uint64(time.Since(t0))
		own.resume()
	}
	if n := param(r, "kids"); n > 0 {
		var all sync.WaitGroup
		cpu := param(r, "kcpu")
		for i := 0; i < n; i++ {
			all.Add(1)
			go func() {
				defer all.Done()
				atomic.AddUint64(&rec.kid, spin(cpu))
			}()
		}
		rec.kids = uint64(n)
		own.pause()
		t0 := time.Now()
		all.Wait()
		rec.wg = uint64(time.Since(t0))
		own.resume()
	}
	spin(param(r, "cpu2"))
	size := param(r, "size")
	if size < 0 {
		size = 64
	}
	if size > len(body) {
		size = len(body)
	}
	// rep=N: the body N times over (past what a client lets be sent unread).
	reps := max(param(r, "rep"), 1)
	w.Header().Set("Content-Length", strconv.Itoa(size*reps))
	own.pause()
	rec.cpu = own.total
	select {
	case h2recs <- rec:
	default:
	}
	for range reps {
		w.Write(body[:size])
	}
}

func serveH2(l net.Listener) {
	go func() {
		for rec := range h2recs {
			h2mu.Lock()
			h2kept = append(h2kept, rec)
			h2mu.Unlock()
		}
	}()
	srv := &http.Server{Handler: http.HandlerFunc(handleH2), Protocols: new(http.Protocols)}
	if crt := os.Getenv("TLS_CERT"); crt != "" {
		srv.Protocols.SetHTTP2(true)
		fmt.Fprintln(os.Stderr, srv.ServeTLS(l, crt, os.Getenv("TLS_KEY")))
	} else {
		srv.Protocols.SetUnencryptedHTTP2(true)
		fmt.Fprintln(os.Stderr, srv.Serve(l))
	}
	os.Exit(1)
}

func writeH2Log(path string) {
	// Whatever the keeper has not taken yet.
	time.Sleep(50 * time.Millisecond)
	h2mu.Lock()
	var out strings.Builder
	for _, r := range h2kept {
		fmt.Fprintf(&out, "H %s %s cpu=%d sleep=%d chan=%d sync=%d wg=%d kids=%d kidcpu=%d body=%d goid=%d\n",
			r.trace, r.path, r.cpu, r.sleep, r.ch, r.sync, r.wg, r.kids, r.kid, r.body, r.goid)
	}
	os.WriteFile(path, []byte(out.String()), 0o644)
}

// STREAMS requests at a time on each of CONNS connections for SECS, each a
// path of PATHS in turn with a trace id of its own.
func h2load(args []string) {
	if len(args) < 5 {
		fmt.Fprintln(os.Stderr, "usage: go_truth h2load BASE CONNS STREAMS SECS PATHS")
		os.Exit(2)
	}
	base := args[0]
	conns, _ := strconv.Atoi(args[1])
	streams, _ := strconv.Atoi(args[2])
	secs, _ := strconv.ParseFloat(args[3], 64)
	paths := strings.Split(args[4], ",")
	// H2_READ_SLEEP=US: a slow client, that reads each response 16 KB at a
	// time with a sleep between.
	nap, _ := strconv.Atoi(os.Getenv("H2_READ_SLEEP"))
	// H2_BODY_KB=N, H2_BODY_SLEEP=US: each request a POST whose body is N KB,
	// sent 16 KB at a time with a sleep between.
	bodyKB, _ := strconv.Atoi(os.Getenv("H2_BODY_KB"))
	bodyNap, _ := strconv.Atoi(os.Getenv("H2_BODY_SLEEP"))
	end := time.Now().Add(time.Duration(secs * float64(time.Second)))
	run := uint64(time.Now().UnixNano())
	var n, ok uint64
	var all sync.WaitGroup
	for c := 0; c < conns; c++ {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			MaxConnsPerHost: 1,
			Protocols:       new(http.Protocols),
		}
		if strings.HasPrefix(base, "http://") {
			tr.Protocols.SetUnencryptedHTTP2(true)
		} else {
			tr.Protocols.SetHTTP2(true)
		}
		cl := &http.Client{Transport: tr}
		for s := 0; s < streams; s++ {
			all.Add(1)
			go func() {
				defer all.Done()
				for time.Now().Before(end) {
					i := atomic.AddUint64(&n, 1)
					var req *http.Request
					if bodyKB > 0 {
						req, _ = http.NewRequest("POST", base+paths[i%uint64(len(paths))], &slowBody{left: bodyKB << 10, nap: bodyNap})
						req.ContentLength = int64(bodyKB << 10)
					} else {
						req, _ = http.NewRequest("GET", base+paths[i%uint64(len(paths))], nil)
					}
					req.Header.Set("traceparent", fmt.Sprintf("00-%016x%016x-0000000000000001-01", run, i))
					resp, err := cl.Do(req)
					if err != nil {
						continue
					}
					if nap > 0 {
						chunk := make([]byte, 16<<10)
						for {
							if _, err := io.ReadFull(resp.Body, chunk); err != nil {
								break
							}
							time.Sleep(time.Duration(nap) * time.Microsecond)
						}
					} else {
						io.Copy(io.Discard, resp.Body)
					}
					resp.Body.Close()
					if resp.StatusCode == 200 && resp.ProtoMajor == 2 {
						atomic.AddUint64(&ok, 1)
					}
				}
			}()
		}
	}
	all.Wait()
	fmt.Printf("sent=%d answered_h2=%d\n", n, ok)
}

// A request body handed over 16 KB at a time, with a sleep before each but the first.
type slowBody struct {
	left, nap int
	started   bool
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	if b.started && b.nap > 0 {
		time.Sleep(time.Duration(b.nap) * time.Microsecond)
	}
	b.started = true
	n := min(len(p), 16<<10, b.left)
	clear(p[:n])
	b.left -= n
	return n, nil
}

// The number of the goroutine that calls it, as runtime.Stack spells it
// ("goroutine N [...").
func goid() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	f := strings.Fields(string(buf[:n]))
	if len(f) < 2 {
		return 0
	}
	id, _ := strconv.ParseUint(f[1], 10, 64)
	return id
}
