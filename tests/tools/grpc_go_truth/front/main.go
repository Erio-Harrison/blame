// An HTTP/1.1 server whose every request calls a backend over one HTTP/2
// connection that all its requests share, so that the answers of several
// calls come back together and one goroutine reads them for all: grpc-go's
// client, or net/http's.
//
//	front grpc PORT BACKEND_PORT LOGFILE   unary /x.S/U of the grpc_go_truth server
//	front http PORT BACKEND_PORT LOGFILE   GET over h2c, to `front back`
//	front back PORT LOGFILE                an h2c server
//
// Query parameters of the front: cpu=US spin before the call, d=US what the
// backend sleeps; to `front back`, hd=US: send the response's headers first,
// then sleep that long before the body, and size=N: the body's length. The
// request's traceparent is passed on. On SIGTERM or
// SIGINT each role writes one line per request (CLOCK_BOOTTIME ns):
//
//	C <trace id> <call start> <call end> <headers>   the front (headers: when
//	                                                 the response's headers were in)
//	T <trace id> <handler start> <handler end>       the h2c backend
//	H <trace id> <headers sent>                      the h2c backend, with hd=
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func boot() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

func traceOf(tp string) string {
	if p := strings.Split(tp, "-"); len(p) == 4 {
		return p[1]
	}
	return "-"
}

func param(r *http.Request, name string) int {
	v, _ := strconv.Atoi(r.URL.Query().Get(name))
	return v
}

var (
	mu  sync.Mutex
	out strings.Builder
)

func record(format string, a ...any) {
	mu.Lock()
	fmt.Fprintf(&out, format, a...)
	mu.Unlock()
}

func logOnSignal(file string) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		mu.Lock()
		os.WriteFile(file, []byte(out.String()), 0o644)
		os.Exit(0)
	}()
}

type raw struct{}

func (raw) Marshal(v any) ([]byte, error) { return *v.(*[]byte), nil }
func (raw) Unmarshal(d []byte, v any) error {
	*v.(*[]byte) = append((*v.(*[]byte))[:0], d...)
	return nil
}
func (raw) Name() string { return "proto" }

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: front grpc|http PORT BACKEND_PORT LOGFILE | front back PORT LOGFILE")
		os.Exit(2)
	}
	var h2c http.Protocols
	h2c.SetUnencryptedHTTP2(true)
	if os.Args[1] == "back" {
		logOnSignal(os.Args[3])
		srv := &http.Server{Addr: "127.0.0.1:" + os.Args[2], Protocols: &h2c,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t0 := boot()
				time.Sleep(time.Duration(param(r, "d")) * time.Microsecond)
				if hd := param(r, "hd"); hd > 0 {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					record("H %s %d\n", traceOf(r.Header.Get("traceparent")), boot())
					time.Sleep(time.Duration(hd) * time.Microsecond)
				}
				if n := param(r, "size"); n > 0 {
					w.Write([]byte(strings.Repeat("y", n)))
				} else {
					w.Write([]byte("ok"))
				}
				record("T %s %d %d\n", traceOf(r.Header.Get("traceparent")), t0, boot())
			})}
		fmt.Fprintln(os.Stderr, srv.ListenAndServe())
		os.Exit(1)
	}
	backend := "127.0.0.1:" + os.Args[3]
	// Returns when the response's headers were in.
	var call func(tp string, r *http.Request) (int64, error)
	switch os.Args[1] {
	case "grpc":
		cc, err := grpc.NewClient(backend, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			panic(err)
		}
		co := grpc.ForceCodec(raw{})
		call = func(tp string, r *http.Request) (int64, error) {
			ctx := context.Background()
			if tp != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "traceparent", tp)
			}
			msg, rep := []byte("0,"+strconv.Itoa(param(r, "d"))+",0,0"), []byte(nil)
			err := cc.Invoke(ctx, "/x.S/U", &msg, &rep, co)
			return boot(), err
		}
	case "http":
		cl := &http.Client{Transport: &http.Transport{Protocols: &h2c}}
		call = func(tp string, r *http.Request) (int64, error) {
			req, _ := http.NewRequest("GET", "http://"+backend+"/b?"+r.URL.RawQuery, nil)
			if tp != "" {
				req.Header.Set("traceparent", tp)
			}
			resp, err := cl.Do(req)
			if err != nil {
				return 0, err
			}
			h := boot()
			io.Copy(io.Discard, resp.Body)
			return h, resp.Body.Close()
		}
	default:
		fmt.Fprintln(os.Stderr, "front: grpc, http or back")
		os.Exit(2)
	}
	logOnSignal(os.Args[4])
	http.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		for s0 := boot(); boot()-s0 < int64(param(r, "cpu"))*1000; {
		}
		tp := r.Header.Get("traceparent")
		t0 := boot()
		h, err := call(tp, r)
		t1 := boot()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		record("C %s %d %d %d\n", traceOf(tp), t0, t1, h)
		w.Write([]byte("ok"))
	})
	fmt.Fprintln(os.Stderr, http.ListenAndServe("127.0.0.1:"+os.Args[2], nil))
	os.Exit(1)
}
