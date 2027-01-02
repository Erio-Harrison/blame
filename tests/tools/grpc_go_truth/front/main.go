// An HTTP/1.1 server whose every request calls a backend over one HTTP/2
// connection that all its requests share, so that the answers of several
// calls come back together and one goroutine reads them for all: grpc-go's
// client, or net/http's.
//
//	front grpc PORT BACKEND_PORT LOGFILE   unary /x.S/U of the grpc_go_truth server
//	front grpcs PORT BACKEND_PORT LOGFILE  the same over TLS (the server started with TLS_CERT and TLS_KEY)
//	front http PORT BACKEND_PORT LOGFILE   GET over h2c, to `front back`
//	front http1 PORT BACKEND_PORT LOGFILE  GET over HTTP/1.1, to `front back`, on a
//	                                       connection of its own for each call in flight
//	front https PORT BACKEND_PORT LOGFILE  GET over HTTP/1.1 on TLS, to `front backtls`,
//	                                       on a connection of its own for each call in flight
//	front https2 PORT BACKEND_PORT LOGFILE GET over HTTP/2 on TLS, to `front backtls2`
//	front back PORT LOGFILE                an h2c server, which takes HTTP/1.1 too
//	front backtls PORT LOGFILE             an HTTP/1.1 server on TLS, with a certificate it makes
//	front backtls2 PORT LOGFILE            the same speaking HTTP/2
//
// Query parameters of the front: cpu=US spin before the call, alloc=KB of
// garbage made before it (in 1 KB pieces: work for the collector), d=US what
// the backend sleeps; to `front back`, hd=US: send the response's headers first,
// then sleep that long before the body, size=N: the body's length,
// early=US: send an interim 103 first and sleep that long before the rest,
// nb=1 (with hd): no body after the headers, and
// nobody=1: answer 204 with no body; to the gRPC backend, code=N: the status
// it answers with, and kind=SS or BI: a streaming call. The
// request's traceparent is passed on. On SIGTERM or
// SIGINT each role writes one line per request (CLOCK_BOOTTIME ns):
//
//	C <trace id> <call start> <call end> <headers> <handler start> <no earlier>
//	                                                 the front (headers: when
//	                                                 the response's headers were in;
//	                                                 no earlier: when the handler
//	                                                 before it on its connection
//	                                                 ended, or the connection was
//	                                                 taken: the client sent it after)
//	T <trace id> <handler start> <handler end>       the h2c backend
//	H <trace id> <headers sent>                      the h2c backend, with hd=
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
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

// What each role logs is kept without a lock and without allocating: handlers
// that waited on each other for the log, or made the collector run, would
// wait for something that is not what is measured.
type rec struct {
	kind  byte
	n     byte
	trace string
	v     [5]int64
}

var (
	recs = make([]rec, 1<<20)
	nrec atomic.Int64
)

func record(kind byte, trace string, v ...int64) {
	i := nrec.Add(1) - 1
	if i >= int64(len(recs)) {
		return
	}
	r := &recs[i]
	r.kind, r.n, r.trace = kind, byte(len(v)), trace
	copy(r.v[:], v)
}

func logOnSignal(file string) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		var out strings.Builder
		for i := range min(nrec.Load(), int64(len(recs))) {
			r := &recs[i]
			fmt.Fprintf(&out, "%c %s", r.kind, r.trace)
			for _, v := range r.v[:r.n] {
				fmt.Fprintf(&out, " %d", v)
			}
			out.WriteByte('\n')
		}
		os.WriteFile(file, []byte(out.String()), 0o644)
		os.Exit(0)
	}()
}

// Where the garbage of alloc= goes, so that it is made.
var sink atomic.Value

type raw struct{}

func (raw) Marshal(v any) ([]byte, error) { return *v.(*[]byte), nil }
func (raw) Unmarshal(d []byte, v any) error {
	*v.(*[]byte) = append((*v.(*[]byte))[:0], d...)
	return nil
}
func (raw) Name() string { return "proto" }

// A certificate for 127.0.0.1, signed by itself.
func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: front grpc|grpcs|http|http1|https|https2 PORT BACKEND_PORT LOGFILE | front back|backtls|backtls2 PORT LOGFILE")
		os.Exit(2)
	}
	var h2c, h1, h2, both http.Protocols
	h2c.SetUnencryptedHTTP2(true)
	both.SetUnencryptedHTTP2(true)
	both.SetHTTP1(true)
	h1.SetHTTP1(true)
	h2.SetHTTP2(true)
	if strings.HasPrefix(os.Args[1], "back") {
		logOnSignal(os.Args[3])
		protos := &both
		if os.Args[1] == "backtls" {
			protos = &h1
		} else if os.Args[1] == "backtls2" {
			protos = &h2
		}
		srv := &http.Server{Addr: "127.0.0.1:" + os.Args[2], Protocols: protos,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t0 := boot()
				time.Sleep(time.Duration(param(r, "d")) * time.Microsecond)
				if param(r, "nobody") > 0 {
					w.WriteHeader(204)
					record('T', traceOf(r.Header.Get("traceparent")), t0, boot())
					return
				}
				if early := param(r, "early"); early > 0 {
					w.Header().Set("Link", "</style.css>; rel=preload; as=style")
					w.WriteHeader(103)
					time.Sleep(time.Duration(early) * time.Microsecond)
				}
				if hd := param(r, "hd"); hd > 0 {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					record('H', traceOf(r.Header.Get("traceparent")), boot())
					time.Sleep(time.Duration(hd) * time.Microsecond)
					if param(r, "nb") > 0 {
						record('T', traceOf(r.Header.Get("traceparent")), t0, boot())
						return
					}
				}
				if n := param(r, "size"); n > 0 {
					w.Write([]byte(strings.Repeat("y", n)))
				} else {
					w.Write([]byte("ok"))
				}
				record('T', traceOf(r.Header.Get("traceparent")), t0, boot())
			})}
		if os.Args[1] != "back" {
			srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{selfSigned()}}
			fmt.Fprintln(os.Stderr, srv.ListenAndServeTLS("", ""))
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, srv.ListenAndServe())
		os.Exit(1)
	}
	backend := "127.0.0.1:" + os.Args[3]
	// Returns when the response's headers were in.
	var call func(tp string, r *http.Request) (int64, error)
	switch os.Args[1] {
	case "grpc", "grpcs":
		creds := insecure.NewCredentials()
		if os.Args[1] == "grpcs" {
			creds = credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})
		}
		cc, err := grpc.NewClient(backend, grpc.WithTransportCredentials(creds))
		if err != nil {
			panic(err)
		}
		co := grpc.ForceCodec(raw{})
		call = func(tp string, r *http.Request) (int64, error) {
			ctx := context.Background()
			if tp != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "traceparent", tp)
			}
			msg, rep := []byte("0,"+strconv.Itoa(param(r, "d"))+",0,"+strconv.Itoa(param(r, "code"))), []byte(nil)
			if kind := r.URL.Query().Get("kind"); kind == "SS" || kind == "BI" {
				// A streaming call: one message sent, the answers read to their end.
				st, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: kind == "BI"},
					"/x.S/"+kind, co)
				if err != nil {
					return boot(), err
				}
				if err := st.SendMsg(&msg); err != nil {
					return boot(), err
				}
				st.CloseSend()
				for err == nil {
					err = st.RecvMsg(&rep)
				}
				if err == io.EOF {
					err = nil
				}
				return boot(), err
			}
			err := cc.Invoke(ctx, "/x.S/U", &msg, &rep, co)
			// A status asked for is the answer, not a failure of the call.
			if param(r, "code") != 0 {
				err = nil
			}
			return boot(), err
		}
	case "http", "http1", "https", "https2":
		cl := &http.Client{Transport: &http.Transport{Protocols: &h2c}}
		scheme := "http"
		if os.Args[1] == "http1" {
			cl.Transport = &http.Transport{Protocols: &h1, MaxIdleConnsPerHost: 256}
		} else if os.Args[1] == "https" {
			scheme = "https"
			cl.Transport = &http.Transport{Protocols: &h1, MaxIdleConnsPerHost: 256,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		} else if os.Args[1] == "https2" {
			scheme = "https"
			cl.Transport = &http.Transport{Protocols: &h2,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		}
		call = func(tp string, r *http.Request) (int64, error) {
			req, _ := http.NewRequest("GET", scheme+"://"+backend+"/b?"+r.URL.RawQuery, nil)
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
		fmt.Fprintln(os.Stderr, "front: grpc, grpcs, http, http1, https, https2, back, backtls or backtls2")
		os.Exit(2)
	}
	logOnSignal(os.Args[4])
	http.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		r0 := boot()
		// The connection's requests are handled one after the other: no lock.
		slot := r.Context().Value(connSlot{}).(*int64)
		from := *slot
		defer func() { *slot = boot() }()
		for s0 := boot(); boot()-s0 < int64(param(r, "cpu"))*1000; {
		}
		for i := param(r, "alloc"); i > 0; i-- {
			sink.Store(make([]byte, 1024))
		}
		tp := r.Header.Get("traceparent")
		t0 := boot()
		h, err := call(tp, r)
		t1 := boot()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		record('C', traceOf(tp), t0, t1, h, r0, from)
		w.Write([]byte("ok"))
	})
	// Each connection keeps when its last handler ended (when it was taken,
	// to begin with): its next request was sent after, its answer flushed
	// once the handler returned. net/http's connection may read the start of
	// that request before the handler before it is done.
	srv := &http.Server{Addr: "127.0.0.1:" + os.Args[2], ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
		at := boot()
		return context.WithValue(ctx, connSlot{}, &at)
	}}
	fmt.Fprintln(os.Stderr, srv.ListenAndServe())
	os.Exit(1)
}

// The context key of a connection's last handler end.
type connSlot struct{}
