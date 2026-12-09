// Short-lived connections for the gRPC ground-truth servers.
//
//	churn PORT WORKERS SECONDS CALLS_PER_CONN GIVEUP_PCT PARAMS[;PARAMS...] [hello]
//
// Each worker, over and over: a new connection, CALLS_PER_CONN unary calls on
// it at once (its streams 1, 3, 5...), the connection closed. GIVEUP_PCT of
// the connections are closed 5 ms after their calls were sent, while the
// handlers still sleep (150 ms): a handler then starts or ends after its
// connection is gone, and the kernel has given the socket's address to a
// later connection, whose streams have the same ids. Those calls are printed
// as `X <trace id> <method path>`.
//
// PARAMS, the traceparent header, `hello` and GRPC_TLS are as in ../client.
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

type raw struct{}

func (raw) Marshal(v interface{}) ([]byte, error) { return *v.(*[]byte), nil }
func (raw) Unmarshal(d []byte, v interface{}) error {
	*v.(*[]byte) = append([]byte(nil), d...)
	return nil
}
func (raw) Name() string { return "proto" }

func main() {
	workers, _ := strconv.Atoi(os.Args[2])
	secs, _ := strconv.ParseFloat(os.Args[3], 64)
	per, _ := strconv.Atoi(os.Args[4])
	giveup, _ := strconv.Atoi(os.Args[5])
	params := strings.Split(os.Args[6], ";")
	hello := len(os.Args) > 7 && os.Args[7] == "hello"
	paths := []string{"/x.S/U"}
	if hello {
		paths = []string{"/helloworld.Greeter/SayHello"}
	}
	var uniq, conns, calls, failed int64
	var mu sync.Mutex
	run := uint64(time.Now().UnixNano())
	end := time.Now().Add(time.Duration(secs * float64(time.Second)))
	co := grpc.ForceCodec(raw{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			r := rand.New(rand.NewSource(seed))
			for time.Now().Before(end) {
				creds := insecure.NewCredentials()
				if os.Getenv("GRPC_TLS") != "" {
					creds = credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})
				}
				cc, err := grpc.NewClient("127.0.0.1:"+os.Args[1], grpc.WithTransportCredentials(creds))
				if err != nil {
					panic(err)
				}
				atomic.AddInt64(&conns, 1)
				gives := r.Intn(100) < giveup
				var cw sync.WaitGroup
				for i := 0; i < per; i++ {
					n := uint64(atomic.AddInt64(&uniq, 1))
					p := params[r.Intn(len(params))]
					cw.Add(1)
					go func() {
						defer cw.Done()
						traceID := fmt.Sprintf("%016x%016x", run, n)
						ctx := metadata.AppendToOutgoingContext(context.Background(),
							"traceparent", fmt.Sprintf("00-%s-%016x-01", traceID, n))
						b := []byte(p)
						if gives {
							b = []byte("0,150000,0,0")
						}
						if hello {
							b = append([]byte{0x0a, byte(len(b))}, b...)
						}
						var rep []byte
						err := cc.Invoke(ctx, paths[0], &b, &rep, co)
						atomic.AddInt64(&calls, 1)
						if err != nil {
							atomic.AddInt64(&failed, 1)
							if gives {
								mu.Lock()
								fmt.Printf("X %s %s\n", traceID, paths[0])
								mu.Unlock()
							}
						}
					}()
				}
				if gives {
					time.Sleep(5 * time.Millisecond)
					cc.Close()
					cw.Wait()
				} else {
					cw.Wait()
					cc.Close()
				}
			}
		}(int64(w) + 1)
	}
	wg.Wait()
	fmt.Fprintf(os.Stderr, "conns %d calls %d failed %d\n", conns, calls, failed)
}
