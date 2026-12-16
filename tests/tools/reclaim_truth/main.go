// A server whose requests the kernel reclaims memory for, in a control group
// at its memory limit. Each /work/<id> request maps MB MiB of anonymous
// memory, touches every page and unmaps it, on a thread of its own, and
// writes what it knows: id, its thread, and when it began and ended
// (CLOCK_BOOTTIME). With -neg N, N goroutines stat names that do not exist:
// the kernel keeps each as a negative dentry, charged to the group, until
// the group is full of them and every request has to reclaim.
//
// With -load D it is the client instead: C workers send /work/<id> to -addr
// one after the other for D, 20 ms apart, and it prints how many it sent.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func boottime() int64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7 /* CLOCK_BOOTTIME */, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "")
	mb := flag.Int("mb", 32, "MiB touched per request")
	neg := flag.Int("neg", 0, "goroutines creating negative dentries")
	dir := flag.String("dir", "neg", "")
	truth := flag.String("truth", "truth.log", "")
	load := flag.Duration("load", 0, "be the client, for this long")
	workers := flag.Int("c", 6, "the client's workers")
	flag.Parse()
	if *load > 0 {
		client(*addr, *workers, *load)
		return
	}

	f, err := os.Create(*truth)
	if err != nil {
		log.Fatal(err)
	}
	lines := make(chan string, 1<<16)
	go func() {
		w := bufio.NewWriter(f)
		t := time.NewTicker(200 * time.Millisecond)
		for {
			select {
			case l := <-lines:
				w.WriteString(l)
			case <-t.C:
				w.Flush()
			}
		}
	}()

	os.MkdirAll(*dir, 0o755)
	for g := 0; g < *neg; g++ {
		go func(g int) {
			for i := 0; ; i++ {
				os.Stat(fmt.Sprintf("%s/tmp-%d-%d.bson", *dir, g, i))
			}
		}(g)
	}

	size := *mb << 20
	page := os.Getpagesize()
	http.HandleFunc("/work/", func(w http.ResponseWriter, r *http.Request) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		id := strings.TrimPrefix(r.URL.Path, "/work/")
		tid := syscall.Gettid()
		t0 := boottime()
		b, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		for i := 0; i < size; i += page {
			b[i] = 1
		}
		syscall.Munmap(b)
		t1 := boottime()
		lines <- fmt.Sprintf("%s %d %d %d\n", id, tid, t0, t1)
		w.Write([]byte("ok\n"))
	})
	log.Printf("pid %d listening on %s, %d MiB per request, %d dentry goroutines", os.Getpid(), *addr, *mb, *neg)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

func client(addr string, workers int, d time.Duration) {
	var id int64
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl := &http.Client{}
			for time.Now().Before(end) {
				n := atomic.AddInt64(&id, 1)
				resp, err := cl.Get(fmt.Sprintf("http://%s/work/%d", addr, n))
				if err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	fmt.Println(atomic.LoadInt64(&id))
}
