// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// A server with two copies of the OpenMP runtime, as a Python process has
// when a wheel brings its own libgomp next to the system's.
//
//   omp_two PORT LIBRARY
//
// Built twice: as the server (links libgomp the usual way), and with
// -DWORK_ONLY -shared as LIBRARY, which the server loads into a link
// namespace of its own (dlmopen), so that it gets a second copy of every
// library it needs, libgomp among them. "GET /b" does its parallel work in
// LIBRARY, any other request in the server itself: 4 threads, 3 ms of CPU
// each.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void spin(long us)
{
	struct timespec a, b;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
	do
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
	while ((b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000 < us);
}

#ifdef WORK_ONLY
void work_b(int threads, long us)
#else
static void work_a(int threads, long us)
#endif
{
#pragma omp parallel num_threads(threads)
	spin(us);
}

#ifndef WORK_ONLY
static void (*work_b)(int, long);

static void *serve(void *arg)
{
	static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
	int conn = (long)arg;
	char buf[4096];
	ssize_t n;

	while ((n = read(conn, buf, sizeof buf - 1)) > 0) {
		buf[n] = 0;
		if (strstr(buf, "GET /b"))
			work_b(4, 3000);
		else
			work_a(4, 3000);
		if (write(conn, reply, sizeof reply - 1) < 0)
			break;
	}
	close(conn);
	return 0;
}

int main(int argc, char **argv)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int one = 1, listener = socket(AF_INET, SOCK_STREAM, 0);
	void *lib;

	if (argc < 3)
		return 2;
	lib = dlmopen(LM_ID_NEWLM, argv[2], RTLD_NOW);
	if (!lib || !(work_b = dlsym(lib, "work_b"))) {
		fprintf(stderr, "%s\n", dlerror());
		return 1;
	}
	addr.sin_port = htons(atoi(argv[1]));
	setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(listener, (void *)&addr, sizeof addr) || listen(listener, 64))
		return 1;
	for (;;) {
		long conn = accept(listener, 0, 0);
		pthread_t thread;

		pthread_create(&thread, 0, serve, (void *)conn);
		pthread_detach(thread);
	}
}
#endif
