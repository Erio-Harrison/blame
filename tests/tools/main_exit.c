// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// A server whose main thread ends before the process does.
//
//   main_exit PORT SECONDS
//
// The main thread starts a thread that serves HTTP/1.1 on PORT (every
// request is answered "ok"), sleeps SECONDS and ends with pthread_exit: the
// process lives on in the other thread, with its main thread a zombie.
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int port;

static void *serve(void *arg)
{
	static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int one = 1, listener = socket(AF_INET, SOCK_STREAM, 0);

	(void)arg;
	setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(listener, (void *)&addr, sizeof addr) || listen(listener, 64))
		exit(1);
	for (;;) {
		char buf[4096];
		int conn = accept(listener, 0, 0);

		while (read(conn, buf, sizeof buf) > 0)
			if (write(conn, reply, sizeof reply - 1) < 0)
				break;
		close(conn);
	}
	return 0;
}

int main(int argc, char **argv)
{
	pthread_t thread;

	if (argc < 3)
		return 2;
	port = atoi(argv[1]);
	pthread_create(&thread, 0, serve, 0);
	sleep(atoi(argv[2]));
	pthread_exit(0);
}
