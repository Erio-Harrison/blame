# Pay demo

One payment through four processes and two runtimes, and what `blame`
says of it at each of them: which service is slow, and what it waits
for there.

```
load ─HTTP─▶ gateway (Rust, tokio) ─gRPC─▶ payment (Go) ─gRPC─▶ account (Go)
                │                              └─gRPC─▶ ledger (Go, SQLite)
                └─ an audit line (tokio::fs)
```

- `POST /pay` at the gateway: `payment.Payments/Charge`, then a line appended to
  an audit file and flushed.
- `payment.Payments/Charge`: 300 us of computing; then the debit
  (`account.Accounts/Debit`); then the entry (`ledger.Ledger/Append`).
- `account.Accounts/Debit`: 100 us of computing under the balances' lock, then a
  16 KB statement written and flushed, on NFS.
- `ledger.Ledger/Append`: a row in SQLite (`synchronous=FULL`, one connection).
- `GET /balance/N` at the gateway: `account.Accounts/Balance`, 100 us of
  computing.

Every request carries its own `traceparent`, passed on at each hop, HTTP/1.1
and gRPC alike. Each service writes what it measured itself when it stops.

## Scenarios

| scenario | what is wrong | what blame says |
|---|---|---|
| `normal` | nothing | the baseline |
| `downstream` | ledger keeps the database locked 3 ms per entry | ledger sleeps holding the connection, and entries wait for it; payment and the gateway wait for an answer |
| `lock` | account computes 1 ms under its balances' lock | Debit waits for a lock (Go's `sync`) |
| `nfs` | NFS requests get 5 ms more on the network | account waits for the file service, not the disk |
| `disk` | another process writes and flushes on the same disk | ledger and the gateway's blocking pool wait for the disk |
| `cpu-payment` | two processes spin on the CPU payment runs on | Charge waits for what wakes it to get a CPU (`waker_cpu`); in payment's own line: its threads wait for a CPU others have |
| `cpu-gateway` | two processes spin on the two CPUs the gateway shares with account, ledger and the load | Debit and the entry wait for a CPU; in the lines of the gateway, account and ledger: their threads wait for a CPU others have |
| `docker` | nothing; payment runs in a container, on Docker's bridge network | the same as `normal` |
| `docker-cpu` | the same, the container limited to a quarter of a CPU | not in the request; in payment's own line: its threads wait for a CPU that a limit keeps them off |

## Running

Needs root through `sudo` (blame, `tc`), Go, cargo, `python3`, docker for the two
`docker` scenarios (through `sudo`; the image is `debian:stable-slim`, or
`PAY_IMAGE`), and an NFS share
mounted from 127.0.0.1 for the statements, for example:

```sh
sudo apt-get install -y nfs-kernel-server
sudo mkdir -p /srv/pay-nfs /mnt/pay-statements /etc/exports.d && sudo chmod 777 /srv/pay-nfs
echo "/srv/pay-nfs 127.0.0.1(rw,sync,no_subtree_check,insecure)" | sudo tee /etc/exports.d/pay-demo.exports
sudo exportfs -ra
sudo mount -t nfs4 -o vers=4.2 127.0.0.1:/srv/pay-nfs /mnt/pay-statements
```

Then, with blame built (`cargo build --release`):

```sh
for s in normal cpu-payment cpu-gateway docker docker-cpu downstream lock nfs disk; do examples/pay-demo/run.sh $s /mnt/pay-statements /dev/shm/pay; done
examples/pay-demo/report.py /dev/shm/pay normal cpu-payment cpu-gateway docker docker-cpu downstream lock nfs disk
```

Each run starts the services, loads them for 24 s (8 workers), attaches blame
3 s in (the services are busy when it does, as they would be) and watches for
15 s. It uses CPUs 0-2: gateway, account, ledger and the load on 0-1, payment
on 2. The output directory is in memory: on the disk the services write to,
blame's own output waits for that disk, and the records it cannot take
meanwhile are lost (`ringbuf_full` in `lost`).

`report.py` prints, for each scenario: where the time of each kind of request
went (mean per call), the Charge at p50 and at p99 followed through the
services by its trace id, blame's figures next to the services' own, and what each process's threads
waited for a CPU.

## What is not seen

- How much of one request's time a CPU taken from its Go or tokio process,
  or a CPU limit on it, cost it. The process's own line says what its threads
  waited for a CPU and why; comparing the hops by trace id shows it for one
  request.
- A wait for memory: no scenario here. (The acceptance tests have one, on a C
  server.)
- What the gateway and payment wait for is named by kind (another task, a
  channel, a lock), not by callee: the callee is found by the trace id.
