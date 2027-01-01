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
for s in normal cpu-payment cpu-gateway downstream lock nfs disk docker docker-cpu; do examples/pay-demo/run.sh $s /mnt/pay-statements /dev/shm/pay; done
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

## What it showed (2027-01-01, an arm64 VM with 6 CPUs, Linux 6.8)

Every request of the four processes had its name, status and trace id (21,000
to 76,000 a run); none was lost.

### One payment followed

The Charge at p50 in `nfs`, by its trace id, in us:

| service | request | took | what blame says of it |
|---|---|---|---|
| gateway | POST /pay | 13,061 | what wakes it waited for a downstream answer 12,562 (the call to payment); blocking pool 53, and what wakes it waited for the disk 241 (the audit line) |
| payment | Charge | 12,540 | CPU 321; what wakes it waited for a downstream answer 9,354, on a channel 2,793 (the gRPC client: the debit, then the entry) |
| account | Debit | 11,000 | CPU 164; **file service 10,755** |
| ledger | Append | 1,065 | CPU 136; waiting for a CPU 223; disk 667 |

The gateway and payment say that they wait for an answer. Which answer is
late is found by the trace id: account's Debit took 11.0 ms of the 12.5, and
it says why.

### What each scenario moved

Mean per call, in us (process lines: ms per second); the figure the scenario
is about, against `normal`:

| scenario | where | figure | `normal` | scenario |
|---|---|---|---|---|
| `downstream` | ledger, Append | waiting: sleep, its own and what wakes it | 0 | 10,309 |
| | | waiting: channel (for the connection) | 287 | 12,952 |
| | payment, Charge | what wakes it waited for a downstream answer | 3,072 | 26,267 |
| `lock` | account, Debit | waiting: lock | 3 | 337 |
| | | CPU | 152 | 959 |
| `nfs` | account, Debit | file service | 836 | 11,774 |
| `disk` | ledger, Append | disk | 744 | 4,319 |
| | | what wakes it waited for the disk | 364 | 8,746 |
| | gateway, POST /pay | blocking pool's tasks: disk | 267 | 1,633 |
| | account, Debit | file service | 836 | 4,577 |
| `cpu-payment` | payment, Charge | what wakes it waited for a CPU | 22 | 4,525 |
| | payment's line | its threads waited for a CPU others had | 5 | 998 |
| `cpu-gateway` | account, Debit | waiting for a CPU | 103 | 445 |
| | ledger, Append | waiting for a CPU | 171 | 727 |
| | account's, ledger's, the gateway's lines | waited for a CPU others had | 195, 221, 197 | 648, 496, 366 |
| `docker-cpu` | payment's line | a CPU limit kept its threads off | 0 | 179 |
| | payment, Charge | what wakes it waited for a CPU | 22 | 995 |

In `disk` the file service is slower too: the NFS server writes to the same
disk. In `docker`, what blame says of payment's own part of a Charge is what
it says in `normal` (CPU 323 against 322, its process late 119 against 161).

The disk of this VM stalls now and then, for 70 to 190 ms, whatever runs: in
the runs of `docker` and `docker-cpu` the ledger's wait for the disk was 3.7 ms
a call against 0.7, and POST /pay at p99 took 200 ms and more. blame puts that
time on the disk, at the ledger, and on the answer that waits for it, at
payment and the gateway.

### Against the services' own figures

Joined by trace id; the range over the nine scenarios:

| service | the service measured | blame | total diff | calls within 100 us or 10% |
|---|---|---|---|---|
| account | Debit: waiting for the lock (3 to 388 us) | waiting: lock, with what was taken out of it (what wakes it waiting for a CPU, its process late) | −3.4% to +1.7% (and +34%: 6 us against 5) | 99.9% to 100% |
| account | Debit: lock, computing and the statement | all but the library before and after the handler | +0.1% to +1.6% | 99.1% to 100% |
| account | Balance: computing | CPU + waiting for a CPU | +6.6% to +10.9% | 99.5% to 100% |
| payment | Charge: the debit, then the entry | waiting: channel, what wakes it waiting in turn, its process late, waiting to be run | −0.0% to +0.4% | 96.7% to 100% |
| ledger | Append: the transaction | all but the library before and after the handler | +0.0% to +0.7% | 99.8% to 100% |
| gateway | POST /pay: the audit write | blocking pool + what wakes it waited for the disk | −17.1% to −3.2% | 59% to 94% |

The last row is short by design: what the request waited to be run again
after each step of the write is in `waiting to be run`, with its other waits
to be run.

## What is not seen

- How much of one request's time a CPU taken from its Go or tokio process,
  or a CPU limit on it, cost it. The process's own line says what its threads
  waited for a CPU and why; comparing the hops by trace id shows it for one
  request.
- A wait for memory: no scenario here. (The acceptance tests have one, on a C
  server.)
- What the gateway and payment wait for is named by kind (another task, a
  channel, a lock), not by callee: the callee is found by the trace id.
