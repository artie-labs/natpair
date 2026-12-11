# Troubleshooting

Start with the logs on both NATs. [Operations](operations.md#open-a-shell-on-a-nat)
shows how to open a shell and read them. Each section below starts from a
symptom or a log message.

- [Workers can't reach the internet](#workers-cant-reach-the-internet)
- [The standby isn't ready](#the-standby-isnt-ready)
- [An upgrade doesn't finish](#an-upgrade-doesnt-finish)
- [The NAT is too small](#the-nat-is-too-small)
- [Log messages](#log-messages)

## Workers can't reach the internet

1. **Is a NAT forwarding?** [Find the owner](operations.md#find-the-owner)
   and check that its latest `health round` shows `"serving":true`. If no
   NAT holds the shared ENI, read both NATs' logs for the reason.
2. **Is it a new pair?** Each NAT installs natpair at first boot and reboots
   before natpair starts. If a NAT never logs anything, read its boot log
   in `/var/log/cloud-init-output.log`. The usual causes are a download that
   keeps failing and a SHA-256 that doesn't match the release
   (`release.tar.gz: FAILED`).
3. **Does the worker's route table send `0.0.0.0/0` to the shared ENI?** Its
   target must be the module's `shared_eni_id`.
4. **Is the worker inside `worker_cidrs`?** The NATs forward traffic only from
   those CIDRs, which default to the VPC's. If you set them yourself, a subnet
   routed to the pair but missing from them gets no internet access. So does
   one in a CIDR added to the VPC after the NATs launched.
5. **Do the NATs' own uploads work?** If the owner's health rounds show
   `"healthy":true` but workers still fail, the problem is on a path the
   owner's probes don't use, such as a network ACL, the workers' security
   group, or [tracked connections used up](#the-nat-is-too-small) on the
   owner. natpair can't detect this, which is why
   [an egress check on the workers](operations.md#monitoring) matters.

## The standby isn't ready

The standby's `health round` shows `"ready":false`. The pair can't fail over
with copied connections until it's fixed. The other fields say why:

- **`"healthy":false` with a `probe_error`.** The standby's own path to the
  internet fails. Check its Elastic IP, the public subnet's route to the
  internet gateway, and the error itself.
- **`"copied":false`.** conntrackd added no copy of the owner's
  connections in the last 15 s, the standby's copy is missing some of the
  owner's oldest connections (`peer_oldest_copied` is less than
  `peer_oldest`), or it holds less than 95% as many connections as the owner
  tracks and lacks more than 100: compare `copied_connections` with
  `peer_tracked_connections`. One short round doesn't stop a ready standby
  being ready, because it's usually a burst of new connections whose copies
  hadn't arrived yet. Two short rounds in a row do. Check conntrackd on both
  NATs with `sudo systemctl status conntrackd`, and look for the conntrackd
  messages below. A standby that just started needs two rounds, about 10 s,
  to catch up, and longer to take in a large table.
- **`"peer_ready":false` and `"peer_tracked_connections":0` while the owner
  is running.** The standby can't read the owner's reports. Look for
  `failed to read the peer's report`.

## An upgrade doesn't finish

A NAT that doesn't run the pinned release logs an `update` line every minute.
Its `reason` field says what it's waiting for:

| `reason` | What to do |
| --- | --- |
| `maintenance was requested by hand` | Run `sudo natpair resume` on that NAT when you're done with it. |
| `this NAT's health checks are stale` | The daemon's health checks have stopped. Read the rest of its log. |
| `the peer isn't serving with a working path, so this NAT stays ready to take over` | The standby waits for the owner to be healthy before it upgrades. Fix the owner first. |
| `waiting for the peer to run the pinned release and be ready` | The owner waits for the standby. Check the standby's log for a failed install or a failed `health round`. |
| `waiting for the peer to stay ready` | Normal. The owner hands over after the standby has been ready for 2 minutes. |

A failed install logs `update pass failed` with the error, and the NAT tries
again every 10 minutes. `download has SHA-256 ..., expected ...` means
`release_sha256` doesn't match the release. Copy it again from
`checksums.txt`, for `natpair_linux_arm64.tar.gz`.
`release ... rejects this NAT's configuration, so replace this NAT` means the
new release needs configuration this NAT didn't get at first boot. Replace
the NATs one at a time, as in [Replace a NAT](operations.md#replace-a-nat).

## The NAT is too small

- **Network limits.** Rising `allowance_exceeded` counters mean AWS is
  queuing or dropping packets at the instance's limits. Read them with
  `sudo ethtool -S <interface> | grep allowance`, or in Datadog as
  `system.net.aws.ec2.*_allowance_exceeded`. Move to an instance type with
  more baseline bandwidth, as in
  [Replace a NAT](operations.md#replace-a-nat).
- **More packets than the CPU can forward.** Small packets at a high rate,
  such as 800,000 UDP packets a second on a c7gn.medium, saturate the
  CPU, and packets beyond what it can process are lost. natpair logs
  [`the health probe failed, but the path is alive`](#the-health-probe-failed-but-the-path-is-alive)
  and keeps the owner serving. Move to an instance type with more vCPUs,
  or find the worker sending the traffic.
- **Tracked connections used up.** `conntrack_allowance_exceeded` rising,
  or `conntrack_allowance_available` near 0, means AWS has no room to track
  new connections on the NAT, so it drops them. AWS tracks every worker
  connection on the owner's own interface. Workers' new connections fail,
  while the owner's probes, which go through the shared ENI, can stay
  healthy. The owner's own new connections fail too, so it may also lose its
  lease and hand over. Move to a larger instance type, as in
  [Replace a NAT](operations.md#replace-a-nat).
- **Connection table full.** When the table reaches `max_connections`, the
  kernel drops new connections and logs `nf_conntrack: table full, dropping
  packet` in `sudo dmesg`, and natpair logs
  [`the connection table is full`](#the-connection-table-is-full). Raise
  `max_connections` and replace the NATs, after checking that the instance
  has the memory for it, as in
  [Size the connection table](operations.md#size-the-connection-table).

## Log messages

Warnings that need attention:

### `forced the stuck shared ENI detach`

The full message ends with `Stop and start the NAT it was attached to before
it serves again.` The new owner forced the shared ENI off a NAT that was still
running. AWS may keep showing that NAT as attached, so it can't take the ENI
back cleanly. Stop and start the NAT named in the `instance` field. A reboot
isn't enough. When the old NAT was already stopping or gone, natpair logs an
info message that needs no action instead.

### `lease store unreachable, forwarding on while the shared ENI stays here`

The owner can't reach DynamoDB. It keeps forwarding, and no NAT can take over
until DynamoDB is back. Check that the DynamoDB gateway endpoint is still on
the public route table, and that the NATs' IAM role is intact. The owner logs
`lease store reachable again` when it recovers.

### `ownership acquired`

This NAT took the lease and is taking over. The `from` field says how the
previous owner left:

- `none`: no NAT had held the lease yet, as for a new pair's first owner.
- `released`: the previous owner closed forwarding and handed over. It does
  that for maintenance, a handover request or a shutdown, and also when its
  own path failed its checks or its takeover failed. Except after a shutdown,
  its `ownership session ended` line gives the reason.
- `expired`: the previous owner stopped renewing without handing over, so
  this NAT waited out the takeover interval. For example, it crashed, lost its
  instance, couldn't reach DynamoDB, or couldn't close forwarding. Check its
  logs and its instance.

Releases up to 0.2.0 don't log `from`.

### `taking over without copied connections`

A NAT took over without loading the copies, usually because its conntrackd
was down. Existing connections were reset. Check conntrackd on that NAT.

### `conntrackd is not answering, so connections are not being copied`

natpair can't talk to conntrackd on this NAT. Check
`sudo systemctl status conntrackd` and `sudo journalctl -u conntrackd`. If this
NAT takes over before conntrackd is back, existing connections are reset.

### `copied connections are incomplete, requesting a full copy from the peer`

The standby's copy missed one of the owner's oldest connections for more
than 70 s, or for 30 s held less than 95% as many connections as the owner
tracks, so it asks the owner for a full copy. This fixes itself. If it repeats for
more than 5 minutes, check the network between the NATs and conntrackd on
both. `sudo conntrackd -C /var/lib/natpair/conntrackd.conf -s` on the standby
shows the copies it received and lost.

### `worker connections to one destination use most of the shared address's ports`

All worker traffic leaves from the shared address, and each connection to
one destination address, port and protocol needs its own source port, of
which there are 59,976 for TCP. UDP gets 64,512, but the owner measures it
against 59,976 too, so a UDP destination's share reads about 8% high. The
owner counts the connections once a minute and warns, at most every 10
minutes for each destination, when one destination passes 70%. The `destination` field names it, such as `tcp 203.0.113.9:5432`, with
its `connections`. As its ports run out, new connections to that destination
start to fail while others keep working. The owner logs `back under 60%`
once the count drops under 60%. A NAT that stops serving stops counting, and
its `shared_ports_used` goes to 0.

Closed TCP connections keep their port while they stay in the connection
table, so many short connections use ports as much as long ones. To fix it:

- spread the traffic across more destinations, such as several addresses
  behind the service's DNS name or more ports,
- reuse connections in the clients, with connection pools or HTTP
  keep-alive, instead of opening one per request,
- or send the busiest traffic from more source addresses, such as a second
  pair for some of the subnets.

### `the route to the peer was missing or wrong and has been restored`

Each NAT keeps a host route to the peer through its own interface, from its
own address, so conntrackd's copies don't fragment on the shared ENI. natpair
checks it every 5 s and found it missing or changed. The kernel deletes it
when the NAT's own interface goes down or loses its address, and other
network tools can delete it when they reconfigure the interfaces. natpair
has already put it back. The warning repeats at most once a minute while
this keeps happening, and `checks` counts how often natpair found the route
missing or wrong since the last warning. If it keeps repeating, find what
removes the route. Check that it's in place with
`ip route show <peer address>/32`.

`failed to check or restore the route to the peer` means natpair couldn't
read or set the route. The error says why.

### `shared Elastic IP not working yet, trying again`

During a takeover, the new owner's test upload through the shared Elastic IP
failed, so it hasn't opened forwarding yet. They're normal for up to about
10 s while AWS moves the ENI. If they continue, check that the Elastic IP is still
associated with the shared ENI.

### `the upload through the shared Elastic IP timed out, but the path is alive`

During a takeover, the new owner's upload through the shared Elastic IP
timed out while it was loaded, but `handshakes` of 40 TCP handshakes
completed. The path works but loses packets, usually under a flood, so the
new owner opened forwarding.

### `this boot was prepared by another release, so this NAT reports none until it reboots`

This NAT took over while it was installing a release, so it runs a binary it
didn't boot with and doesn't count as ready. Once it's the standby again, the
updater reinstalls the pinned release and reboots it. No action is needed.

### `the connection table is nearly full`

The kernel's connection table is at least 90% full. Once it's full, new
worker connections and the NAT's probes are dropped. A closed connection
keeps its entry for 30 s, so a high rate of new connections fills the table
faster than the number of open ones suggests. Raise `max_connections` and
replace the NATs. natpair logs this at most once a minute.

### `the connection table is full`

The full message ends with `so the kernel drops new connections. Raise
max_connections and replace the NATs.` Since the last health round, the
kernel dropped packets it couldn't track while the table was at least 90%
full. New worker connections fail, and existing ones carry on. The
`dropped` field counts the packets. Raise `max_connections` and replace the
NATs. natpair logs this at most once a minute.

### `the health probe failed because this NAT's connection table is full`

The full message ends with `so it doesn't count as a path failure`. The
NAT's upload failed while its table was full, because the kernel dropped
the upload's new connection as it drops new worker connections. The owner
doesn't step down for it: the standby loads copies of the owner's TCP
connections when it takes over, so when TCP fills the table, it would fail
the same way. Its `health round` lines show `"table_full":true`. Fix
the table as for
[`the connection table is full`](#the-connection-table-is-full). natpair
logs this, and the `health round` line, at most once a minute.

### `the health probe failed, but the path is alive`

The owner's upload timed out while it was loaded, but `handshakes` of 40
TCP handshakes completed, so its path is congested, not broken, and it
keeps serving. This usually means more traffic than the NAT can forward:
see [the NAT is too small](#the-nat-is-too-small). Loaded means
`busiest_cpu_percent` of at least 85 or `rx_drops` of at least 100 over
the round. `window_bad_rounds` of `window_rounds` counts the congested or
failed rounds in the last 10 minutes. `natpair maintenance` waits for a
ready standby, and the standby can't show it copied the owner's
connections while no upload passes, so the owner may hand over by itself
first, as in the next entry. natpair logs this at most once a minute.

### `handing over because at least half of this NAT's health rounds in the last 10 minutes were congested or failed`

The owner served for 10 minutes with at least half of its rounds congested
or failed, so it handed over to a standby that has proven its own path.
Connections the standby hadn't copied may have reset. If the new owner
serves without trouble, the old owner's host was likely at fault, so
[replace it](operations.md#replace-a-nat). If the new owner logs `the
health probe failed, but the path is alive` too, the pair gets more
traffic than either NAT can forward, and moves at most once every 10
minutes.

### `failed to read this NAT's load, so the failed probe counts`

After an upload timed out, the owner couldn't read `/proc/stat` or
`/sys/class/net`, so it can't tell load from a fault, and the round counts
toward stepping down. The `err` field says which. natpair logs this at most
once a minute.

### `failed to check whether the path is alive, so the failed probe counts`

After an upload timed out, the handshake check couldn't run or a handshake
failed other than by running out of time, such as a refused connection.
The `err` field says why. The round counts toward stepping down. natpair
logs this at most once a minute.

### `failed to read the connection table, so a full table can't be told from a path failure`

natpair couldn't read the table's size with `sysctl` or the kernel's drop
counter with `conntrack -S`. Until it can, a probe that fails because the
table is full counts as a path failure, and the owner may step down. Check
that `conntrack -S` works on the NAT. natpair logs this at most once a
minute.
