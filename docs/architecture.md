# How natpair works

natpair is two NAT instances, A and B, in one public subnet. Private subnets
route their internet traffic to a third network interface, the **shared ENI**,
which carries the pair's Elastic IP. Whichever NAT holds the shared ENI
forwards. That NAT is the **owner**. The other is the **standby**.

```mermaid
flowchart LR
  subgraph vpc["VPC"]
    subgraph private["Private subnets"]
      workers@{ shape: procs, label: "Your instances and pods" }
    end
    subgraph public["Public subnet, one availability zone"]
      eni["Shared ENI<br/>shared Elastic IP"]
      a["NAT A, owner<br/>natpair + conntrackd"]
      b["NAT B, standby<br/>natpair + conntrackd"]
    end
  end
  dynamo[("DynamoDB<br/>lease, health reports,<br/>pinned release")]
  receiver["Probe receiver<br/>Lambda function URL"]
  internet["Internet"]

  workers -->|default route| eni
  eni -->|attached| a
  eni -.->|moves on takeover| b
  a <-->|copies connections| b
  a -->|from the shared Elastic IP| internet
  a & b -.->|test uploads| receiver
  a & b -->|lease, reports| dynamo
```

The Terraform module in [`terraform/`](../terraform) creates all of it: both
NATs, the shared ENI and its Elastic IP association, the DynamoDB table, the
NATs' IAM role, the probe receiver and a DynamoDB gateway endpoint. You point
the private subnets' default routes at the shared ENI.

## Who owns the shared ENI: the lease

One DynamoDB item, the lease, records the owner.

- The owner renews the lease every 0.5 s with a conditional write. Each
  successful renewal lets it forward for the next 4 s.
- The standby may take the lease only after the item has stayed unchanged for
  6 s. Because 6 s is longer than 4 s, the old owner has always stopped
  forwarding before the standby starts.
- An owner that stops on purpose releases the lease, so the standby takes over
  on its next check instead of waiting 6 s.

## Stopping a NAT that can't renew: the fence

A small BPF program in the kernel checks every forwarded packet against the
end of the owner's current 4 s. After that, the kernel drops private-subnet
traffic, even if the natpair daemon has crashed, hung or been killed. So two
NATs never forward at the same time, and a frozen owner can't keep traffic
going to the wrong place.

## Keeping connections across a takeover: conntrackd

Each NAT runs conntrackd, which copies the owner's connection table to the
standby as connections open and close. When the standby takes over, it loads
those copies, so established TCP connections keep their source address and
port and carry on. Only TCP over IPv4 is copied. The copies always travel
between the NATs' own interfaces and addresses, never through the shared
ENI, where they would fragment. A host route to the peer keeps them there.
Each NAT sets it at boot and at every takeover, checks it every 5 s, and puts
it back if something removed or changed it.

A standby whose conntrackd starts, such as after a reboot, asks the owner for
a full copy. The owner sends its whole table at once, about 100 bytes a
connection, 52 MB for a full default table. conntrackd's socket buffers are
sized to hold that burst, and it keeps each update until the standby
acknowledges it, so it can resend the ones that were lost.

A connection the new owner doesn't know gets a TCP reset instead of silence,
so the client reconnects at once rather than waiting for its own timeout.

## Checking the path: probes

The daemon checks that traffic actually gets out, not just that the instance
is up.

- **The owner** uploads 4 KiB over HTTPS through the shared Elastic IP every
  second. The probe receiver, a Lambda function URL that requires IAM
  authentication, sends the upload back, so large packets are tested in both
  directions.
- **The standby** checks its own path every 5 s through its own Elastic IP.
  It checks that conntrackd keeps adding copies of the owner's new
  connections, such as its probe connections, that its copy holds the
  owner's 16 oldest established connections, and that it holds at least 95%
  as many connections as the owner tracks, or all but 100 in a small table.
  A ready standby stops being ready only when two rounds in a row find its
  copy short of that count, because one short round is usually a burst of
  new connections whose copies hadn't arrived yet.
  The oldest connections are a sample, and a copy that lost part of the
  table usually still holds them, so the count catches what the sample
  misses. A copy missing an oldest connection for 70 s, or short of the
  count for 30 s, asks the owner for a full copy again.
- Finding the oldest connections, and looking for them among the copies,
  has conntrackd write a whole cache, which takes seconds for a large
  table. natpair does it outside the health rounds, reads its oldest
  connections once a minute, and looks for the owner's only until it finds
  them and then every 5 minutes. It keeps only the connections it looks
  for, so its own memory doesn't grow with the table.
- Each NAT writes a short report to DynamoDB after every round, so the peer
  can see it.

An owner steps down after two failed rounds, but only once the standby has
proved its own path. So a failure that affects both, such as the receiver
being down, never makes a healthy owner step down. If the owner also crashes
during such a failure, the standby still takes over, about 2 s later than
usual.

A round whose upload failed while the NAT's connection table was full
doesn't count as failed. The kernel dropped the upload's new connection, as
it drops new worker connections. The standby loads copies of the owner's
TCP connections on taking over, so when TCP fills the table, it would fail
the same way. Full means the kernel dropped
packets it couldn't track since the last round while the table was at least
90% full. Two failed rounds count as in a row only if at most two such
rounds came between them. A NAT taking over also doesn't stop for such a
round, because the copies it loads can fill its table.

## Congested paths

More traffic than the owner can forward loses packets, the upload's too,
because the upload leaves through the shared Elastic IP like worker
traffic. The standby would get the same traffic, so stepping down would
only move the problem. So when a loaded owner's upload times out, it tries
40 TCP handshakes with the probe receiver through the shared Elastic IP.
Loaded means its busiest CPU was busy at least 85% of the round, or its
network devices dropped at least 100 packets on receive. If some
handshakes complete and some don't, the path is congested, and the round
doesn't count as failed. If none or all complete, or the owner isn't
loaded, as with a fault on an idle host, the round counts as before. A NAT
taking over checks its upload through the shared Elastic IP the same way,
so a congested shared path doesn't fail the takeover. Its health rounds
through its own address still can, if the flood also times them out.

A completed handshake can't be forged from off the path, because the
answer must acknowledge the random sequence number the kernel chose. But
the check can't tell a flood from a fault on a loaded owner, and an
attacker can make a NAT look loaded by flooding it. So once an owner has
served for 10 minutes with at least half of its health rounds in the last
10 minutes congested or failed, it hands over to a standby that has proven
its own path, without waiting for the standby to verify its copied
connections. A NAT that takes over must serve 10 minutes first, so a flood
moves the pair at most once every 10 minutes.

## Taking over

When the standby takes the lease, it:

1. loads the copied connections,
2. moves the shared ENI to itself, forcing the detach after 15 s if the old
   owner doesn't let go,
3. checks an upload through the shared Elastic IP,
4. and only then opens its fence and starts forwarding.

## Upgrading itself

The pinned release lives in the same DynamoDB table. Every minute each NAT
compares it with the release it runs.

1. The standby downloads the pinned release, checks its SHA-256, installs it
   and reboots into it. It does this only while the owner serves with a
   working path.
2. Once the standby has run the new release and stayed ready for 2 minutes,
   the owner hands over, as in planned maintenance.
3. The old owner, now the standby, installs the release and reboots.

A release that never gets ready stays on the standby, so traffic stays on the
old release. See [operations](operations.md#upgrade) for the steps.

## Forwarding at full load

Linux processes received packets in softirq context, kernel work that the
scheduler doesn't manage like a process. How that work shares the CPU with the
daemon depends on the kernel:

- Linux 6.1 runs softirq work in the ksoftirqd threads once there is more than
  it can finish at once. The scheduler shares the CPU between those threads
  and the daemon, so a NAT whose forwarding fills the CPU still renews its
  lease.
- Linux 6.5 and later run pending softirq work in whatever task re-enables
  bottom halves, which the daemon does in many of its own system calls.
  Upstream made this change in commit
  [d15121be7485](https://git.kernel.org/torvalds/c/d15121be7485655129101f3960ae6add40204463)
  ("Revert "softirq: Let ksoftirqd do its job""), which names threaded NAPI
  as the way to keep receive work under the scheduler. On a c7gn.large on
  Linux 6.18 with both CPUs full of forwarding, 96.7% of the daemon's CPU
  samples were forwarding work. It used 31.5% of a CPU, and in a 60 s run its
  lease renewals timed out 11 times and its DNS lookups and probes 35 times.

NAPI is how Linux polls a network device's receive queues. So the daemon turns
on threaded NAPI (writes 1 to `/sys/class/net/<interface>/threaded`) for every
ENI: when it starts, right after the shared ENI comes up during a takeover,
and every 5 s, which also catches an ENI that wasn't up yet. Each receive
queue is then polled by a kernel thread named `napi/<interface>-<id>`, at the
default priority, and the scheduler shares the CPU between those threads and
the daemon as it did with ksoftirqd on 6.1. On the same 6.18 NAT and load with
threaded NAPI on, the daemon used about 1% of a CPU, with no lease or DNS
timeouts, and the NAT forwarded 4 to 6% less.

The daemon leaves interfaces without a device, such as `lo`, alone, and
leaves any value other than 0 in `threaded`, such as 2 for busy polling on
newer kernels. If something else writes 0, the daemon writes 1 again within
5 s.

## Network details

- Both NATs and the shared ENI must be in one availability zone, because an
  ENI can't move between zones.
- AWS security groups normally track connections: AWS records each one, so
  it can let replies back in without an inbound rule for them. A flow isn't
  tracked when its rules allow all TCP or UDP from anywhere, in both
  directions.
- The shared ENI has its own security group. It allows all traffic from the
  VPC's CIDRs, and all TCP and UDP ports from anywhere, so AWS doesn't track
  connections through it. That matters because after a takeover, the
  replies to copied connections arrive at the other instance, and AWS would
  drop replies it tracked on the old one.
- Each NAT's own interface, which carries its own Elastic IP, has another
  group. Its inbound rules let in only two things. The first is conntrackd's
  copies from the peer NAT: UDP port 3780 from the peer's own interface, and
  every protocol from the shared ENI, whose copies arrive as IP fragments.
  The second is ICMP errors from the VPC, such as for path MTU discovery.
  So AWS tracks every connection on this interface, lets in only replies to
  what the NAT sent, and drops anything else from the internet before it
  reaches the NAT. This traffic uses the own interface:
  - The NAT's own connections, out and back: lease renewals and health
    reports, AWS API calls such as moving the shared ENI, Session Manager,
    the standby's own-path probes, release downloads and Datadog.
  - Replies to workers, out only. Worker traffic arrives on the shared ENI,
    but the internet's replies to it leave toward the workers through the
    NAT's own interface, because the workers are in the VPC.
  - conntrackd's copies, in and out.

  Security groups don't filter the VPC's DNS resolver, instance metadata or
  the Amazon Time Sync Service at all.
- Tracked state on a NAT's own interface never matters after a takeover.
  Worker traffic arrives on the shared ENI, which isn't tracked, and replies
  to workers leave the new owner through its own interface, whose outbound
  rule allows everything.
- Tracking has a cost. AWS tracks the replies to workers too, one entry per
  worker connection, and each instance type can track only so many
  connections at once. AWS sees only the replies, never the worker's side of
  the connection, so an entry may last until the interface's idle timeout,
  5 days by default for TCP on most instance types, even after the
  connection closes. Once the limit is reached, AWS drops packets of new
  connections on that NAT. That includes workers' new connections and the
  NAT's own, such as a new connection for lease renewals, so the owner can
  lose its lease. The owner's probes leave through the shared ENI, so they
  don't notice.
  [Monitoring](operations.md#monitoring) says which counters to watch.
- The host firewall on each NAT filters traffic to the NAT itself, which
  matters most on the shared ENI. It accepts new connections only from the
  VPC and the peer, and drops everything else from outside the VPC without
  an answer. Traffic the NAT forwards doesn't pass through it.
- The NAT's own connections skip the kernel's connection table, so when
  worker connections fill it, the NAT's DNS lookups, lease renewals, AWS API
  calls and connection copies still work. The own-path probes still use the
  table, because they test the forwarding path, which needs it.
  [Security](#security) lists exactly what skips it.
- The module adds a DynamoDB gateway endpoint to the public route table, so
  lease renewals and health reports reach DynamoDB without depending on the
  internet path the NATs forward. Workers' DynamoDB traffic goes through the
  NATs like their other traffic, so it leaves from the shared Elastic IP.
- Every worker connection leaves from the shared address, so to one
  destination address, port and protocol, such as one database's port, the
  pair can hold at most 59,976 TCP connections at a time, one per source
  port in the range natpair translates worker TCP to. The owner counts them per destination once a
  minute, warns when one destination uses 70% of its ports, and reports the
  busiest destination's share as `shared_ports_used` in its health rounds.
  See [troubleshooting](troubleshooting.md#worker-connections-to-one-destination-use-most-of-the-shared-addresss-ports).
- By default the NATs forward traffic from every CIDR of the VPC. Their own
  traffic, such as AWS API calls and lease renewals, always keeps their own
  address and route, even though that address is inside the VPC.

## Security

- **Access.** The NATs run no SSH server. Open a shell with Session Manager.
  Instance metadata requires IMDSv2.
- **Permissions.** Each NAT's IAM role can change only its own pair's lease
  records and move only its own pair's shared ENI.
  [The module reference](../terraform/README.md#what-the-nats-may-do) lists
  every permission.
- **Receive threads.** The daemon turns on threaded NAPI for the ENIs, as in
  [Forwarding at full load](#forwarding-at-full-load). It needs no new
  permission: it already runs as root. The receive threads run at the
  default priority, so a flood of traffic to a NAT's own address competes for
  the CPU as an equal of forwarding, not ahead of it. The host firewall still
  drops it.
- **Exposure to the internet.** AWS drops unsolicited traffic to each NAT's
  own Elastic IP, so a flood at that address never reaches the NAT, and the
  standby can't be reached from the internet at all. The shared Elastic IP
  stays open to all TCP and UDP, because forwarded traffic must not be
  tracked. There, the host firewall drops new connections to the owner
  itself, as described below.
- **Connection copies.** conntrackd sends connection state to the peer in
  cleartext over UDP port 3780. The own interface's security group accepts
  it only from the pair's own interfaces and the shared ENI, and the host
  firewall only from inside the VPC.
- **Host firewall.** It accepts new connections to the NAT only from the VPC
  and the peer, which get the kernel's usual reset from a closed port on the
  shared address. On a NAT's own address, its security group drops their
  traffic first, apart from conntrackd's copies and ICMP errors. From
  outside the VPC, it drops everything without an answer, on every port of
  the NAT's own and shared addresses. The one exception is TCP without SYN
  to the shared address that matches no connection the NAT tracks, on a
  port worker connections use. The NAT translates worker TCP to ports 1024
  to 60999 on the shared address, and keeps a worker's port when it's
  already in that range. Such a packet gets a reset, so a remote server
  still sending on a connection the new owner never copied closes it at
  once, instead of waiting for its own timeout. Each remote address gets at
  most 50 resets at once and then 10 a second. A scan of the NAT's own
  address learns nothing, and a scan of the shared address gets a few
  answers on worker ports and silence for the rest. Forwarded traffic
  doesn't pass through the firewall.
- **Untracked connections.** These skip the connection table, both ways:
  traffic within the NAT, on its loopback interface, such as DNS through a
  local stub resolver; TCP on the NAT's own ephemeral ports (32768 to 60999), UDP between those
  ports and the VPC, the peer's copies to port 3780, and UDP with Amazon Time
  Sync (169.254.169.123, port 123) and the Route 53 Resolver
  (169.254.169.253, port 53). Without state, the firewall accepts only their
  replies:
  - TCP without SYN, to the NAT's own address and ephemeral ports, that
    belongs to one of the NAT's sockets. Such a packet can't open a
    connection. The kernel finds the socket by the packet's addresses and
    ports, which needs no connection tracking, and ignores sockets
    listening on any address. Other TCP to those ports is dropped like any
    other port's.
  - UDP from those two link-local services, from their port to the NAT's
    ephemeral ports. Nothing outside the instance can send from a
    link-local address.
  - ICMP fragmentation-needed, host-unreachable, port-unreachable and
    time-exceeded messages to the NAT's own address, at most 50 a second
    of each type after a burst of 100. Errors about tracked connections are
    accepted as before.
  The NAT's own sockets keep to the ephemeral range, and the own-path probes
  use ports 61000 to 65535, which stay tracked. UDP to a DNS server outside
  the VPC's address ranges, such as one reached through peering or on
  premises and set in the VPC's DHCP options, stays tracked, so a full table
  still breaks those lookups.
- **Forged ICMP errors.** Anyone can send the NAT ICMP errors that name one
  of its connections. Linux acts on one only if it matches a socket's
  addresses and ports. For TCP, its sequence number must also fall inside
  the connection's unacknowledged data, which an attacker who can't see the
  traffic has to guess. A forged fragmentation-needed message can lower
  the path MTU no further than 552 bytes, which slows a connection but
  doesn't break it. On an established TCP connection, Linux records an
  unreachable message only as a soft error, which ends the connection only
  if it is already timing out. While a connection is being set up, a forged
  one that matches can abort it, and the caller tries again. A forged
  port-unreachable that matches a DNS lookup's random port fails that
  lookup, which is retried. The rate limit bounds all of it.
- **Encryption at rest.** The lease table uses DynamoDB's AWS owned key. The
  root volumes are encrypted with the account's default EBS key, AWS managed
  `aws/ebs` unless you've set another, so whoever launches the NATs needs
  permission to use that key through EC2.
- **Releases.** A NAT installs a release only if its SHA-256 matches
  `release_sha256`. Each release's files carry a GitHub build provenance
  attestation. To check one:

  ```sh
  gh attestation verify natpair_linux_arm64.tar.gz --repo artie-labs/natpair
  ```
