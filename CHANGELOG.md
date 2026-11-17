# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Anyone on the internet could send traffic to each NAT's own Elastic IP,
  because one security group, open to all TCP and UDP, covered every
  interface of the pair. The host firewall dropped it, but only after the NAT
  had received it. On AWS, a flood of 1 million packets a second at a 1-vCPU
  NAT's own address made it lose its lease. Each NAT's own interface now has
  its own security group, `<name>-own`. It lets in only conntrackd's copies
  from the peer NAT, ICMP errors from the VPC and replies to what the NAT
  sent, so AWS drops the rest before it reaches the NAT. The shared ENI keeps
  the open group, so a flood at the shared Elastic IP still reaches the
  owner.

  AWS now tracks every connection on the NATs' own interfaces, including one
  for each worker connection on the owner, and each instance type can track
  only so many. When they run out, AWS drops new connections, both workers'
  and the NAT's own. Watch `conntrack_allowance_available`, as
  [Monitoring](docs/operations.md#monitoring) describes.

  On a running pair, the apply creates `aws_security_group.own` and swaps the
  groups on `aws_network_interface.nat` in place, with no new NATs and no
  handover. Worker traffic, conntrackd's copies and lease renewals carry on.
  The NATs' other connections to the internet that are open during the swap,
  such as Session Manager sessions, may drop and reconnect, and the standby
  may fail one own-path probe. To roll back, apply the previous module
  version, which swaps the groups back the same way.

### Fixed

- A ready standby no longer stops being ready for one health round when the
  owner's connection count jumps before the copies of a burst of new
  connections arrive. It now stops being ready only when two rounds in a row
  find its copy short of 95% of the owner's connections. On a busy pair this
  happened about every 6 minutes, and each time it restarted the 2 minutes
  the updater waits for the standby to stay ready. An emptied copy, such as
  after conntrackd restarts, still stops the standby being ready at once.

## [0.4.0] - 2026-12-07

### Changed

- Upload shaping is now on by default at the computed rate (90% of baseline
  bandwidth or 95% of the internet gateway cap, whichever is lower: 468 Mbit/s
  on a c7g.medium, 2,812 on a c7gn.medium, and 4,750 on a c7gn.large), even
  when `shaping` is omitted from `/etc/natpair/config.json`. Existing pairs on
  v0.2.0 pick up shaping through a normal self-update once the module's IAM
  policy grants `ec2:DescribeInstanceTypes`, without replacing NATs, and can
  still roll back to v0.2.0 by reverting the release pin. Note that low-baseline
  instance types (such as `c7g.medium` and `t4g`) give up burst upload
  bandwidth on upgrade unless you opt out. Set `shaping = { enabled = false }`
  and replace the NATs to turn shaping off (`shaping.enabled` needs v0.4.0 or
  later). Existing `shaping = {}` and `shaping = { rate_mbps = N }` configs
  keep working. See [Shape uploads](docs/operations.md#shape-uploads).
- The complete example's defaults are now `c7gn.large` and `524,288`
  connections (down from `c7gn.xlarge` and `1,048,576`).

## [0.3.1] - 2026-12-03

Same commit as the v0.3.0 tag, which had no release archives. Pairs that set
`shaping` need this release or later. The module's plan fails for an older
`release`.

### Added

- `shaping` caps uploads through the shared ENI just below the owner's network
  limits, and shares the cap fairly between workers by their address, so one
  worker's backfill no longer slows every other worker. `{}` computes the rate
  from the instance type when natpair starts: 2,812 Mbit/s on a c7gn.medium
  and 4,750 on a c7gn.large. NATs need `ec2:DescribeInstanceTypes`, which the
  module grants, and the `iproute-tc` package, which they install. Off by
  default. See [Shape uploads](docs/operations.md#shape-uploads).

- `ownership acquired` has a `from` field that says how the previous owner
  left: `none` for a new pair's first owner, `released` when it handed over,
  and `expired` when it stopped renewing without handing over. An owner also
  hands over after its own path or takeover failed, so the suggested alerts
  in [Monitoring](docs/operations.md#monitoring) now watch `expired` and
  those failures, instead of every `ownership acquired`. See
  [troubleshooting](docs/troubleshooting.md#ownership-acquired).

## [0.2.0] - 2026-11-17

Read [Upgrade](docs/operations.md#upgrade) before you upgrade. To keep the
2-minute wait before the owner hands over, hold the standby back while you
pin the release.

### Added

- The owner counts worker connections per destination address, port and
  protocol once a minute. All of them share the shared address, so each
  destination can take at most 59,976 TCP connections at a time. It warns
  when one destination uses 70% of them, naming it, and reports the busiest
  destination's share as `shared_ports_used` in its health rounds. See
  [troubleshooting](docs/troubleshooting.md#worker-connections-to-one-destination-use-most-of-the-shared-addresss-ports).

### Changed

- Without `max_connections`, each NAT now sizes its connection table from
  its memory at every boot: the largest power of two whose peak use, counted
  as 2.6 KB a connection (about 2.3 KB was measured after a takeover), fits
  in half the memory. That's 262,144 for 2 GiB, as before, 524,288 for 4 GiB
  and 1,048,576 for 8 GiB. A NAT that can't read its memory uses 262,144, and
  a set `max_connections` still wins. NATs with less than about 1.3 GiB, such
  as t4g.micro, go down to 131,072 or 65,536. Upgrading such a pair waits
  until the owner holds fewer connections than that, because the upgraded
  standby can't hold a larger copy. The docs said a connection cost about a
  third of what it does. Rolling back to an earlier release puts NATs with
  more memory back on
  262,144, so roll back only while the owner holds fewer connections than
  that. A handover to the earlier release resets the rest. See
  [Size the connection table](docs/operations.md#size-the-connection-table).
- The complete example's default `instance_type` is c7gn.xlarge, up from
  c7gn.large, because its 1,048,576 connections need 8 GiB. Applying it
  stops and starts both NATs, so change one NAT at a time, as in
  [Replace a NAT](docs/operations.md#replace-a-nat).
- The kernel's connection table and conntrackd's caches have one hash bucket
  per connection, up from a quarter, so lookups in a full table stay short.
  This costs about 15 MB more at 524,288.
- The module's new `kernel` input pins the Amazon Linux 2023 kernel line the
  NATs boot, 6.18 by default. The image lookup picked whichever line AWS
  published last, so new NATs booted 6.1, 6.12 or 6.18 depending on the day.
  Running NATs keep their image. Replaced NATs boot the pinned line. Linux
  6.5 and later, so 6.12 and 6.18, need a `release` from this version or
  later, which turns on threaded NAPI. A pair that keeps `release` at v0.1.0
  or v0.1.1 must set `kernel = "6.1"`, or `terraform plan` fails.

### Fixed

- A full copy of the connection table to the standby, which happens after
  the standby's conntrackd restarts or the standby reboots, as in every
  upgrade, silently lost 13 to 31% of the connections on AWS. The standby
  still reported ready, so the next takeover reset those connections.
  conntrackd's socket buffers now hold a full copy, and it keeps every update
  until the standby acknowledges it, so it can resend the lost ones. A standby
  now counts as ready only when its copy holds at least 95% as many
  connections as the owner tracks. One that stays short for 30 s asks for a
  full copy again, and planned maintenance and upgrades wait for it. In the
  first upgrade to this release, the upgraded standby copies from an owner
  still on the old settings. The standby's larger receive buffer is what
  keeps the copy whole, so it should arrive complete, as it did in a local
  test with 250,000 connections. If the standby still isn't ready after a few
  minutes, see [Upgrade](docs/operations.md#upgrade).
- From about 800,000 connections, natpair's checks of the standby's copy ran
  past their 2 s limit, so the standby never became ready and planned
  maintenance and upgrades never handed over. Every health round also read
  one of conntrackd's whole caches as text into natpair's memory, up to
  600 MB. natpair now reads the caches outside the health rounds, its oldest
  connections once a minute and the copies only until it finds the owner's
  oldest connections, keeping only the few connections it looks for. It
  confirms that copies keep arriving from conntrackd's counters instead.
- On Linux 6.5 and later, such as the Amazon Linux 2023 6.18 kernel, a NAT
  whose forwarding filled its CPU did that forwarding inside its daemon's
  system calls, so its lease renewals and DNS lookups timed out. The daemon
  now turns on threaded NAPI for every ENI, so receive processing runs in
  kernel threads that the scheduler shares with the daemon. It does this at
  start, when the shared ENI comes up during a takeover, and every 5 s. Each
  forwarded packet costs 4 to 7.5% more CPU below saturation. On Linux 6.1,
  which doesn't have the problem, that cost buys nothing.
- A full connection table cut off the NAT's own traffic: under 3,000 new
  worker connections a second, the owner's DNS lookups failed and it stepped
  down. Traffic within the NAT, its own TCP connections, its UDP with the
  VPC and with Amazon Time Sync and the Route 53 Resolver, and the peer's
  copies now skip the connection table. The host firewall accepts their replies without state,
  only on the NAT's own ephemeral ports, with rate-limited ICMP errors. The
  own canary's probes now use ports 61000 to 65535. NATs log `the connection
  table is nearly full` at 90%. NATs set this up at boot, so pairs pick it
  up when they roll to a release with this fix.
- A full connection table made the owner step down, and then the NAT that
  took over from it, because their probes need an entry in the table. A
  probe that fails while the kernel drops packets for lack of room, with the
  table at least 90% full, no longer counts as a path failure. NATs log `the
  connection table is full` and `the health probe failed because this NAT's
  connection table is full`. Such a probe no longer fails a takeover either,
  so a NAT whose table fills while it loads the copies still opens
  forwarding once its upload through the shared Elastic IP passes. Two
  failed rounds count as in a row only if at most two such rounds came
  between them.
- An owner that got more traffic than it could forward stepped down, the NAT
  that took over saturated and stepped down too, and the pair moved 2 to 4
  times a minute, pausing forwarding for about 10 s each time. When a loaded
  owner's upload times out, it now tries 40 TCP handshakes through the shared
  Elastic IP, and if some but not all complete, the path is congested and the
  round doesn't count as a path failure. A NAT taking over accepts a congested
  shared path by the same check. So that a fault on a loaded owner can't hold it, an owner
  hands over to a standby that has proven its own path once it has served 10
  minutes with at least half of its health rounds congested or failed, and a
  new owner must serve 10 minutes first. NATs log `the health probe failed,
  but the path is alive` and `handing over because at least half of this
  NAT's health rounds in the last 10 minutes were congested or failed`.
- A closed TCP connection now leaves the connection table after 30 s instead
  of 120 s, so the same table holds 4 times as many new connections a
  second. The NAT may then give a closed connection's address and port to a
  new one sooner, so a connection to a server that closed the old one first
  can take about 1 s longer to open. NATs set this at boot.
- On a fresh apply, the NATs' SSM agent never came online and the Datadog
  agent install failed, because the NATs booted before their IAM policy was
  attached. Session Manager, release download and Datadog permissions are now
  in a `<name>-boot` policy attached before the NATs launch. NATs that already
  booted without them keep running without the Datadog agent, and may stay
  without Session Manager, until you
  [replace them](docs/operations.md#replace-a-nat) one at a time.
- conntrackd's copies to the peer left through the shared ENI, from the
  shared address, once that ENI was attached. Its MTU is 1500, so each copy
  of about 8.9 KB went out as 7 fragments, which counted against the NAT's
  packets-per-second allowance. Under connection churn, AWS dropped tens of
  thousands of packets a second. A host route now sends traffic to the peer
  through each NAT's own interface, from its own address. NATs set it at
  boot and at every takeover, and check it every 5 s, putting it back and
  logging a warning if it's missing or wrong. Pairs pick it up when they roll
  to a release with this fix.

### Security

- The host firewall drops traffic from outside the VPC without an answer,
  instead of resetting TCP, so scans of the NAT's addresses go unanswered.
  It accepts a TCP reply to the NAT's own untracked connections only when
  one of its sockets owns it. TCP without SYN to the shared address that
  matches no tracked connection still gets a reset, so remote servers close
  connections a new owner never copied, but only on ports 1024 to 60999,
  and at most 50 at once and then 10 a second for each remote address.
  Worker TCP is now translated to those ports on the shared address. The
  VPC and the peer still get resets from closed ports.

## [0.1.1] - 2026-11-09

### Changed

- New NATs' root volumes are encrypted with the account's default EBS key, AWS
  managed `aws/ebs` unless the account sets another. Running NATs keep their
  volumes until you replace them. The release binary is the same as 0.1.0, so
  pairs can move to the 0.1.1 module and keep `release = "v0.1.0"`.

## [0.1.0] - 2026-11-08

### Added

- A highly available NAT for AWS: two Amazon Linux 2023 instances share one ENI
  and Elastic IP, and the standby takes the ENI over when the owner fails.
- A DynamoDB lease decides which NAT owns the ENI. A kernel fence stops a NAT
  from forwarding once its lease expires, even if the daemon is frozen or killed.
- conntrackd copies connection state to the standby, so open TCP connections
  survive a failover.
- Self-updating releases. Each pair is pinned to a release tag and the SHA-256
  of its tarball, and the NATs roll a new pin out one at a time.
- A Terraform module that deploys the whole pair into an existing VPC. You
  point your route tables at its `shared_eni_id` output, and the NATs forward
  traffic from every CIDR of the VPC unless you set `worker_cidrs`.
- Optional Datadog agent that ships natpair's logs and host metrics.

[0.4.0]: https://github.com/artie-labs/natpair/releases/tag/v0.4.0
[0.3.1]: https://github.com/artie-labs/natpair/releases/tag/v0.3.1
[0.2.0]: https://github.com/artie-labs/natpair/releases/tag/v0.2.0
[0.1.1]: https://github.com/artie-labs/natpair/releases/tag/v0.1.1
[0.1.0]: https://github.com/artie-labs/natpair/releases/tag/v0.1.0
