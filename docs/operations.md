# Operating natpair

This guide covers the day-to-day work on a pair: checking it, taking a NAT
out of service, upgrading, replacing NATs and monitoring. The examples assume
the module is called `natpair` with `name = "natpair"`. Change the names to
match yours.

- [Open a shell on a NAT](#open-a-shell-on-a-nat)
- [Find the owner](#find-the-owner)
- [Verify a new pair](#verify-a-new-pair)
- [Move from a NAT Gateway](#move-from-a-nat-gateway)
- [Take a NAT out of service](#take-a-nat-out-of-service)
- [Upgrade](#upgrade)
- [Replace a NAT](#replace-a-nat)
- [Size the connection table](#size-the-connection-table)
- [Monitoring](#monitoring)
- [Download releases from your own S3 bucket](#download-releases-from-your-own-s3-bucket)
- [Remove a pair](#remove-a-pair)

## Open a shell on a NAT

The NATs run no SSH server. Use Session Manager:

```sh
aws ssm start-session --target <instance ID>
```

This needs the
[Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html)
for the AWS CLI and `ssm:StartSession` on the instance. You can also select
the instance in the EC2 console and choose **Connect**. The `natpair` commands
and logs need `sudo`.

natpair logs one JSON object per line to journald. To follow them:

```sh
sudo journalctl -u natpair -f -o cat
```

## Find the owner

The owner is the NAT the shared ENI is attached to:

```sh
aws ec2 describe-network-interfaces \
  --filters Name=tag:Name,Values=natpair-shared \
  --query 'NetworkInterfaces[0].Attachment.InstanceId' --output text
```

To see whether an instance is NAT `a` or `b`, read its Name tag. It prints
`natpair-nat-a` or `natpair-nat-b`:

```sh
aws ec2 describe-instances --instance-ids <instance ID> \
  --query 'Reservations[0].Instances[0].Tags[?Key==`Name`].Value' --output text
```

The module's `nat_instance_ids` output maps `a` and `b` to instance IDs.

## Verify a new pair

1. On each NAT, look at the latest health round:

   ```sh
   sudo journalctl -u natpair -o cat | grep '"msg":"health round"' | tail -1
   ```

   The owner shows `"serving":true` and `"healthy":true`. The standby shows
   `"ready":true`, which means it can take over with copied connections. A
   NAT logs a round whenever its result changes, and at least once a minute.

2. From a worker, check that traffic leaves from the shared IP:

   ```sh
   curl -s https://checkip.amazonaws.com
   ```

   It should print the module's `shared_public_ip` output.

3. Optionally, test a handover. Run `sudo natpair maintenance` on the owner,
   wait for the standby to log `forwarding open`, and check step 2 again. Then
   run `sudo natpair resume` on the old owner so it becomes the standby.

## Move from a NAT Gateway

Deploy the pair first, check it, then point the routes at it. Changing a
route's target is one in-place update, so workers keep a default route the
whole time.

1. **Choose the shared address.** The module won't take an Elastic IP that's
   still associated with the NAT Gateway. Either use a new Elastic IP and add
   it to every allowlist that holds your current address before the move, or
   keep the NAT Gateway's address and accept an outage: delete the NAT
   Gateway first, then continue from step 2 with that address. Workers have
   no internet access until the new pair forwards.
2. **Deploy the pair.** Add the module and apply, leaving the routes alone.
   Wait for one NAT to log `forwarding open` and the other to log a health
   round with `"ready":true`.
3. **Move the routes.** In each private route table's default route, replace
   the NAT Gateway target with the shared ENI:

   ```hcl
   route {
     cidr_block           = "0.0.0.0/0"
     network_interface_id = module.natpair.shared_eni_id # was nat_gateway_id
   }
   ```

   The same works on an `aws_route` resource. Apply, and the plan updates
   each route in place. If another module owns the routes, such as
   terraform-aws-vpc with `enable_nat_gateway`, turning it off deletes them.
   The new routes are then created in the same apply, and each table has no
   default route in between. If one fails with `RouteAlreadyExists`, apply
   again.
4. **Check** traffic from a worker as in [Verify a new pair](#verify-a-new-pair),
   then delete the NAT Gateway if it's still there.

To go back, point the routes at the NAT Gateway again.

## Take a NAT out of service

To reboot, stop or replace the owner, hand over first:

1. On the owner, run `sudo natpair maintenance`. It hands over once the
   standby passes its checks.
2. Wait for the other NAT to log `forwarding open`, and check that worker
   traffic works.
3. Reboot, stop or replace the old owner. It no longer holds the shared ENI.
4. After a reboot or a stop and start, run `sudo natpair resume` on it. The
   maintenance request lasts across restarts until you do. A replaced NAT
   starts without one.

The handover pauses traffic for about 10 s. Skipping it costs more. EC2 holds
the shared ENI until a stopping instance has fully stopped, so the standby
has to force it off, and traffic pauses for 25 to 35 s. A rebooting instance
never stops, so after a forced detach from one, it must be stopped and started
before it can serve again.

The standby needs no handover. Reboot, stop or replace it whenever you like.
The pair can't fail over while it's gone.

## Upgrade

The module and the daemon share one version. Keep the module's `?ref=` and its
`release` input on the same version, and read the [changelog](../CHANGELOG.md)
first.

1. Set `?ref=`, `release` and `release_sha256` to the new version. Take the
   SHA-256 of `natpair_linux_arm64.tar.gz` from the release's
   `checksums.txt`.
2. Run `terraform apply`. It writes the new release to the lease table.
   Check the plan first. It must not replace or change
   `aws_instance.nat`.

natpair on each NAT checks the pinned release every minute and moves the pair
to it, one NAT at a time:

1. The standby downloads the release, checks its SHA-256, installs it and
   reboots into it. It does this only while the owner is serving with a
   working path.
2. Once the standby has run the new release and stayed ready for 2 minutes,
   the owner hands over, as with `natpair maintenance`. Traffic pauses for
   about 10 s.
3. The old owner, now the standby, installs the release and reboots.

The upgrade is done when both NATs' health rounds show the new `release`.
Until then, a NAT on the old release logs an `update` line every minute that
says what it's waiting for.

A release that never gets ready stays on the standby, and traffic stays on the
owner's old release. To roll back, pin the previous release and its SHA-256
again, and the standby moves back. If the new release can't run at all, the
standby can't move itself back, so replace it.

The standby is ready only once its copy holds at least 95% of the owner's
connections. While it's short, its health rounds show `copied_connections`
below `peer_tracked_connections`, and it asks the owner for a full copy
every 30 s. If it doesn't catch up within a few minutes, roll back as above
and see
[the full-copy message](troubleshooting.md#copied-connections-are-incomplete-requesting-a-full-copy-from-the-peer).

A NAT you put in maintenance by hand isn't upgraded until you run
`natpair resume`.

The owner can hand over without the 2-minute wait. That happens when the
standby reboots into the new release and becomes ready between two of the
owner's once-a-minute checks. Connections still survive the handover, but a
release that fails soon after it starts isn't caught first. To keep the wait,
hold the standby back while you pin:

1. Run `natpair maintenance` on the standby.
2. Run `terraform apply` with the new pin.
3. Wait for the owner's next `update` log line, within a minute, to say
   `waiting for the peer to run the pinned release and be ready`.
4. Run `natpair resume` on the standby.

From step 1 to step 4 the standby doesn't offer to take over, so the pair has
no failover. Keep those steps short.

An upgrade doesn't change the NATs' Amazon Linux image or kernel. New NATs
boot the newest image on the module's `kernel` line, 6.18 by default. To move
a running pair to another line, or to a newer image on the same line,
[replace the NATs](#replace-a-nat). AWS adds a new long-term support kernel
line to Amazon Linux 2023 each year and supports each for four years, though
not past Amazon Linux 2023's own end of life on June 30, 2029
([kernel lifecycle](https://docs.aws.amazon.com/linux/al2023/ug/kernel-lifecycle.html)).
So plan to move `kernel` forward about once a year. A new line first needs a
module release that adds it to the values `kernel` accepts.

6.12 and 6.18 need a daemon that turns on threaded NAPI, as every release from
this module's version on does. So keep `release` on the module's version, or
set `kernel = "6.1"`. On a 6.12 or 6.18 pair, roll back only to such a
release. On an older one, a NAT whose forwarding fills its CPU times out its
lease renewals and DNS lookups again. `terraform plan` fails when `kernel` is
6.12 or 6.18 and `release` is v0.1.0 or v0.1.1, the two releases without
threaded NAPI. Before this module version, the image lookup could already
put NATs on 6.12 or 6.18, so check `uname -r` on each NAT of a pair that runs
an older release. If one runs 6.12 or 6.18, upgrade `release`, or set
`kernel = "6.1"` and replace that NAT.

Move off a line before its support ends. AWS then stops publishing images for
it, and each image is deprecated 90 days after its release. Once the last one
is deprecated, the image lookup finds none, and every `terraform plan` for the
pair fails, even though running NATs keep their image.

## Replace a NAT

Running NATs keep the image, configuration and boot script they launched
with. These changes need new NATs:

- `worker_cidrs`, `max_connections`, `shaping`, `release_url`,
  `datadog_api_key_secret_arn`, `datadog_site` and `kernel`, and a new CIDR
  on the VPC when `worker_cidrs` is left at its default
- a newer Amazon Linux image
- a module upgrade whose changelog says so

A new NAT installs the pinned release at first boot.

A new private subnet inside the VPC's CIDRs only needs its default route.
If you set `worker_cidrs` yourself, add the subnet's CIDR and replace both
NATs first, then add its route. Otherwise the subnet gets a route through
NATs that don't forward its traffic.

Replace one NAT per apply, the standby first:

1. [Find the owner](#find-the-owner). The other NAT is the standby. Say it's
   `b`.
2. Replace the standby:

   ```sh
   terraform apply -replace='module.natpair.aws_instance.nat["b"]'
   ```

   Check that the plan replaces only that NAT.
3. Wait until the new NAT logs a health round with `"ready":true`.
4. Hand over from the owner, as in steps 1 and 2 of
   [Take a NAT out of service](#take-a-nat-out-of-service).
5. Replace the old owner the same way.

Changing `instance_type` stops and starts a NAT instead of replacing it.
Apply it to one NAT at a time with `-target`:

```sh
terraform apply -target='module.natpair.aws_instance.nat["b"]'
```

Do the standby first, then hand over, then do the other NAT and run
`sudo natpair resume` on it. Without `max_connections`, each NAT sizes its
table from its memory at boot, so while the owner holds more connections
than a smaller NAT's table, that NAT isn't ready and asks the owner for a
full copy every 30 s, and a takeover to it keeps only what its table holds,
as when any table is full.

Changing only tags updates the NATs in place without a restart, so it's safe
to apply to both at once.

## Size the connection table

`max_connections` is the most connections each NAT tracks and copies to its
peer. When the table is full, the kernel drops new connections. A closed TCP
connection stays in the table for 30 s, so each new connection a second holds
about 30 entries: 524,288 sustains about 17,000 new connections a second on
top of the long-lived ones.

Memory follows the connections in the table, not the limit. Measured on AWS,
each connection costs the owner about 1.1 KB: 0.4 KB in the kernel's table
and 0.55 KB in conntrackd, plus buffers. natpair itself stays at about 20 MB
whatever the table holds. A takeover is the peak. Right after it, conntrackd
holds both the table it tracks and the copy it received, and it doesn't give
memory back, so a NAT reaches about 2.3 KB a connection. Without
`max_connections`, each NAT picks the largest limit whose peak, counted as
2.6 KB a connection for room, fits in half its memory at every boot, and logs
`connection limit` with the reason. A NAT that can't read its memory uses
262,144. Set `max_connections` only to go lower, or higher with that risk:

| Instance memory | Limit | Owner with a full table | Peak after a takeover |
| --- | --- | --- | --- |
| 1 GiB | 131,072 | 0.15 GB | 0.3 GB |
| 2 GiB, such as c7gn.medium | 262,144 | 0.3 GB | 0.6 GB |
| 4 GiB, such as c7gn.large | 524,288 | 0.6 GB | 1.2 GB |
| 8 GiB, such as c7gn.xlarge | 1,048,576 | 1.2 GB | 2.4 GB |
| 16 GiB | 2,097,152 | 2.3 GB | 4.8 GB |
| 32 GiB or more | 4,194,304 | 4.6 GB | 9.6 GB |

Lower `max_connections` only while the owner holds fewer connections than the
new limit. A new standby can't copy more than its limit, so until then it
never counts as ready, asks for a full copy every 30 s, and the handover in
[Replace a NAT](#replace-a-nat) waits.

On AWS, 2,097,152 connections on a 4 GiB NAT ran it out of memory, and the
kernel killed conntrackd, so nothing was copied. A larger table also costs
forwarding speed once it fills: on a c7gn.large, TCP fell from 19.0 Gbps with
an empty table to 13.8 Gbps with 498,073 connections.

## Shape uploads

Without shaping, a worker that uploads as fast as it can, such as a backfill,
fills the owner's network limits. AWS then drops or holds back packets
whichever worker sent them, so every other worker's connections slow down,
and small requests time out. By default, the owner caps uploads just below
those limits and shares the cap fairly between workers: each worker address
gets an equal share, however many connections it opens, and takes what the
others leave unused. A lone worker still uploads at the full rate.

With `shaping` unset (the default), natpair computes the rate when it starts
from the instance type the EC2 API describes: 95% of the internet gateway cap
or 90% of the baseline bandwidth, whichever is lower. AWS caps traffic to an
internet gateway at 5 Gbps under 32 vCPUs and at half the bandwidth over 32
([AWS docs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-network-bandwidth.html)).
natpair uses half at exactly 32, which the docs don't cover.

| Instance type | Baseline | Internet gateway cap | Rate |
| --- | --- | --- | --- |
| c7gn.medium | 3.125 Gbps | 5 Gbps | 2,812 Mbit/s |
| c7gn.large | 6.25 Gbps | 5 Gbps | 4,750 Mbit/s |
| c7gn.xlarge | 12.5 Gbps | 5 Gbps | 4,750 Mbit/s |

Each NAT logs `upload rate` with the rate and the reason when it starts, and
`shaping uploads` when it takes over. If it can't read its instance type, it
logs `uploads aren't shaped` and forwards without a cap, because a cap from a
guess could slow every worker. To override the computed rate or turn shaping
off, set `shaping` and [replace the NATs](#replace-a-nat):

```hcl
module "natpair" {
  # ...
  shaping = { rate_mbps = 4000 } # or { enabled = false } to turn shaping off
}
```

What shaping doesn't cover:

- **Downloads.** Replies to workers leave through each NAT's own interface,
  outside the cap. AWS counts them, and everything the NAT receives, against
  the same baseline. On a c7gn.medium, 90% of the baseline left room for
  downloads of 5% of uploads, and 95% didn't. If your workers download much
  more than that, use a c7gn.large or larger. Its rate is set by the
  internet gateway cap, which leaves 1.5 Gbps of its baseline for downloads.
- **The burst.** A c7gn.medium can send about 8 Gbps for about 14 minutes
  before AWS holds it to its baseline. Shaping caps it at 2,812 Mbit/s from
  the start.
- **The CPU cost.** Below the cap, shaping costs 190 to 230 ns a packet on a
  c7gn.medium and 130 to 320 ns on a c7gn.large: under 3% of a CPU at
  1.3 Gbps of uploads. In a flood of small packets the NAT forwards 11% fewer
  on a c7gn.medium and 20% fewer on a c7gn.large. A takeover takes about
  10 ms longer.
- **Bandwidth weighting.** The rate uses the instance type's default
  baseline. A NAT set to `ebs-1` weighting has a lower one, so set
  `rate_mbps` for it.
- **Types larger than a c7gn.large.** Shaping was measured only on the
  c7gn.medium and c7gn.large. The shaper is one queue that every CPU sends
  through, so on a type with many CPUs it may not reach the computed rate.

To check the shaper on the owner:

```sh
sudo tc -s qdisc show dev <shared ENI interface>
```

## Monitoring

natpair tests its own uploads, not your workers' traffic. **Run an egress
check from the workers.** A job that requests an external URL every minute
and alerts when the request fails, or when it leaves from an address other
than the shared IP, catches failures that natpair can't see.

If you ship the NATs' logs, these alerts cover the rest:

| Alert when | Why |
| --- | --- |
| No `health round` with `"ready":true` from the standby for 10 minutes | The pair can't fail over. |
| `ownership acquired` is logged with `"from":"expired"` | The previous owner stopped renewing without handing over, such as after a crash. Find out why. See [troubleshooting](troubleshooting.md#ownership-acquired). |
| `ownership session ended` is logged with `"reason":"stepped down after corroborated path failure"` or a reason starting `takeover failed` | The owner's path failed its checks, or its takeover failed, so it handed over. The new owner logs `"from":"released"`, so the row above doesn't catch it. |
| `forced the stuck shared ENI detach. Stop and start the NAT it was attached to before it serves again.` is logged | That NAT needs a stop and start. See [troubleshooting](troubleshooting.md#forced-the-stuck-shared-eni-detach). |
| `update` lines continue for more than an hour | An upgrade is stuck. The `reason` field says why. |
| `conntrackd is not answering` or `copied connections are incomplete` lasts more than 5 minutes | A takeover would reset connections. |
| `the connection table is full` is logged | The kernel is dropping new worker connections. `the connection table is nearly full` warns earlier, at 90%. See [troubleshooting](troubleshooting.md#the-connection-table-is-full). |
| `the health probe failed, but the path is alive` is logged | The owner loses packets, usually because more traffic arrives than it can forward, so it keeps serving. See [troubleshooting](troubleshooting.md#the-health-probe-failed-but-the-path-is-alive). |
| `handing over because at least half of this NAT's health rounds in the last 10 minutes were congested or failed` is logged | The owner lost packets for most of 10 minutes and handed over. Connections the new owner hadn't copied may have reset. See [troubleshooting](troubleshooting.md#handing-over-because-at-least-half-of-this-nats-health-rounds-in-the-last-10-minutes-were-congested-or-failed). |
| `the health probe failed because this NAT's connection table is full` is logged | The owner's uploads fail because of the full table, not its path, so it stays the owner instead of stepping down. Workers' new connections fail the same way. See [troubleshooting](troubleshooting.md#the-health-probe-failed-because-this-nats-connection-table-is-full). |
| `worker connections to one destination use most of the shared address's ports` is logged, or the owner's `shared_ports_used` passes 0.7 | New connections to that destination will soon fail. See [troubleshooting](troubleshooting.md#worker-connections-to-one-destination-use-most-of-the-shared-addresss-ports). |
| `uploads aren't shaped` or `failed to shape uploads` is logged | The NAT couldn't read its instance type or apply the shaper, so it forwards without a cap. The `err` field says why. |
| `failed to count the shared address's ports in use` repeats for 10 minutes | `shared_ports_used` keeps the latest count that succeeded, so the alert above can't see the ports in use now. |

Set `datadog_api_key_secret_arn` to have each NAT install the Datadog agent.
It ships the logs of `natpair.service`, `natpair-bootstrap.service` and
`conntrackd.service`, tagged `service:natpair` and `natpair_pair:<pair_id>`,
plus host metrics. These metrics are worth watching:

- `system.net.conntrack.count`, the size of the connection table, against
  `system.net.conntrack.max`.
- `system.net.aws.ec2.bw_out_allowance_exceeded` and the other
  `allowance_exceeded` counters. They count packets AWS queued or dropped
  because the instance hit its network limits, a sign the instance type is
  too small.
- `system.net.aws.ec2.conntrack_allowance_available`, how many more
  connections AWS can track for the NAT. AWS tracks one per worker
  connection on the owner's own interface, as
  [Network details](architecture.md#network-details) explains. Alert well
  before it reaches 0. At 0, AWS drops new connections, both workers' and
  the NAT's own, and `conntrack_allowance_exceeded` counts the dropped
  packets. The owner's probes go through the shared ENI and don't notice, so
  only this metric and your workers' egress check show it.

Without Datadog, ship the same journald units with your own agent. The
network counters are in `sudo ethtool -S <interface> | grep allowance`.

## Download releases from your own S3 bucket

By default, NATs download releases from GitHub through their own Elastic IPs.
To use your own bucket instead, copy each release's
`natpair_linux_arm64.tar.gz` to `<prefix>/<tag>/natpair_linux_arm64.tar.gz`
and set:

```hcl
release_url = "s3://my-bucket/natpair"
```

The module gives the NATs read access to that prefix. The SHA-256 check
applies to either source.

## Remove a pair

Point the private route tables' default routes elsewhere first, because the
shared ENI goes away with the pair. Removing the module also removes the
DynamoDB gateway endpoint on the public route table. The Elastic IP you passed
in isn't deleted.
