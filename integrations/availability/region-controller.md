# Linux appliance recovery controllers

[region_controller.py](region_controller.py) supplies both controller roles
for a specific [regional recovery](region-loss.md) layout. Each role runs
under separate administration on its own Linux host. The fencing role
blocks source restarts, waits for exclusive possession of the source disk
and seals the last committed generation. The replication role copies that
generation, verifies both the isolated copy and working disk and verifies
which guest is actually using it. Each produces fresh observations for its
own [HTTPS publisher](evidence_server.md).

This is a cold transition with downtime. It covers loss of the source guest
when its trusted host and final disk are still accessible. Losing the
source host, its only disk or either controller blocks this procedure.
Use independently tested [backup recovery](backup.md) for those failures.

## Supported layout

Use this controller only when all of the following conditions hold.

- A dedicated BIOS-bootable x86-64 appliance holds **all** mutable state
  on one raw virtio disk. Include PostgreSQL, registry bytes, signing and
  encryption keys, configuration, accounts, grants, policies and any
  persistent job state. All acknowledged writes must reach durable storage.
  The guest must support crash recovery. External databases, object stores,
  mounted shares and other writers fall outside this layout. Kubernetes
  deployments with external services need controllers for their own storage.
- The controller is the only principal allowed to start the appliance or
  access its disk. Use a trusted host, dedicated non-root service account,
  protected local paths, exclusive supervisor and local durable filesystem
  supporting flock, atomic renames and fsync. Use a single PID namespace
  with access to the service's process files under /proc. Keep utilities
  and PATH under administrative control. Restrict direct guest, host and
  disk access, including administrator paths. The lock is advisory.
  Hypervisor administrators can bypass it. Do not provide alternative
  launchers, disk exports, writable snapshots or automated host rollbacks.
- Use Python 3.11 or newer and QEMU system x86-64 on each controller.
  The launcher defaults to KVM, two CPUs and 4096 MiB RAM. It binds only
  127.0.0.1 on the selected host port and forwards to the appliance's TLS
  port 443. The virtual NIC uses restricted user networking with guest
  egress blocked. The appliance must operate offline with its own services.
  Configure one authenticated TLS proxy per site with its own distinct
  pinned alias certificate. It must direct the reviewed site's administrative
  and traffic routes exclusively to that host port. No fallback backend.
- Prepare your appliance image to read the SMBIOS system serial number
  (site DNS name) and system version (`writer` or `standby`) from
  `/sys/class/dmi/id/product_serial` and `product_version`. Reject missing
  or unknown values. The guest bootstrap is site-specific. It must set
  Harbor's external URL to the indicated site, recover its databases and
  enforce read-only mode on every standby boot **before exposing the API**.
  Keep jobs and background writers paused. Keep external client writes
  isolated independently until the recovery checks and owner verification
  finish. Test this on a disposable copy first.
- For plan preparation the destination must already have a healthy
  read-only standby with matching inventory. During activation, stop and
  isolate that original standby before starting the replacement at the same
  destination. Preserve the destination DNS identity and TLS pins. The new
  guest will use the source's administrative credentials from the disk.
  Provision the watcher's target credentials accordingly.
- Budget space for the transferred disk and two full copies at the
  destination. Use encrypted storage and authenticated, encrypted transport
  for the checkpoint. A raw disk contains secrets and recoverable deleted
  data. Keep the complete copy, verification, boot, DNS and post-checks
  inside the original approval window. The maximum is 24 hours.

## Commission the source

Create a new persistent directory with mode 0700 owned by the service
account. Place the initial disk there as the sole file `active.raw` with
mode 0600, one link and a positive multiple of 512 bytes. Use absolute
canonical paths and private parent directories. The service account
must own all working files. Run these commands from the availability
directory under that account.

```bash
set -euo pipefail
umask 077
east=(python3 -I -B region_controller.py --root /srv/harbor/east)
"${east[@]}" enroll --source harbor-east.example.org
"${east[@]}" start --port 9443
```

Run `start` in the foreground under your process supervisor. It replaces
the launcher with QEMU and passes the exclusive disk lease directly to it.
A failed launch consumes a boot generation. Ensure the supervisor
reports failures. Verify the hostname, TLS, credentials, routing and
durability before accepting writes.

## Authorize and retire

Prepare and independently approve the [one-use plan](region-loss.md#prepare-a-one-use-plan)
while both sites are healthy. On each controller install the reviewed plan
as an owner-only regular file with one link. Supply the approval digest
from a separate trusted record. Use a separate mode 0700 controller
observation directory for each HTTPS listener. On the source host use
the same `east` command array as above in a separate shell.

```bash
review=(--plan /etc/harbor/recovery/reviewed.json --apply "$RECOVERY_APPROVAL")
"${east[@]}" arm "${review[@]}"
```

Arming binds the plan to the exact source registration, running QEMU
process, host boot and disk lease. Replacing an armed plan requires
fresh approval. A guest restart invalidates the old binding.

**Retiring permanently blocks restart.** Only after authorizing the
outage, preventing competing operations and checking both sites'
preconditions, start the following command on the source controller.

```bash
"${east[@]}" retire "${review[@]}" --wait
```

The command first persists `retired.json`, then waits for the source
guest to stop. It never powers off a machine. Use the supervisor to
stop it cleanly when possible. Omitting `--wait` leaves the same restart
block in place and exits if the lease is still held. After obtaining the
lease, the controller flushes the disk, renames it to `base.raw`,
restricts it to mode 0400 and measures every byte. The resulting
`cut.json` binds a unique incident and the approved direction to this
terminal state. Its watermark is the final boot generation. Each
generation ends with one complete raw disk state. The disk hash binds
all committed bytes including the final writes within that generation.

Keep the printed `checkpoint` digest of the cut record through an
authenticated channel independent of the disk transfer. It is distinct
from the plan approval and the raw disk checksum. Copy **only**
`base.raw` and `cut.json` to a new private incoming directory on the
replication controller using the secure transfer mechanism for your
site. Keep this copy inaccessible to all guest processes.

## Activate the standby and feed the witnesses

Run the first observer on the source controller after retirement.

```bash
"${east[@]}" publish "${review[@]}" --kind fence --spool /run/harbor-fence --watch
```

On the target controller set the same `review` arguments from its own
trusted copies. Set `CHECKPOINT` to the independently received digest.
Use a new empty mode 0700 target directory. Ensure the former standby
has been stopped and remains isolated.

```bash
west=(python3 -I -B region_controller.py --root /srv/harbor/west)
"${west[@]}" install "${review[@]}" --incoming /srv/harbor/incoming --checkpoint "$CHECKPOINT"
"${west[@]}" start --port 9443
```

The installer verifies the transfer, flushes and checks the read-only
copy, then independently flushes and checks the writable copy. First
boot verifies the working disk again. Confirm the standby is healthy,
read-only and isolated. Run the following observer separately on the
target controller.

```bash
"${west[@]}" publish "${review[@]}" --kind replica --spool /run/harbor-replica --watch
```

Each observer hashes its local sealed disk at startup and keeps it
open. Every five seconds it checks the seal's inode, owner, link count,
mode, size, modification and metadata timestamps, and the same terminal
record. The fence observer checks the persistent restart block and
absence of the active source disk. The replication observer checks the
first replacement boot, actual QEMU process, open working disk and
exclusive lease. A failed check withdraws its observation and stops the
observer. If the process or host disappears, stale evidence expires
after 30 seconds. Without `--watch` each command publishes once.

Use the independent [HTTPS listeners](evidence_server.md) to serve
the two spools. Keep both observers running through the final
[watcher](region-loss.md#arm-the-watcher) checks. A timeout, retired
guest alone, matching inventory alone or old checkpoint does not
authorize promotion. Verify privileges and a controlled push before
opening client traffic. Retain both historical copies and the source
latch. A later standby reboot returns to read-only startup and requires
a separate operator decision.

## Interruption and recovery

- After a stopped or interrupted `retire`, rerun the same command with
  the same approval before expiry. It checks the original armed generation,
  lease and disk identity on either side of the rename, rehashes the disk
  and reuses any existing valid cut. It refuses an ambiguous disk layout.
  If the deadline elapsed, the source stays retired. Preserve all files,
  isolate both sites and use a separately authorized manual restoration
  from a verified checkpoint or backup. Never remove a retirement marker.
- An incomplete installation cannot boot. Preserve its files for review
  and retry into a fresh, isolated directory before expiry. A failed
  first boot or interrupted promotion requires manual inspection.
  Later boots cannot provide fresh replication authorization for the plan.
  Follow the [journal procedure](recovery-journal.md) if a watcher exits
  after a DNS change.
- Do not copy live controller directories, grant the watcher access to
  appliance files, remove persistent markers or restart a retired guest.

## Local verification

Run the isolated unit tests with `python3 -B test_region_controller.py`.
For the optional Linux amd64 trial, use a disposable unprivileged account
with QEMU, cpio, syslinux, dosfstools, mtools and OpenSSL. Supply the
verified `vmlinuz` and `busybox` files produced by the
[node rehearsal preparation](../regression/nodes/README.md).

```bash
python3 -I -B controller_drill.py --assets /absolute/path/to/node/assets \
  --report /absolute/path/to/new/controller-results.json
```

The optional report contains aggregate outcomes only.
This creates a synthetic BIOS disk, boots Linux twice with TCG, checks
the last persisted marker across the transfer and verifies both pinned
TLS observations. The guest serves only a disposable marker on loopback.
This trial covers process and disk controls. The [regional Harbor drill](README.md#regional-drills)
separately tests real Core, DNS and encrypted recovery with simulated
controller observations. Neither drill validates a site's guest image,
independent physical hosts or production recovery time.
