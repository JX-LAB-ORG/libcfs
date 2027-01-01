# libcfs — the Container File System (CFS)

![license](https://img.shields.io/badge/license-GPL--3.0--only-blue)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25823257.svg)](https://doi.org/10.5281/zenodo.25823257)

[Website](https://jing-xiu.net) · [Source](https://github.com/JX-LAB-ORG/libcfs)

> One file holding a whole filesystem or disk image: compressed, deduplicated,
> mountable, and with a security boundary around whatever runs inside it.

## What it is

`cfs` is a container format (`LIBCFS02`) and the tools around it:

- **Container**: two superblock slots (sequence number + CRC32, so a torn
  write falls back to the older slot), an inode table, and CPEnc-compressed
  blocks. A commit writes the data, then a new table in free space, then the
  slot that is not live — the live table is never overwritten. Ordinary
  files are split at 64MB; the `@block` virtual block device splits at 8MB,
  which caps the decompress-modify-recompress cost of a random write.
- **A compressed block is read one segment at a time.** Blocks of 1MB and up
  are stored as a run of independently decodable 512 KiB segments, each with
  its own delta chain, tables and CRC. A read decodes only the segments it
  touches instead of inflating the whole block — on a 32MB text container a
  random 4 KiB read drops from 113 ms to 6.3 ms with no change to the stored
  bytes.
- **Raw blocks are checksummed per 4 KiB slice.** A container built with
  `CFS_RAW` (`cfs-tool mkfs ... --raw`, or `cfs_set_raw()` on a handle)
  stores each block verbatim — `header + lag + data + whole-block CRC` — and
  appends a table of one CRC32 per 4 KiB of payload. A 4 KiB read is one
  4 KiB `pread` plus its own slice check; a 4 KiB write is one 4 KiB `pwrite`
  and a few 4-byte table updates, with the whole-block CRC carried forward
  by the delta (CRC32 is affine, so no block read-back is needed). A read
  that covers a block whole still verifies the whole-block CRC, which is
  what `verify --deep` reports on. This is the mode a guest disk wants.
- **The container is a virtual disk.** `@block` carries a standard partition
  table; format it with the built-in formatters or any external tool and the
  filesystem inside owns permissions, ownership and timestamps. Files stored
  in the container's own namespace (`pack`) carry type, size and mtime only
  — that namespace is the tool's storage, not a POSIX filesystem, and it has
  no chmod/chown (the hook returns ENOTSUP for those paths).
- **`@block` virtual block device**: a reserved entry carrying a standard
  MBR/GPT partition table. Sparse (unwritten regions read as zero), and it
  declares its own drive identity (SSD / HDD / USB / SD) at creation time.
- **`@flash.<tag>` flash media**: a second kind of medium, stored raw and
  uncompressed so it can be executed in place. A medium is one contiguous,
  page-aligned range of the container file — `[bytes][4 KiB descriptor]` —
  and the API enforces real flash rules: erase fills 0xFF, a program may only
  clear bits and may not cross a page, and a byte that is not erased must be
  erased before it can be written. `cfs_flash_extent()` hands out the fd and
  file offset, so a consumer can `mmap()` the medium into its own address
  space (XIP). Media created with `--xip` make `cfs_compact` refuse the
  container, because the extent's offset is part of the contract.
- **Formatters and readers, written from scratch**: ext4 / FAT32 / exFAT /
  swap. They write the on-disk structures directly — no external tools, no
  mounting — and matching readers/writers read them back: FAT32 read/write
  (`cfs_fat`), exFAT read/write (`cfs_exfat_fs`), ext2/3/4 read
  (`cfs_ext4_fs`). An ISO9660 reader and an ext4 installer let you install a
  bootable root filesystem from an ISO.
- **Deduplication on the write path**: a file of 1KB or more is chunked with
  content-defined boundaries (~4KB average) and only unseen chunks enter
  `@store`; the file becomes a `(logical, length, store_offset)` reference
  table. No maintenance command is needed. Measured: 50 copies of a 1MB text
  file pack to **180KB in one pass** (10.1MB without dedup), near-duplicates
  to 207KB, and all-unique data keeps 98.6% of the old throughput. The older
  `cfs-tool dedup` merge still exists for containers written before this; GC
  reclaims store bytes nothing references.
- **Three mount paths**: an `LD_PRELOAD` hook (**no kernel module**), standard
  kernel FUSE, and exporting `@block` for `losetup`.

## What it is not

This section matters more than the one above:

- **Not a general-purpose compressor.** cpenc beats xz on *smooth numeric
  data* (measured +11% to +104%; historically 317x vs 24x on structured
  tables) but still trails xz/zstd on *text, JSON and ELF* ratio. Its real
  advantage is speed: on v11 Kraken-Lite text/code blocks it encodes at
  ~400–830 MB/s and decodes at ~1.3–1.6 GB/s on the x86-64 test host
  (single-threaded, 512 KiB blocks), far ahead of xz/zstd-19.
- **`lsblk`-style enumeration is limited to dynamically-linked programs.**
  The `LD_PRELOAD` hook serves ioctls today; faking the `/sys` view needs
  opendir/readdir/stat synthesis (not implemented yet). Static binaries,
  setuid programs and raw-syscall users bypass any preload by construction.
  Running the software as a guest on a virtual platform sidesteps the
  problem entirely: the platform's device model is part of the machine and
  can use cfs images for its disks (it is how a standard OS install
  completes).  That is a different product, not a fallback for this hook.
- **No NTFS or XFS formatter.** Pre-format with an external tool and write it
  into `@block` byte for byte (verified to work transparently).
- **Not for text archives.** On text, xz -9 (6.77x whole-file, 5.99x with
  independent 512KB blocks) still edges out cpenc's default KL ratio on many
  corpora. cfs's niche is repetition and random access, not prose.
- **Not a compressed-memory tier.** cpenc is block-oriented with per-block
  tables and metadata, not a page-fault swap codec. Use zram/zstd for that.
- **No archive recompression.** Unpacking a `.tar.gz` and recompressing with
  cpenc saves nothing (single digits against gzip, a net loss against xz/zstd)
  and cannot reproduce the original bytes (standards specify the decoder, and
  no mainstream format records the encoder version).
- **`verify` only detects; it does not repair.** It can say which field of
  which inode is wrong, but it will not change it.

## Dependencies

libcfs is **not self-contained**: it requires the sibling project
[cpenc](https://github.com/JX-LAB-ORG/cpenc) as its compression/decompression
core. Every container block is a CPEnc stream, so `cfs-tool`, `cfs-fuse`,
`cfs_block_hook.so`, `cfs_preload.so` and the test binaries all include
`cpenc.h` and link `cpenc.o` from the sibling directory `../libcpool`.

The build expects the cpenc checkout at `../libcpool`:

```sh
git clone https://github.com/JX-LAB-ORG/cpenc ../libcpool
make -C ../libcpool
```

`scripts/setup-cpenc.sh` automates the alignment: it accepts an existing
checkout, automatically links `../cpenc` if present, or clones the upstream
repository into `../libcpool` when no checkout is found:

```sh
./scripts/setup-cpenc.sh                    # align or clone
./scripts/setup-cpenc.sh --build            # align and build cpenc
./scripts/setup-cpenc.sh /path/to/cpenc     # align a specific checkout
```

Or do it manually with a symlink:

```sh
ln -s /path/to/cpenc ../libcpool
```

The libcfs Makefile has a convenience rule that runs `make -C ../libcpool`
for a missing `../libcpool/cpenc.o`, but the cpenc sources (and `cpenc.h`)
must exist at that path first. Without them the build stops at the first
`../libcpool/cpenc.h: No such file or directory` or
`No rule to make target '../libcpool/cpenc.o'` error.

The Makefile uses `../libcpool` by default, auto-detects a plain sibling
checkout named `../cpenc`, and accepts `CPENC_DIR=/path/to/cpenc` as an
override.

libcfs itself links only libc, libm and libdl; libfuse3 is needed only for the
optional `cfs-tool-fuse` target. `make test` runs the optional `cfs_seal_test`
when OpenSSL 3.5+ development headers and libcrypto (Argon2id KDF) are
available; on older OpenSSL (e.g. 3.0) or without libssl-dev it is skipped
automatically.

## Building

With the sibling cpenc checkout prepared as described in
[Dependencies](#dependencies):

```sh
make                       # cfs-tool / cfs-fuse / cfs_block_hook.so / cfs_preload.so
make cfs-tool-fuse         # cfs-tool with the in-process `fuse` subcommand (libfuse3)
```

aarch64 builds with `-march=armv8-a+simd`; x86-64 defaults to
`-march=x86-64-v2` (scalar decode), and the AVX2 kernel needs
`make ARCHFLAGS=-march=x86-64-v3`.

The AVX2 kernel (`cpenc_avx2.h`) only affects LUT-shaped stride/delta
blocks; text, code and structured blocks in v11 go through Kraken-Lite (KL)
and adaptive SEG (0xFD) instead.

## Quick start

`USAGE.md` is the task-by-task guide (build → store → make a disk → the four
ways to mount it → verify and reclaim, plus the failure modes and every
environment variable). What follows is the short version.

### Storing files

```sh
./cfs-tool pack /some/dir out.cfs          # directory -> container
./cfs-tool ls out.cfs /                    # list
./cfs-tool cat out.cfs /file.txt           # read out (leading slash optional)
./cfs-tool verify out.cfs --deep           # self-check
./cfs-tool --help                          # every command
./cfs-tool --version                       # versions, copyright, license, docs/support links

# Deduplication happens on the write path (files >= 1KB); no maintenance
# command is needed.  `cfs-tool dedup` remains for containers written
# before that change.
```

### Making a disk

```sh
./cfs-tool mkfs ext4 64M disk.cfs -p 1 --disk ssd   # ext4 in MBR partition 1
./cfs-tool mkfs fat32 512M usb.cfs --disk usb       # whole-disk FAT32
./cfs-tool mkfs exfat 1G sd.cfs --disk sd           # common SD card format
./cfs-tool cat disk.cfs @block > disk.img           # export it as an ordinary image
```

Supported: `ext4 | fat32 | exfat | swap`; `-p <n>` puts it in a partition,
`-g` uses GPT. Installing from an ISO:

```sh
./cfs-tool install alpine.iso 1G root.cfs -p 1      # mkfs + unpack the ISO into it
```

### Mounting

```sh
# 1. FUSE (standard kernel support, no module to write)
./cfs-fuse disk.cfs /mnt/cfs
./cfs-tool fuse disk.cfs /mnt/cfs   # same implementation, built into cfs-tool

# 2. LD_PRELOAD: turn one process's /dev/vda into the container's @block
LD_PRELOAD=./cfs_block_hook.so CFS_BLOCK_FILE=disk.cfs CFS_BLOCK_DEV=/dev/vda \
    mount /dev/vda /mnt

# 3. Export and loop-mount (the most standard path, least tied to this project)
./cfs-tool cat disk.cfs @block > disk.img && losetup -f --show disk.img
```

QEMU can read a container directly, with no exported image in between:

```sh
# LD_PRELOAD must be set *for QEMU*, after any timeout/env wrapper has been
# exec'd away: a wrapper that opens the container first keeps its lock, and
# QEMU's own open then fails.  The device path need not exist on the host.
timeout 180 sh -c 'export LD_PRELOAD=$PWD/cfs_block_hook.so \
  CFS_BLOCK_FILE=disk.cfs CFS_BLOCK_DEV=/dev/cfsdisk CFS_BLOCK_PARTS=1
  exec qemu-system-x86_64 -m 1024 -machine q35 -display none -serial stdio \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,file=vars.fd \
    -drive file=/dev/cfsdisk,format=raw,if=virtio,aio=threads'
```

The hook serves `preadv`/`pwritev` and the OFD image-lock `fcntl`s QEMU
issues; a live `--uefi --iso-part` disk built from an Alpine ISO boots this
way to the login prompt.

`./cfs-tool mount disk.cfs /mnt` is a convenience wrapper for the *file*
hook below (not the block hook): it `chdir`s to the mount point and spawns a
shell with `LD_PRELOAD=cfs_preload.so` set.

The preload **file** hook (`cfs_preload.so`) serves whole-file reads and
writes through `open`/`read`/`write`/`close` inside one process.  Shell
redirection into a container path (`echo hi > /mnt/x`) is not captured:
bash's `dup2` of a virtual fd only updates the hook's private table, so a
child process writes to its real stdout and a builtin's buffered output is
flushed after the redirection is restored.  Use FUSE or the library API when
writes matter; `test/preload_probe.c` is the way to test the hook.

The hook takes the container's exclusive lock when a process first **resolves a
container path**, not when it starts.  A shell forks and execs both sides of a
pipeline together, and a process that never touches the mount — the `tr` in
`cat "$M/f" | tr -d " "` — must not take the lock from the process that does.
Processes that inherit `CFS_MOUNT_TREE` naming the same file are inside a tree
that already holds it and never take it themselves; the tree is one logical
client.  The mount's directory tree is created at that same first use, so a
path the process resolves is real by the time the kernel sees it.

## Commands

| Command | Purpose |
|---|---|
| `pack <dir> <cfs> [--raw]` | pack a directory into a container |
| `unpack <cfs> <path> <out>` | extract one file |
| `ls` / `cat` / `stat` / `mkdir` / `rm` / `mv` / `symlink` / `trunc` | ordinary file operations |
| `mkfs <type> <size> <cfs> [-p n] [-g] [--disk ssd\|hdd\|usb\|sd]` | format |
| `flash init\|info\|read\|write\|erase\|bad` | create and access a `@flash.<tag>` medium |
| `disktype <cfs> [kind]` | query or set the drive identity |
| `install <iso> <size> <cfs> --live [--persistent <size>] [--mbr]` | GPT live media: read-only system partition + optional persistent |
| `install <iso> <size> <cfs> --uefi [--esp <size>] [--root <size>]` | UEFI-bootable disk: ESP with the ISO's EFI loader + system partition |
| `install <iso> <size> <cfs> -p n [-g]` | n equal Linux partitions, install into partition n |
| `install <iso> <size> <cfs> --bare` | whole device, no partition table (tests) |
| `partlabel` / `partadd` / `partdel` / `parttype` / `partlist` / `partwrite` / `partread` / `partattr` | partition table and partition I/O |
| `dedup <cfs> [--stats] [--dry] [--no-compact] [--gc]` | merge / dedup / reclaim |
| `compact <cfs>` | rewrite and reclaim orphaned blocks |
| `verify <cfs> [--deep]` | self-check (see below) |
| `mount <cfs> [pt]` | convenience wrapper for the preload path |

`verify` inspects **the container's own structure**, not the filesystem inside
it: superblock ranges, the inode table, every block table (including the
`orig_size` prefix-sum invariant the read path depends on, overlaps between
blocks, and whether block headers match the table), whether DEDUP references
stay inside `@store`, the dead-byte ratio in `@store`, and the physical
footprint. `--deep` also decodes every block and re-reads every file through
the library as a cross-check. The structural walk parses the container itself
rather than going through `cfs_open()`, so a container the library refuses to
open can still be inspected; the `--deep` cross-check opens it afterwards, and
skips that half when the open fails.

## Security model

These switches exist for "run a client inside the container": the boundary has
to hold against whatever runs inside it.

| Mechanism | Semantics |
|---|---|
| **Single writer** `cfs_lock` | `flock`: writers exclusive, readers shared. `cfs_open` takes the lock before reading anything. `CFS_NO_LOCK=1` skips it (for inspecting a container known to be idle; it does **not** make concurrent writing safe) |
| **Declared capacity is a hard limit** | Going past the size set by `cfs_block_resize` returns `CFS_ENOSPC`; growing is explicit. Reads never change the container |
| **Physical quota** `CFS_MAX_PHYSICAL` | Upper bound, in bytes, on the host file (0 = unlimited). Data blocks are held to it; the inode table and superblock are **never** refused — full has to mean "full", not "broken" |
| **Short writes** | `cfs_block_write_some()` returns the bytes actually written, and the hook turns that into a short write for the guest (real-disk semantics) |

## Container format

`cfs_format.h` is the only format contract, and its comments are complete. The
essentials:

```
[SuperBlock 40B][InodeTable][DataBlocks...]      each block = one CPEnc stream
@store    the merge layer's append stream (an ordinary entry, located by an ordinary block table)
CFS_MODE_DEDUP=3   blocks[] hold a reference table, not content
```

The reference-table encoding, the `@store` convention and the GC thresholds
are all documented in that header. An older reader meeting an unknown mode
**errors out rather than silently returning wrong data**.

## Testing

```sh
make test       # 24 test programs (22 report "0 failures")
make test-flash # builds the flash-medium suite (run it on a test host)
make stress     # random writes / block-limit fallback / partition loops
make testall    # test + cfs-tool smoke test + ext4/exfat fsck acceptance + block hook test
make fuzz       # container fuzzing (needs clang + compiler-rt)
```

Acceptance is judged by **external tools** wherever possible rather than by
self-assertion: `e2fsck -fn`, `fsck.exfat -n`, real loop mounts, and 33 probes
against the block hook. On a machine without those tools the two fsck suites
print `SKIP` with the reason instead of pretending to pass; the large 1G cases
need about 1.1G of scratch, which `TMPDIR` or `CFS_FSCK_WORK` can move (`/tmp`
is often a small tmpfs). The project's own `verify` proves only that the
container is self-consistent, never that its contents are correct — that
requires an external tool.

## Layout

| File | Contents |
|---|---|
| `cfs.c` / `cfs.h` / `cfs_internal.h` | container core, block layer, merge layer, locking and quotas |
| `cfs_format.h` | **the format contract** |
| `cfs_dedup.[ch]` | reference-table codec, CDC, feature index |
| `cfs_mkfs_{ext4,fat32,exfat,swap}.c` | the formatters |
| `cfs_ext4_install.c` / `cfs_iso9660.c` | ISO install |
| `cfs_fat.c` / `cfs_exfat_fs.c` / `cfs_ext4_fs.c` | filesystem readers/writers on a device range |
| `cfs_part.c` | MBR/GPT |
| `cfs_block_hook.c` | LD_PRELOAD block device |
| `cfs_preload.c` / `cfs-fuse.c` | file-level mounts |
| `cfs_verify.c` | container self-check |
| `cfs-tool.c` | command line |
| `test/` | tests and benchmarks |

## Known limits

- Device enumeration: the preload path cannot do it (see above).
- A `@flash.*` medium is raw by design: no compression, no dedup, and — when
  created with `--xip` — no compaction. Managed media (eMMC/SD, where an FTL
  hides erase blocks) are reserved in the format but not creatable yet.
- `verify` does not repair, and there is no interactive `fsck`-style repair
  flow. It checks structure and re-decodes, but it **cannot see silent
  corruption that decodes to different bytes** (the encoder once lowercasing
  uppercase hex was that class); only comparing against the original catches
  that.
- The merge layer's GC thresholds (`CFS_DEDUP_FRAG_MAX` / `CFS_DEDUP_DEAD_MAX`)
  are empirical values, not derived.
- `compact` needs twice the host space for a while (it holds the container and
  the rebuilt copy at once) and refuses under a quota.
- Fuzzing covers the **two layers that can be fed automatically**: cpenc's
  block codec (two targets: malformed input, and encoder round-trip) and the
  container/partition parsing and write paths. The mount layers (FUSE, the
  preload syscall hooks) are not in the targets — they are separate process
  boundaries, and only their path logic is covered, by unit tests. See the
  testing section above for how to run them.
- cpenc's README lists current v11 single-thread measurements; head-to-head
  tool scripts (`xz`/`zstd`/`gzip`/`lz4`) live in `test/bench_image.sh` and
  `test/bench_tools.sh` in this repository.

## License

GNU General Public License v3.0 (`LICENSE`), plus one **section 7(b)
additional term** (`NOTICE`):

> The copyright notice and the name "JX-LAB-ORG" must be preserved with the
> program; a derived work must keep "JX-LAB-ORG" in its appropriate legal notices,
> alongside the notices for its own changes.

GPLv3 section 10 forbids adding further restrictions, but section 7(b)
expressly permits a term requiring preservation of author attributions — so
this is written as a 7(b) term, not as an extra license condition, which
would be void as a further restriction. It adds only "the attribution travels
with the work" and changes no right the GPL grants.
