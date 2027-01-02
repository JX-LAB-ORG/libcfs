# Using cfs — a task guide

`README.md` explains what the container is; `cfs-tool --help` lists every
command and flag. This file is the order you actually do things in, with the
outputs to expect and the places it will surprise you.

Every `cfs-tool` command exits **0 on success, 1 on failure**, and writes the
diagnosis to stderr. Nothing is ever written to a container that fails
verification on open.

---

## 1. Build

```sh
make -C libcpool          # cpenc.o — the block codec
make -C libcfs            # cfs-tool, cfs_preload.so, cfs_block_hook.so,
                          # and cfs-fuse when libfuse3 is installed
```

Nothing is linked beyond libc, libm and libdl. `libcpool` must be built first:
the container's blocks are CPEnc streams and the codec objects are shared.

Check what you have:

```sh
./cfs-tool --version      # cfs-tool 0.2.0 (container format 3, block codec 11) + legal/support links
```

Container format 3 adds a second superblock slot (crash consistency); format 2
containers still open and are upgraded in place on their first write.

---

## 2. Two things share the name "container"

| | What it is | How you use it |
|---|---|---|
| **Container of files** | `pack` writes a directory tree into one file; `cfs-tool` reads it back by path | `cfs-tool cat`, FUSE, the file hook |
| **Virtual disk** | `mkfs` writes a real filesystem (ext4/fat32/exfat/swap) plus an optional partition table into one file | `mount`, losetup, the block hook |

Both are the same file format with the same block codec. The **disk** form is
an ordinary `.img` living inside the container, reachable as the reserved
entry `@block`; the **file** form is an ordinary namespace of paths. A
container can hold both. `pack` is the namespace tool; a disk is what you
mount when you need a real filesystem's semantics (permissions, ownership,
fsck, tools that expect a block device).

---

## 3. Ordinary files

```sh
./cfs-tool pack /some/dir out.cfs          # directory -> container
./cfs-tool ls out.cfs                       # list the root ("/" is optional)
./cfs-tool ls out.cfs sub/dir               # list a directory
./cfs-tool cat out.cfs notes.md             # write a file to stdout
./cfs-tool stat out.cfs notes.md            # size, mtime, mode, block count
./cfs-tool unpack out.cfs notes.md out.md   # copy one file out
./cfs-tool mkdir out.cfs drafts
./cfs-tool mv out.cfs a.txt b.txt
./cfs-tool symlink out.cfs target link
./cfs-tool rm out.cfs notes.md
./cfs-tool trunc out.cfs big.bin 0          # truncate to 0 bytes
```

`pack` preserves **type, size, mtime and symlinks**. It does not store
permission bits or ownership: they are not part of this namespace, and
`cfs-tool chmod`/`chown` deliberately do not exist. If you need them, put the
data in a disk (section 4) — a real filesystem inside the container has them.

### Deduplication is not a command

Every write path — `pack`, `install`, the FUSE mount, the hook — runs
content-defined chunking (average 4KB, minimum 1KB) and merges identical
chunks. 50 copies of the same 1MB file occupy one copy. Nothing needs to be
scheduled, and `cfs-tool dedup` exists only to merge containers written by
older versions.

```sh
./cfs-tool dedup out.cfs --stats    # what would merge
./cfs-tool dedup out.cfs --gc       # reclaim once past the thresholds
```

### Reading a compressed block without inflating all of it

Blocks of 1MB and up are written as a run of independently decodable 512 KiB
segments (each has its own header, delta chain, tables and CRC). The read
path uses that: a 4 KiB read decodes only the segment(s) it touches. Nothing
changes on disk, and a read that does cover a whole block still verifies the
block's own CRC — a partial read verifies the segments it touched, which is
the same guarantee at the granularity actually read.

Measured on a 32MB text container with 8MB blocks: a random 4 KiB read is
6.3 ms, against 113 ms when the whole block is decoded.

### Uncompressed containers

```sh
./cfs-tool pack /some/dir out.cfs --raw     # store blocks uncompressed
```

Use this when the data is already compressed or incompressible and you want
the cycles back. The choice is recorded in the superblock and honoured by
every reader, including the hooks.

Raw blocks are also what makes random I/O cheap. Each block stores its bytes
verbatim (`header + lag + data + CRC`) followed by a table of one CRC32 per
4 KiB of payload, so:

- a 4 KiB read is one 4 KiB `pread` and checks just the slices it touched;
- a 4 KiB write is one 4 KiB `pwrite`, a 4-byte table update per touched
  slice, and an incremental update of the whole-block CRC (no read-back);
- a read covering the whole block goes through the decoder and verifies the
  whole-block CRC, which is also what `cfs-tool verify --deep` checks.

Blocks written before the slice table existed stay readable: they simply fall
back to a full decode for partial reads. The policy is a property of the
container, set at build time or by `cfs_set_raw()` on an open handle (note:
`cfs_open()`'s flags are access modes; a `CFS_RAW` bit passed there is not a
storage request):

```sh
./cfs-tool mkfs ext4 256M disk.cfs --raw    # a guest disk that is slice-fast
```

---

## 4. A disk inside a container

```sh
./cfs-tool mkfs ext4 64M disk.cfs -p 1 --disk ssd   # ext4 in MBR partition 1
./cfs-tool mkfs fat32 512M usb.cfs --disk usb       # whole-disk FAT32
./cfs-tool mkfs exfat 1G sd.cfs --disk sd
./cfs-tool mkfs swap 64M swap.cfs
```

`-p <n>` formats inside partition *n*; `-g` builds a GPT instead of an MBR.
`--disk ssd|hdd|usb|sd` only declares the drive identity.  It is stored in
the container's superblock, not in the exported image (blkid/file cannot see
it); the block hook mirrors it in the synthetic
/sys/block/<dev>/{queue/rotational,removable,size} and libblkid reads the
synthetic device.  It changes nothing about how the bytes are stored.

The filesystems can also be read back through the library: `cfs_fat`
(FAT32 read/write), `cfs_exfat_fs` (exFAT read/write) and `cfs_ext4_fs`
(ext2/3/4 read) take a `(base, size)` range and do not need a mount.

The produced container is a **real disk image**, so the usual tools work on
it once it is exported:

```sh
./cfs-tool cat disk.cfs @block > disk.img      # export the disk image
sudo losetup -f --show disk.img                # /dev/loop0
sudo mount /dev/loop0p1 /mnt/disk              # partition 1
sudo umount /mnt/disk && sudo losetup -d /dev/loop0
```

Installing from an ISO:

```sh
# Live media: GPT, system partition marked read-only, no persistence
./cfs-tool install alpine.iso 1G live.cfs --live

# ... plus a persistent ext4 partition at the end of the disk
./cfs-tool install alpine.iso 1G live.cfs --live --persistent 256M

# UEFI-bootable disk: an ESP holding the ISO's El Torito EFI image, then the
# ISO tree on a writable system partition (--uefi --live makes it read-only)
./cfs-tool install alpine.iso 1G uefi.cfs --uefi

# Size the system partition explicitly; the rest of the disk stays unallocated
./cfs-tool install alpine.iso 1G uefi.cfs --uefi --root 512M --esp 64M

# A disk that actually boots the live system under UEFI: the stock GRUB in
# the ISO's EFI image finds its root by the ISO9660 label, so the ISO also
# goes into its own partition
./cfs-tool install alpine.iso 1G live.cfs --uefi --iso-part

# "install into partition n" on n equal Linux partitions (MBR; -g for GPT)
./cfs-tool install alpine.iso 1G root.cfs -p 1

# No partition table at all (tests / stand-alone filesystem; not a disk)
./cfs-tool install alpine.iso 64M bare.cfs --bare
```

`install` always needs a layout.  Without one it exits non-zero and prints a
usage hint instead of silently formatting the bare device.

The `--live` layout is:

| # | Contents | Type | Flags |
|---|----------|------|-------|
| 1 | ext4 holding the ISO tree | Linux filesystem | GPT read-only (attribute bit 60) |
| 2 | empty ext4, only with `--persistent <size>` | Linux filesystem | — |

The `--uefi` layout puts an EFI system partition first (FAT, type 0xEF, GPT
EFI GUID).  The ESP is a fresh FAT32 volume holding the files from the ISO's
El Torito EFI image (Alpine's holds `EFI/BOOT/BOOTX64.EFI`, the GRUB the
firmware loads) — the same thing an installer does, so the ESP can be any
size and take more loaders later.  `--esp-raw` writes the image verbatim
instead, and an ESP below the FAT32 minimum (33MiB) falls back to that.
`--iso-part` adds one more partition holding the ISO image itself: the
loader that ships in the ISO's EFI image looks its root up by the ISO9660
volume label, so with it the disk boots the live system (verified in QEMU
with OVMF up to the Alpine login prompt).  The
ESP is 64MiB by default (`--esp` overrides it) and the system partition takes
the rest unless `--root` gives a size, in which case the remaining space is
left unallocated.

Partitions start on 1MiB boundaries and the system partition ends before the
backup GPT; the `--persistent` and `--root` sizes are rounded up to a whole
MiB.  `--mbr`
replaces GPT with MBR; MBR has no read-only attribute,
so the system partition is not marked read-only (the command warns).  For
`--live` no bootloader (El Torito, GRUB, extlinux) is written: the result is
a real disk, but making it boot is a separate step.  `--uefi` does make the
disk bootable: it builds the ESP from the ISO's El Torito EFI image, and
`--iso-part` adds the ISO image itself so the stock loader finds its root.

`-p <n>` creates *n* equal Linux (0x83) partitions and installs into
partition *n*.  `--bare` keeps the old behaviour of formatting the whole
device with no table; it is not a disk layout and exists for tests and
stand-alone filesystems.

Partition table editing, when you need it:

```sh
./cfs-tool partlabel disk.cfs mbr
./cfs-tool partadd disk.cfs linux 2048 65535 --boot     # sectors; end inclusive
./cfs-tool partadd disk.cfs linux 1M 32M                # or K/M/G suffixes
./cfs-tool partlist disk.cfs
./cfs-tool parttype disk.cfs 1 fat32
./cfs-tool partdel disk.cfs 1
./cfs-tool partwrite disk.cfs 1 payload.bin             # write a file into a partition
./cfs-tool partread disk.cfs 1 out.bin --len 2048        # read it back
./cfs-tool partattr disk.cfs 1                           # GPT attribute bits (ro/…)
./cfs-tool partattr disk.cfs 1 --clear 0x1000000000000000  # drop the read-only bit
```

Types: `linux fat32 fat16 efi swap ntfs 0xNN`.

### A flash medium: stored raw, executed in place

`@block` is a compressed *disk image*. A flash medium is the other kind of
storage: `@flash.<tag>` is a real flash device held as one contiguous,
uncompressed range of the container file, so a program can execute from it
without a copy.

```sh
./cfs-tool flash init fw.cfs uefi --type nor --size 16M --xip
./cfs-tool flash info fw.cfs uefi
./cfs-tool flash write fw.cfs uefi firmware.bin --erase --verify
./cfs-tool flash read fw.cfs uefi out.bin
./cfs-tool flash erase fw.cfs uefi
./cfs-tool flash bad fw.cfs uefi --list
./cfs-tool flash bad fw.cfs uefi --mark 12     # record a bad erase block
```

Rules the medium enforces (they are what makes it a flash device and not a
file):

- `erase` works on whole erase blocks and fills them with `0xFF`;
- `write` may only clear bits (1 → 0), may not cross a program page, and is
  refused unless the target bytes are erased — no read-modify-write masks;
- a violation returns an error; nothing is silently truncated or rounded.

Profiles and their defaults (`--page`, `--erase`, `--sector` override them):

| `--type` | sector | page | erase | use |
|---|---|---|---|---|
| `nor` | 512 | 256 | 4 KiB | SPI NOR: firmware volume, variables |
| `nand` | 512 | 2048 | 128 KiB | raw NAND (no OOB/ECC) |
| `mcu` | 512 | 1024 | 4 KiB | Cortex-M internal flash |
| `emmc` | 512 | 512 | 512 KiB | managed (reserved; not creatable yet) |

`--size` is what the guest sees; the 4 KiB descriptor after the medium is
not part of it. Creating a medium writes its whole size to disk — a 1 GB
medium costs 1 GB of host space, and that is deliberate: XIP needs real
bytes, not a sparse hole that reads as zero.

**XIP.** The medium's first byte is page-aligned in the container file, so a
consumer can map it directly:

```sh
cfs_flash_extent(f, &fd, &file_off, &len);
mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, file_off);
```

`cfs_flash_map()` does the same mapping for callers that do not need to
choose the address.

**Compaction.** A medium created with `--xip` promises that its extent never
moves (a consumer may be holding that mapping), so `cfs-tool compact` refuses
such a container with `EOPNOTSUPP`. Without `--xip` the medium is just an
image inside a container: `compact` copies it verbatim and updates its
offset.

---

## 5. Four ways to reach the data

### 5.1 `cfs-tool` — always works

No mount, no kernel support, no root. This is the reference implementation
and the thing to compare against when another path looks wrong.

### 5.2 FUSE — a real mount point

```sh
sudo mkdir -p /mnt/cfs
./cfs-fuse disk.cfs /mnt/cfs
fusermount3 -u /mnt/cfs
```

Needs `/dev/fuse` and `fusermount3` (package `fuse3`). Implements
`getattr, readdir, open, read, write, create, mkdir, unlink, rename,
truncate, symlink, readlink, utimens, statfs`. `chmod`/`chown` are not
implemented, for the same reason the namespace has no permission bits.

### 5.3 The file hook — no root, one process tree

```sh
LD_PRELOAD=./cfs_preload.so CFS_FILE=$PWD/out.cfs CFS_MOUNT=/tmp/mnt \
    cat /tmp/mnt/notes.md
```

or, interactively:

```sh
./cfs-tool mount out.cfs /tmp/mnt      # spawns $SHELL with the hook loaded
```

What to expect, and what not to:

- **Whole-file semantics.** A container path behaves like a file that is read
  into memory on open and written back on close. Files larger than RAM are
  not practical.
- **`ls` works, `ls -l` lies.** The hook interposes libc's `stat`, but modern
  coreutils use `statx`/`readlinkat`, which it does not intercept: sizes and
  symlink targets from those tools come from the host directory (which is
  empty), not from the container. Use the shell builtins (`test -e`,
  `test -L`) or `cfs-tool stat`.
- **Shell redirection is not captured.** In `echo hi > /tmp/mnt/x`, bash's
  `dup2` of a virtual fd only updates the hook's private table; a child
  process writes to its real stdout. Write through the library, FUSE, or
  `test/preload_probe.c`.
- **One writer per container.** see section 7.
- **Membership follows the environment.** The process that mounts the file
  sets `CFS_MOUNT_TREE`; children that inherit it are inside the tree and
  never take the lock themselves.

`test/preload_probe.c` is the in-process way to exercise this path:

```sh
cc -O2 test/preload_probe.c -o test/preload_probe
LD_PRELOAD=./cfs_preload.so CFS_FILE=$PWD/out.cfs CFS_MOUNT=/tmp/mnt \
    ./test/preload_probe write /tmp/mnt/hello hi
```

### 5.4 The block hook — `/dev/vda` without root... until `mount`

```sh
LD_PRELOAD=./cfs_block_hook.so \
CFS_BLOCK_FILE=$PWD/disk.cfs CFS_BLOCK_DEV=/dev/vda CFS_BLOCK_PARTS=1 \
    mount /dev/vda /mnt/disk
```

The hook answers the ioctls and I/O a block device gets (`BLKGETSIZE64`,
`BLKSSZGET`, `BLKRRPART`, `BLKPG`, reads and writes at any offset), exposing
the whole disk and its partitions (`/dev/vda1`, `CFS_BLOCK_PARTS=1`).
`CFS_SECTOR_SIZE=4096` presents 4K sectors.

`mount` still needs the privilege it always needs.

---

## 6. Check and reclaim

```sh
./cfs-tool verify out.cfs            # structure: superblock, inode/block tables,
                                     # dedup references, @store accounting
./cfs-tool verify out.cfs --deep     # also decodes every block and re-reads
                                     # every file through the library
./cfs-tool compact out.cfs           # rewrite, reclaim orphaned blocks
```

`verify` parses the container itself rather than going through the library,
so a container the library refuses to open can still be inspected; `--deep`
is the cross-check that needs the library.

Physical quota, for a container that must not grow past a host limit:

```sh
CFS_MAX_PHYSICAL=$((100*1024*1024)) ./cfs-tool pack /tmp/bigdir out.cfs
```

Data blocks are refused past it (`CFS_ENOSPC`); the superblock and inode
table are never refused, so "full" means full, not broken.

---

## 7. Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `CFS_FILE` | file hook | container to serve |
| `CFS_MOUNT` | file hook | host directory that becomes the mount point |
| `CFS_MOUNT_TREE` | file hook | set by the process that took the lock; inherited by children, which then never take it |
| `CFS_NO_LOCK` | library, hooks | `1` skips the advisory lock. For inspecting an idle container; it does **not** make concurrent writing safe |
| `CFS_MAX_PHYSICAL` | library, tool | hard cap, in bytes, on the host file (0 = unlimited) |
| `CFS_BLOCK_FILE` | block hook | container backing the device |
| `CFS_BLOCK_DEV` | block hook | device name to present (`/dev/vda`) |
| `CFS_BLOCK_PARTS` | block hook | `1` exposes `/dev/vdaN` partitions |
| `CFS_SECTOR_SIZE` | block hook | `512` (default) or `4096` |
| `CFS_RAW` | `cfs-fuse` | serve a container uncompressed |
| `CFS_FLASH_SYNC` | `cfs_flash_*` | `each` fsyncs after every program/erase (power-loss tests) |
| `CFS_PDBG` | file hook | print hook diagnostics to stderr |

---

## 8. When it goes wrong

**`[cfs] <file> is locked by another process: Device or resource busy`**
Another process holds the container's exclusive lock — typically a `cfs-tool`
command, a FUSE mount, or another container tree. The hook retries for 400ms
first. Wait for the holder to exit, or use `CFS_NO_LOCK=1` for a read-only
inspection.

**The hook reads empty files / `[cfs] FAILED to open`**
The container was not opened at all, so every path fell through to the host
filesystem. Check `CFS_FILE` and `CFS_MOUNT` are absolute and that the file
exists; set `CFS_PDBG=1` to see the hook's decisions.

**A file removed in another process is still "there"**
Each process loads the inode table when it opens the container. A long-lived
process (your shell) does not see deletions made by a *different* process
until it restarts. `cfs-tool` and FUSE always read the current state.

**`cat: cannot open ...: No such file or directory` for a path you just listed**
You are inside a path that resolves outside `CFS_MOUNT` (the hook only serves
paths under it), or the process is a child of a tree whose mount point has a
different name.

**Disk full on the test machine**
A container being packed into `/tmp` on a machine where `/tmp` is a small
tmpfs is the usual cause. Pack into a real filesystem.

**`cfs-fuse: error: fuse3 not found`**
The binary is only built when `pkg-config --exists fuse3` succeeds. Install
`fuse3`/`fuse3-dev` (or `libfuse3-dev`), then `make cfs-fuse`.

---

## 9. Using it as a library

```c
#include "cfs.h"

CFS *c = cfs_open("out.cfs", CFS_RDWR);
if (!c) return 1;                       /* errno says why */

cfs_write(c, "hello.txt", "hi\n", 3);

size_t n; void *buf = cfs_read_all(c, "hello.txt", &n);
write(1, buf, n);
free(buf);
cfs_close(c);                           /* releases the lock */
```

`cfs_open` takes the container's advisory lock before reading anything: one
writer at a time, readers shared. `cfs_tool.c`, `cfs-fuse.c` and both hooks
are built on exactly this API and nothing else, so anything they can do is
available to a program.
