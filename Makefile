.PHONY: test testall clean fuzz test-flash

# Target-specific ISA flags: NEON on aarch64, a conservative x86-64 baseline
# elsewhere (the NEON paths are compiled out there).  Override with ARCHFLAGS=.
ARCH := $(shell uname -m)
ifeq ($(ARCH),aarch64)
ARCHFLAGS ?= -march=armv8-a+simd
else
ARCHFLAGS ?= -march=x86-64-v2
endif
CFLAGS = -std=gnu11 -fPIC -Wall -O3 $(ARCHFLAGS) -I. -I.. -I$(CPENC_DIR)

OBJS = cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_verify.o cfs_mkfs_ext4.o cfs_mkfs_fat32.o cfs_fat.o cfs_mkfs_exfat.o cfs_exfat_fs.o cfs_ext4_install.o cfs_iso9660.o cfs_ext4_fs.o
# cpenc is the sibling codec project. Default to ../libcpool (the layout set
# up by scripts/setup-cpenc.sh), but also accept a plain sibling clone named
# ../cpenc; override with CPENC_DIR=/path/to/cpenc.
CPENC_DIR ?= $(if $(wildcard ../libcpool/cpenc.h),../libcpool,$(if $(wildcard ../cpenc/cpenc.h),../cpenc,../libcpool))
CPENC = $(CPENC_DIR)/cpenc.o

# cfs_preload.so is what `cfs-tool mount` and the documented file-hook path
# load, so a plain `make` has to produce it; leaving it to `make testall`
# meant the README's first example failed on a clean checkout.
all: $(OBJS) cfs-tool cfs_preload.so cfs_block_hook.so

cfs.o: cfs.c cfs_internal.h cfs.h cfs_format.h cfs_flash.h $(CPENC_DIR)/cpenc.h
	cc $(CFLAGS) -c cfs.c -o cfs.o

# Flash media: a raw extent in the container plus its two-copy descriptor.
# cfs.c calls into it (compact's XIP refusal, inode validation), so every
# binary that links cfs.o links this too.
cfs_flash.o: cfs_flash.c cfs_flash.h cfs_internal.h cfs_format.h cfs.h
	cc $(CFLAGS) -c cfs_flash.c -o cfs_flash.o

cfs_part.o: cfs_part.c cfs_part.h cfs_internal.h cfs_format.h
	cc $(CFLAGS) -c cfs_part.c -o cfs_part.o

cfs_dedup.o: cfs_dedup.c cfs_dedup.h cfs_format.h
	cc $(CFLAGS) -c cfs_dedup.c -o cfs_dedup.o

# Container self-check: needs the same codec cfs.c decodes with, but none of
# cfs.c's internals — it parses the container itself (see cfs_verify.c).
cfs_verify.o: cfs_verify.c cfs.h cfs_format.h cfs_dedup.h $(CPENC_DIR)/cpenc.h
	cc $(CFLAGS) -c cfs_verify.c -o cfs_verify.o

# Shared codec lives in the sibling project; build it on demand so a clean
# checkout can run the tests without a manual step there first.
$(CPENC_DIR)/%.o:
	$(MAKE) -C $(CPENC_DIR) $*.o

cfs_mkfs_fat32.o: cfs_mkfs_fat32.c cfs.h
	cc $(CFLAGS) -c cfs_mkfs_fat32.c -o cfs_mkfs_fat32.o

# FAT32 reader/writer: BPB parse, directory/LFN, files, allocation.
cfs_fat.o: cfs_fat.c cfs_fat.h cfs.h
	cc $(CFLAGS) -c cfs_fat.c -o cfs_fat.o

cfs_mkfs_exfat.o: cfs_mkfs_exfat.c cfs.h
	cc $(CFLAGS) -c cfs_mkfs_exfat.c -o cfs_mkfs_exfat.o

# exFAT reader/writer: boot-sector parse, entry sets, chains, bitmap.
cfs_exfat_fs.o: cfs_exfat_fs.c cfs_exfat_fs.h cfs.h
	cc $(CFLAGS) -c cfs_exfat_fs.c -o cfs_exfat_fs.o

cfs_mkfs_ext4.o: cfs_mkfs_ext4.c cfs.h
	cc $(CFLAGS) -c cfs_mkfs_ext4.c -o cfs_mkfs_ext4.o

cfs_ext4_install.o: cfs_ext4_install.c cfs.h cfs_iso9660.h
	cc $(CFLAGS) -c cfs_ext4_install.c -o cfs_ext4_install.o

# Read-only ext2/3/4 driver: shares the on-disk structures in cfs_ext4.h and
# talks only through cfs_block_read().
cfs_ext4_fs.o: cfs_ext4_fs.c cfs_ext4_fs.h cfs_ext4.h cfs.h
	cc $(CFLAGS) -c cfs_ext4_fs.c -o cfs_ext4_fs.o

cfs_iso9660.o: cfs_iso9660.c cfs_iso9660.h cfs.h
	cc $(CFLAGS) -c cfs_iso9660.c -o cfs_iso9660.o

# v9 sealed-container core (S0 primitives + S1 format).  Needs OpenSSL, so it
# is deliberately NOT in $(OBJS)/all: a machine without libssl can still build
# everything else, and `make test` probes for it before opting the suite in.
cfs_seal.o: cfs_seal.c cfs_seal.h
	cc $(CFLAGS) -c cfs_seal.c -o cfs_seal.o

test/iso_mk.o: test/iso_mk.c test/iso_mk.h
	cc $(CFLAGS) -c test/iso_mk.c -o test/iso_mk.o

# ext4 reader acceptance: synthetic ISO install, host mke2fs images
# (extent tree, uninit extents, holes, htree), 1K/ext2/ext3 layouts,
# corruption and the real Alpine ISO when present.
test/cfs_ext4_read_test: test/cfs_ext4_read_test.c cfs_ext4_fs.o cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o test/iso_mk.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) test/cfs_ext4_read_test.c cfs_ext4_fs.o cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o test/iso_mk.o $(CPENC_DIR)/cpenc.o -lm -o $@

test/ext2_read.o: test/ext2_read.c test/ext2_read.h
	cc $(CFLAGS) -c test/ext2_read.c -o test/ext2_read.o

cfs_path.o: cfs_path.c cfs_path.h
	cc $(CFLAGS) -c cfs_path.c -o cfs_path.o

cfs_preload.so: cfs_preload.c cfs_path.o cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o cfs.h cfs_format.h cfs_dedup.h
	cc $(CFLAGS) -fPIC cfs_preload.c cfs_path.o cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -shared -ldl -lm -o cfs_preload.so

cfs-tool: cfs-tool.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_verify.o cfs_mkfs_fat32.o cfs_fat.o cfs_mkfs_exfat.o cfs_mkfs_ext4.o cfs_mkfs_swap.c cfs_ext4_install.o cfs_iso9660.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) cfs-tool.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_verify.o cfs_mkfs_fat32.o cfs_fat.o cfs_mkfs_exfat.o cfs_mkfs_ext4.o cfs_mkfs_swap.c cfs_ext4_install.o cfs_iso9660.o $(CPENC_DIR)/cpenc.o -lm -o cfs-tool

cfs_block_hook.so: cfs_block_hook.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o $(CPENC_DIR)/cpenc.o cfs.h cfs_format.h cfs_part.h cfs_dedup.h
	cc $(CFLAGS) -fPIC cfs_block_hook.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -shared -ldl -lm -pthread -o cfs_block_hook.so

# The seal test needs OpenSSL 3.5+ headers and libcrypto (Argon2id KDF).
# Older OpenSSL (for example 3.0) or a host without libssl-dev lacks the
# headers/parameters, so probe once and skip the suite there rather than
# break `make test`.
HAS_OPENSSL := $(shell printf '%s\n' \
	'#include <openssl/opensslv.h>' \
	'#if OPENSSL_VERSION_NUMBER < 0x30500000L' \
	'#error "OpenSSL 3.5+ required for Argon2id"' \
	'#endif' \
	'#include <openssl/core_names.h>' \
	'#include <openssl/evp.h>' \
	'#include <openssl/kdf.h>' \
	'#include <openssl/params.h>' \
	'#include <openssl/pem.h>' \
	'#include <openssl/rsa.h>' \
	'#include <openssl/x509.h>' \
	'#ifndef OSSL_KDF_PARAM_ARGON2_LANES' \
	'#error "OpenSSL Argon2id parameters missing"' \
	'#endif' \
	'int main(void){ EVP_KDF *k = EVP_KDF_fetch(NULL, "ARGON2ID", NULL); if (k) EVP_KDF_free(k); return 0; }' | \
	cc -x c - -lcrypto -o /dev/null >/dev/null 2>&1 && echo yes)

# FUSE needs libfuse3 (apk add fuse3-dev); built only where available.
HAS_FUSE := $(shell pkg-config --exists fuse3 2>/dev/null && echo yes)
FUSE_CFLAGS := $(shell pkg-config --cflags fuse3 2>/dev/null)
FUSE_LIBS := $(shell pkg-config --libs fuse3 2>/dev/null)
ifeq ($(HAS_FUSE),yes)
all: cfs-fuse
cfs-fuse: cfs-fuse.c cfs-fuse-main.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) $(FUSE_CFLAGS) cfs-fuse-main.c cfs-fuse.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o $(CPENC_DIR)/cpenc.o $(FUSE_LIBS) -lm -o cfs-fuse

# Same tool, with the FUSE implementation linked in as `cfs-tool fuse`.
cfs-tool-fuse: cfs-tool.c cfs-fuse.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_verify.o cfs_mkfs_fat32.o cfs_fat.o cfs_mkfs_exfat.o cfs_mkfs_ext4.o cfs_mkfs_swap.c cfs_ext4_install.o cfs_iso9660.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) -DCFS_WITH_FUSE $(FUSE_CFLAGS) cfs-tool.c cfs-fuse.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_verify.o cfs_mkfs_fat32.o cfs_fat.o cfs_mkfs_exfat.o cfs_mkfs_ext4.o cfs_mkfs_swap.c cfs_ext4_install.o cfs_iso9660.o $(CPENC_DIR)/cpenc.o $(FUSE_LIBS) -lm -o cfs-tool-fuse
endif

# Partition-layer regressions.  The block-hook case re-executes the test under
# LD_PRELOAD and the mkfs/install cases drive cfs-tool, so both are built first.
test/cfs_part_fix_test: test/cfs_part_fix_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o test/iso_mk.o $(CPENC_DIR)/cpenc.o cfs-tool cfs_block_hook.so
	cc $(CFLAGS) test/cfs_part_fix_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o test/iso_mk.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_part_fix_test

# ISO9660/Rock Ridge guard rails: recursion bounds, CE budget, identifier
# validation, duplicate names, empty/oversized symlinks, SP gating and the
# multi-extent edges.
test/cfs_iso_rr_test: test/cfs_iso_rr_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o test/iso_mk.o test/ext2_read.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) test/cfs_iso_rr_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o test/iso_mk.o test/ext2_read.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_iso_rr_test

# El Torito boot catalog: synthetic BIOS/EFI/Mac catalogs, hostile
# validation entries and section counts, plus the real Alpine ISO when it
# is present ($ALPINE_ISO or argv[1]).
test/cfs_el_torito_test: test/cfs_el_torito_test.c cfs_iso9660.c cfs_iso9660.h
	cc $(CFLAGS) test/cfs_el_torito_test.c cfs_iso9660.c -o test/cfs_el_torito_test

# UEFI install forms (--uefi/--esp/--esp-raw/--root/--iso-part): drives the
# built cfs-tool and re-reads the result with independent GPT/MBR, FAT and
# ext4 parsers.
test/cfs_uefi_install_test: test/cfs_uefi_install_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o cfs_fat.o cfs_ext4_fs.o test/iso_mk.o test/ext2_read.o $(CPENC_DIR)/cpenc.o cfs-tool
	cc $(CFLAGS) test/cfs_uefi_install_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_iso9660.o cfs_fat.o cfs_ext4_fs.o test/iso_mk.o test/ext2_read.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_uefi_install_test

test: $(OBJS) $(CPENC) test/iso_mk.o test/ext2_read.o test/cfs_part_fix_test test/cfs_iso_rr_test test/cfs_el_torito_test test/cfs_ext4_read_test test/cfs_uefi_install_test
	cc $(CFLAGS) test/cfs_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_test
	./test/cfs_test
	@echo "=== cfs_rw_test ==="
	cc $(CFLAGS) test/cfs_rw_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_rw_test
	./test/cfs_rw_test
	@echo "=== cfs_dir_test ==="
	cc $(CFLAGS) test/cfs_dir_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_dir_test
	./test/cfs_dir_test
	@echo "=== cfs_new_test ==="
	cc $(CFLAGS) test/cfs_new_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_new_test
	./test/cfs_new_test
	@echo "=== cfs_compact_test ==="
	cc $(CFLAGS) test/cfs_compact_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_compact_test
	./test/cfs_compact_test
	@echo "=== cfs_block_test ==="
	cc $(CFLAGS) test/cfs_block_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_block_test
	./test/cfs_block_test
	@echo "=== cfs_block_trace_test ==="
	cc $(CFLAGS) test/cfs_block_trace_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_block_trace_test
	./test/cfs_block_trace_test
	@echo "=== cfs_part_test ==="
	cc $(CFLAGS) test/cfs_part_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.c cfs_mkfs_fat32.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_part_test
	./test/cfs_part_test
	@echo "=== cfs_part_fix_test ==="
	./test/cfs_part_fix_test
	@echo "=== cfs_fat_test ==="
	cc $(CFLAGS) test/cfs_fat_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_mkfs_fat32.o cfs_fat.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_fat_test
	./test/cfs_fat_test
	@echo "=== cfs_exfat_test ==="
	cc $(CFLAGS) test/cfs_exfat_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_mkfs_exfat.o cfs_exfat_fs.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_exfat_test
	./test/cfs_exfat_test
	@echo "=== cfs_install_test ==="
	cc $(CFLAGS) test/cfs_install_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o cfs_mkfs_ext4.o cfs_ext4_install.o cfs_ext4_fs.o cfs_iso9660.o test/iso_mk.o test/ext2_read.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_install_test
	./test/cfs_install_test
	@echo "=== cfs_ext4_read_test ==="
	./test/cfs_ext4_read_test
	@echo "=== cfs_uefi_install_test ==="
	./test/cfs_uefi_install_test
	@echo "=== cfs_iso_rr_test ==="
	./test/cfs_iso_rr_test
	@echo "=== cfs_el_torito_test ==="
	./test/cfs_el_torito_test
	@echo "=== cfs_dedup_test ==="
	cc $(CFLAGS) test/cfs_dedup_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_dedup_test
	./test/cfs_dedup_test
	@echo "=== cfs_dedup_write_test ==="
	cc $(CFLAGS) test/cfs_dedup_write_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_dedup_write_test
	./test/cfs_dedup_write_test
	@echo "=== cfs_dedup_writepath_test ==="
	cc $(CFLAGS) test/cfs_dedup_writepath_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_verify.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_dedup_writepath_test
	./test/cfs_dedup_writepath_test
	@echo "=== cfs_dedup_codec_test ==="
	cc $(CFLAGS) test/cfs_dedup_codec_test.c cfs_dedup.c -o test/cfs_dedup_codec_test
	./test/cfs_dedup_codec_test
	@echo "=== cfs_path_test ==="
	cc $(CFLAGS) test/cfs_path_test.c cfs_path.c -o test/cfs_path_test
	./test/cfs_path_test
	@echo "=== cfs_regress_test ==="
	cc $(CFLAGS) test/cfs_regress_test.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_regress_test
	./test/cfs_regress_test
	@echo "=== cfs_fixA_test ==="
	cc $(CFLAGS) test/cfs_fixA_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_verify.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_fixA_test
	./test/cfs_fixA_test
	@echo "=== cfs_crash_test ==="
	cc $(CFLAGS) test/cfs_crash_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_verify.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_crash_test
	./test/cfs_crash_test
	@echo "=== cfs_mkfs_test ==="
	cc $(CFLAGS) test/cfs_mkfs_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_mkfs_ext4.o cfs_mkfs_fat32.o cfs_mkfs_exfat.o cfs_mkfs_swap.c $(CPENC_DIR)/cpenc.o -lm -o test/cfs_mkfs_test
	./test/cfs_mkfs_test
	@echo "=== cfs_preload_test ==="
	cc $(CFLAGS) test/preload_probe.c -o test/preload_probe
	$(MAKE) cfs_preload.so && sh ./test/cfs_preload_test.sh
ifeq ($(HAS_OPENSSL),yes)
	@echo "=== cfs_seal_test ==="
	cc $(CFLAGS) test/cfs_seal_test.c cfs_seal.c -lcrypto -o test/cfs_seal_test
	./test/cfs_seal_test
else
	@echo "=== cfs_seal_test: skipped (need OpenSSL 3.5+ headers/libcrypto with Argon2id) ==="
endif

# Flash-medium regressions: creation/layout, the raw program rules, XIP,
# compact's refusal, and the container-level file guards.  Built by `test-flash`
# but deliberately not run from `test:` — the maintainer runs this suite on the
# test host.  cfs_verify.o is needed for the verify case (D19); the medium
# itself lives in cfs_flash.o.
test/cfs_flash_test: test/cfs_flash_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_verify.o $(CPENC_DIR)/cpenc.o
	cc $(CFLAGS) test/cfs_flash_test.c cfs.o cfs_flash.o cfs_dedup.o cfs_verify.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_flash_test

test-flash: test/cfs_flash_test
	@echo "built test/cfs_flash_test (not run)"

# Container-level benchmark: sequential/random I/O, small files, compact.
bench: test/bench_cfs test/bench_gen test/bench_tables
	$(MAKE) -C $(CPENC_DIR) bench

test/bench_tables: test/bench_tables.c
	cc $(CFLAGS) test/bench_tables.c -o test/bench_tables

test/bench_gen: test/bench_gen.c
	cc $(CFLAGS) test/bench_gen.c -o test/bench_gen

# Build the corpora and run the whole survey (see test/bench_all.sh).
corpus: test/bench_gen test/bench_tables
	sh ./test/bench_corpus.sh
	./test/bench_gen $(HOME)/bench/corpus 32
	./test/bench_tables $(HOME)/bench/corpus 32

bench-run: bench corpus
	bash ./test/bench_all.sh

check-bench:
	sh -n test/bench_corpus.sh
	bash -n test/bench_all.sh
	bash -n test/bench_tools.sh
	bash -n test/bench_dedup.sh
	@echo "bench scripts: syntax ok"

# Drop the corpora and scratch the benchmark run leaves behind.
clean-bench:
	rm -rf $(HOME)/bench/corpus $(HOME)/bench/plain.bin $(HOME)/bench/bench.cfs
	rm -rf /tmp/benchtools.* /tmp/benchdedup.*

test/bench_cfs: test/bench_cfs.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC)
	cc $(CFLAGS) test/bench_cfs.c cfs.o cfs_flash.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/bench_cfs

# Deep stress tests (random writes, block-cap fallback, part loops).  The
# "flaky under PRoot" note that used to live here was a bug in the test
# itself (a 512-byte buffer written 1024 bytes wide), now fixed.
stress: $(OBJS) $(CPENC)
	cc $(CFLAGS) test/cfs_stress_test.c cfs.o cfs_flash.o cfs_part.o cfs_dedup.o $(CPENC_DIR)/cpenc.o -lm -o test/cfs_stress_test
	./test/cfs_stress_test

testall: test cfs-tool cfs_preload.so cfs_block_hook.so
	@echo "=== cfs-tool smoke test ==="
	./cfs-tool 2>&1 | head -1
	@echo "=== ext4 fsck acceptance ==="
	cc $(CFLAGS) test/iso_gen.c test/iso_mk.o -o test/iso_gen
	chmod +x test/cfs_ext4_fsck_test.sh
	./test/cfs_ext4_fsck_test.sh
	@echo "=== exfat fsck/mount acceptance ==="
	chmod +x test/cfs_exfat_fsck_test.sh
	./test/cfs_exfat_fsck_test.sh
	@echo "=== block hook test ==="
	cc $(CFLAGS) test/vblk_probe.c -pthread -o test/vblk_probe
	chmod +x test/cfs_block_hook_test.sh
	./test/cfs_block_hook_test.sh
	@echo "Tests: $(shell make test 2>&1 | grep '=== 0 failures ===' | wc -l) suites passed"

# Fuzz the container parser: libFuzzer + UBSan + guard pages (needs compiler-rt).
fuzz:
	sh test/fuzz.sh $(SECS)

clean:
	rm -f $(OBJS) cfs_seal.o cfs_preload.o cfs_preload.so cfs-tool cfs-tool-fuse cfs_block_hook.so cfs-fuse
	rm -f test/iso_mk.o test/ext2_read.o test/vblk_probe test/iso_gen
	rm -f test/cfs_regress_test test/cfs_fixA_test test/cfs_crash_test test/cfs_part_fix_test test/cfs_test test/cfs_rw_test test/cfs_dir_test test/cfs_new_test test/cfs_compact_test test/cfs_block_test test/cfs_block_trace_test test/cfs_part_test test/cfs_stress_test test/vblk_probe
	rm -f test/cfs_iso_rr_test test/cfs_install_test test/cfs_el_torito_test test/cfs_fat_test test/cfs_uefi_install_test
	rm -f test/cfs_exfat_test test/cfs_ext4_read_test
	rm -f test/cfs_mkfs_test test/preload_probe
	rm -f test/cfs_flash_test
	rm -f test/cfs_dedup_test test/cfs_dedup_write_test test/cfs_dedup_writepath_test test/cfs_dedup_codec_test
	rm -f test/cfs_seal_test
	rm -f test/bench_cfs test/fuzz_cfs
