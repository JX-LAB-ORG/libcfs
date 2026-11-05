/* cfs_ext4.h — Minimal ext4 structures for cfs-tool mkfs */

#include <stdint.h>
#include <stddef.h>

#define EXT4_SUPER_MAGIC    0xEF53
#define EXT4_SB_OFFSET      1024
#define EXT4_SB_SIZE        1024
#define EXT4_MIN_BLOCK_SIZE 1024
#define EXT4_DEF_BLOCK_SIZE 4096
#define EXT4_ROOT_INO       2
#define EXT4_GOOD_OLD_INODE_SIZE 128
#define EXT4_INODE_SIZE     256

/* Superblock */
typedef struct __attribute__((packed)) {
    uint32_t s_inodes_count;
    uint32_t s_blocks_count_lo;
    uint32_t s_r_blocks_count_lo;
    uint32_t s_free_blocks_count_lo;
    uint32_t s_free_inodes_count;
    uint32_t s_first_data_block;
    uint32_t s_log_block_size;     /* 0=1K, 1=2K, 2=4K */
    uint32_t s_log_cluster_size;
    uint32_t s_blocks_per_group;
    uint32_t s_clusters_per_group;
    uint32_t s_inodes_per_group;
    uint32_t s_mtime;
    uint32_t s_wtime;
    uint16_t s_mnt_count;
    uint16_t s_max_mnt_count;
    uint16_t s_magic;              /* 0xEF53 */
    uint16_t s_state;
    uint16_t s_errors;
    uint16_t s_minor_rev_level;
    uint32_t s_lastcheck;
    uint32_t s_checkinterval;
    uint32_t s_creator_os;
    uint32_t s_rev_level;          /* 1 = dynamic */
    uint16_t s_def_resuid;
    uint16_t s_def_resgid;
    /* Extended fields (rev_level >= 1) */
    uint32_t s_first_ino;
    uint16_t s_inode_size;
    uint16_t s_block_group_nr;
    uint32_t s_feature_compat;
    uint32_t s_feature_incompat;
    uint32_t s_feature_ro_compat;
    uint8_t  s_uuid[16];
    char     s_volume_name[16];
    char     s_last_mounted[64];
    uint32_t s_algorithm_usage;
    uint8_t  s_prealloc_blocks;
    uint8_t  s_prealloc_dir_blocks;
    uint16_t s_reserved_gdt_blocks;
    uint8_t  s_journal_uuid[16];
    uint32_t s_journal_inum;
    uint32_t s_journal_dev;
    uint32_t s_last_orphan;
    uint32_t s_hash_seed[4];
    uint8_t  s_def_hash_version;
    uint8_t  s_journal_backup_type;
    uint16_t s_desc_size;
    uint32_t s_default_mount_opts;
    uint32_t s_first_meta_bg;
    uint32_t s_mkfs_time;
    uint32_t s_journal_blocks[17];
    uint32_t s_blocks_count_hi;   /* high 32 bits of block count */
    uint32_t s_r_blocks_count_hi;
    uint32_t s_free_blocks_count_hi;
    uint16_t s_min_extra_isize;
    uint16_t s_want_extra_isize;
    uint32_t s_flags;
    uint16_t s_raid_stride;
    uint16_t s_mmp_interval;
    uint64_t s_mmp_block;
    uint32_t s_raid_stripe_width;
    uint8_t  s_log_groups_per_flex;
    uint8_t  s_checksum_type;
    uint8_t  s_encryption_level;
    uint8_t  s_reserved_pad;
    uint64_t s_kbytes_written;
    uint32_t s_snapshot_inum;
    uint32_t s_snapshot_id;
    uint64_t s_snapshot_r_blocks_count;
    uint32_t s_snapshot_list;
    uint32_t s_error_count;
    uint32_t s_first_error_time;
    uint32_t s_first_error_ino;
    uint64_t s_first_error_block;
    uint8_t  s_first_error_func[32];
    uint32_t s_first_error_line;
    uint32_t s_last_error_time;
    uint32_t s_last_error_ino;
    uint32_t s_last_error_line;
    uint64_t s_last_error_block;
    uint8_t  s_last_error_func[32];
    uint8_t  s_mount_opts[64];
    uint32_t s_usr_quota_inum;
    uint32_t s_grp_quota_inum;
    uint32_t s_overhead_blocks;
    uint32_t s_backup_bgs[2];
    uint8_t  s_encrypt_algos[4];
    uint8_t  s_encrypt_pw_salt[16];
    uint32_t s_lpf_ino;
    uint32_t s_prj_quota_inum;
    uint32_t s_checksum_seed;
    uint8_t  s_wtime_hi;
    uint8_t  s_mtime_hi;
    uint8_t  s_mkfs_time_hi;
    uint8_t  s_lastcheck_hi;
    uint8_t  s_first_error_time_hi;
    uint8_t  s_last_error_time_hi;
    uint8_t  s_pad[2];
    uint16_t s_encoding;
    uint16_t s_encoding_flags;
    uint32_t s_orphan_file_inum;
    uint32_t s_reserved[54];
    uint32_t s_checksum;
} Ext4Super;

/* Block Group Descriptor (32 bytes unexpanded, 64 bytes with 64-bit fields) */
typedef struct __attribute__((packed)) {
    uint32_t bg_block_bitmap_lo;
    uint32_t bg_inode_bitmap_lo;
    uint32_t bg_inode_table_lo;
    uint16_t bg_free_blocks_count_lo;
    uint16_t bg_free_inodes_count_lo;
    uint16_t bg_used_dirs_count;
    uint16_t bg_flags;
    uint32_t bg_exclude_bitmap_lo;
    uint16_t bg_block_bitmap_csum_lo;
    uint16_t bg_inode_bitmap_csum_lo;
    uint16_t bg_itable_unused_lo;
    uint16_t bg_checksum;
    /* 64-bit extensions */
    uint32_t bg_block_bitmap_hi;
    uint32_t bg_inode_bitmap_hi;
    uint32_t bg_inode_table_hi;
    uint16_t bg_free_blocks_count_hi;
    uint16_t bg_free_inodes_count_hi;
    uint16_t bg_used_dirs_count_hi;
    uint16_t bg_itable_unused_hi;
    uint32_t bg_exclude_bitmap_hi;
    uint16_t bg_block_bitmap_csum_hi;
    uint16_t bg_inode_bitmap_csum_hi;
    uint32_t bg_reserved;
} Ext4BgDesc;

/* Inode (156 bytes of the 256-byte structure that matter) */
typedef struct __attribute__((packed)) {
    uint16_t i_mode;
    uint16_t i_uid_lo;
    uint32_t i_size_lo;
    uint32_t i_atime;
    uint32_t i_ctime;
    uint32_t i_mtime;
    uint32_t i_dtime;
    uint16_t i_gid_lo;
    uint16_t i_links_count;
    uint32_t i_blocks_lo;
    uint32_t i_flags;
    uint32_t i_osd1;
    uint32_t i_block[15]; /* 12 direct + 1 indirect + 1 double + 1 triple */
    uint32_t i_generation;
    uint32_t i_file_acl_lo;
    uint32_t i_size_high;
    uint32_t i_obso_faddr;
    /* osd2 (linux) — 12 bytes.  These hold the high halves of blocks/acl/uid/
     * gid; leaving them out shifts every later field 12 bytes early, which
     * puts i_extra_isize on top of l_i_blocks_high. */
    uint16_t i_blocks_high;
    uint16_t i_file_acl_high;
    uint16_t i_uid_high;
    uint16_t i_gid_high;
    uint16_t i_checksum_lo;
    uint16_t i_osd2_reserved;
    uint16_t i_extra_isize;
    uint16_t i_checksum_hi;
    uint32_t i_ctime_extra;
    uint32_t i_mtime_extra;
    uint32_t i_atime_extra;
    uint32_t i_crtime;
    uint32_t i_crtime_extra;
    uint32_t i_version_hi;
    uint32_t i_projid;
} Ext4Inode;

/* Directory entry */
typedef struct __attribute__((packed)) {
    uint32_t inode;
    uint16_t rec_len;
    uint8_t  name_len;
    uint8_t  file_type;
    char     name[];
} Ext4DirEntry;

#define EXT4_FT_DIR      2
#define EXT4_FT_REG      1
#define EXT4_FT_SYMLINK  7

/* Build an inode exactly as cfs_mkfs_ext4_install() does.  Exposed so the
 * install test can check the 64-bit size fields and the depth-1 extent root
 * without building a multi-gigabyte ISO.  `nr` runs rblk/rlen are in logical
 * order; when nleaf > 0, leaves[] names that many already-written leaf
 * blocks and the inode becomes a depth-1 root.  nblk is the file's data-block
 * count. */
void cfs_ext4_install_encode_inode(Ext4Inode *in, uint16_t mode, uint32_t uid,
                                   uint32_t gid, uint64_t size, uint32_t nblk,
                                   const uint32_t *rblk, const uint32_t *rlen,
                                   int nr, const uint32_t *leaves, int nleaf,
                                   uint16_t links, uint32_t mtime);

/* ─── Formatter layout plan ───────────────────────────────────────
 * The formatter's group arithmetic (how many blocks, groups, inodes and
 * metadata blocks a requested size produces) is the part that has to stay
 * self-consistent across the superblock and every group descriptor.  It is
 * computed without touching a device so the formatter and its tests share
 * one calculation, including the sizes (1TiB, the 32-bit block-count
 * ceiling) that are too slow to write in a unit test.
 *
 * cfs_ext4_plan() returns 0 and fills every field, or -1 with errno:
 *   ENOSPC  the size cannot hold the metadata (the last_group_* fields say
 *           which group failed and by how much; request_blocks == 0 means
 *           the size is smaller than one block),
 *   EFBIG   more than 2^32-1 blocks, which this 32-bit layout cannot encode,
 *   EINVAL  a null output pointer. */
typedef struct {
    uint32_t block_size;        /* always 4096 */
    uint64_t request_blocks;    /* size / block_size, before range checks */
    uint32_t blocks;            /* s_blocks_count_lo */
    uint32_t groups;            /* block groups */
    uint32_t inodes_per_group;  /* s_inodes_per_group */
    uint32_t inodes_count;      /* s_inodes_count == ipg * groups */
    uint32_t itable_blocks;     /* inode-table blocks per group */
    uint32_t gdt_blocks;        /* group-descriptor blocks */
    uint32_t group0_used;       /* blocks 0..group0_used-1 carry group 0 metadata */
    uint32_t last_group;        /* index of the group the ENOSPC check names */
    uint32_t last_group_blocks; /* blocks in that group */
    uint32_t last_group_used;   /* metadata blocks it needs */
    uint64_t free_blocks;       /* s_free_blocks_count_lo */
} CfsExt4Plan;

int cfs_ext4_plan(uint64_t size, CfsExt4Plan *out);
