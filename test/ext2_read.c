/* ext2_read.c — read-only ext2/4 walker (test tool).
 *
 * Deliberately independent of the installer and of cfs_ext4_fs: it parses
 * the on-disk bytes itself, so a test that passes proves two implementations
 * agree on what was written.  It understands the layout the installer
 * produces (4KiB blocks, 256-byte inodes, 32-byte group descriptors) and
 * extent trees of depth 0 and 1 (i_block inline extents, or i_block indexes
 * to leaf blocks with up to 340 extents each). */

#define _POSIX_C_SOURCE 200809L
#include "ext2_read.h"
#include "../cfs_ext4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BS 4096u
#define EXT_LEAF_MAX ((BS - 12u) / 12u)

typedef struct {
    const uint8_t *img;
    size_t sz;
    uint32_t ipg;             /* inodes per group */
    uint32_t gdt_blk;         /* first descriptor block */
    uint32_t ro_compat;       /* s_feature_ro_compat */
    uint8_t *visited;         /* ic bits */
    uint32_t ic;
    int (*cb)(const E2Entry *, const uint8_t *, void *);
    void *ctx;
    int stop;
} WalkCtx;

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Map one logical block through the inode's extent tree.  Depth 0 is the
 * inline array in i_block; depth 1 selects the leaf named by the last index
 * whose ei_block is <= logblk.  A leaf starts with the same 12-byte header,
 * so the same loop parses it. */
static int extent_blocks(const WalkCtx *w, const Ext4Inode *in,
                         uint32_t logblk, uint32_t *phys) {
    uint32_t root[15];
    uint32_t leaf[BS / 4];
    memcpy(root, in->i_block, sizeof(root));   /* packed field: work aligned */
    const uint32_t *node = root;
    for (int level = 0; level < 2; level++) {
        uint32_t h0 = node[0], h1 = node[1];
        if ((uint16_t)(h0 & 0xFFFFu) != 0xF30Au) return -1;
        uint16_t entries = (uint16_t)(h0 >> 16);
        uint16_t max = (uint16_t)(h1 & 0xFFFFu);
        uint16_t depth = (uint16_t)(h1 >> 16);
        uint16_t capacity = (uint16_t)(level == 0 ? 4u : EXT_LEAF_MAX);
        if (entries > max || max > capacity) return -1;
        if (depth == 1) {
            if (level != 0 || entries == 0) return -1;
            int chosen = -1;
            for (uint16_t e = 0; e < entries; e++)
                if (node[3 + 3 * e] <= logblk) chosen = e;
            if (chosen < 0) return -1;
            uint32_t lf = node[4 + 3 * chosen];
            if ((uint64_t)(lf + 1) * BS > w->sz) return -1;
            memcpy(leaf, w->img + (uint64_t)lf * BS, BS);
            node = leaf;
            continue;
        }
        if (depth != 0) return -1;
        for (uint16_t e = 0; e < entries; e++) {
            uint32_t eblock = node[3 + 3 * e];
            uint32_t elen = node[4 + 3 * e] & 0xFFFFu;
            uint32_t estart = node[5 + 3 * e];
            if (!elen || elen > 32768u) return -1;   /* 15-bit initialized */
            if (logblk >= eblock && logblk - eblock < elen) {
                *phys = estart + (logblk - eblock);
                return 0;
            }
        }
        return -1;
    }
    return -1;
}

static int get_inode(const WalkCtx *w, uint32_t ino, Ext4Inode *out) {
    if (!ino) return -1;
    uint32_t g = (ino - 1) / w->ipg;
    uint32_t idx = (ino - 1) % w->ipg;
    uint64_t gd = (uint64_t)w->gdt_blk * BS + (uint64_t)g * 32;
    if (gd + 32 > w->sz) return -1;
    uint32_t itab = rd32le(w->img + gd + 8);
    uint64_t off = (uint64_t)itab * BS + (uint64_t)idx * 256;
    if (off + 256 > w->sz) return -1;
    memcpy(out, w->img + off, sizeof(*out));
    return 0;
}

static int dir_walk(WalkCtx *w, uint32_t ino, const char *path) {
    if (ino >= w->ic) return -1;
    if (w->visited[ino >> 3] & (uint8_t)(1u << (ino & 7))) return -1; /* cycle */
    w->visited[ino >> 3] |= (uint8_t)(1u << (ino & 7));

    Ext4Inode in;
    if (get_inode(w, ino, &in)) return -1;
    uint32_t nblk = in.i_size_lo / BS;

    uint8_t blk[BS];
    for (uint32_t b = 0; b < nblk; b++) {
        uint32_t phys;
        if (extent_blocks(w, &in, b, &phys)) return -1;
        if ((uint64_t)(phys + 1) * BS > w->sz) return -1;
        memcpy(blk, w->img + (uint64_t)phys * BS, BS);

        uint32_t pos = 0;
        while (pos < BS) {
            Ext4DirEntry *de = (Ext4DirEntry *)(blk + pos);
            if (de->rec_len == 0) return -1;
            uint32_t rl = de->rec_len;
            if (rl < 8 || pos + rl > BS) return -1;
            if (de->inode) {
                char name[256];
                size_t nl = de->name_len;
                if (nl > 255) return -1;
                memcpy(name, de->name, nl);
                name[nl] = 0;
                if (!(nl == 1 && name[0] == '.') &&          /* "." */
                    !(nl == 2 && name[0] == '.' && name[1] == '.')) {   /* ".." */
                    char full[512];
                    if (!strcmp(path, "/")) snprintf(full, sizeof(full), "/%s", name);
                    else snprintf(full, sizeof(full), "%s/%s", path, name);

                    Ext4Inode cin;
                    if (get_inode(w, de->inode, &cin)) return -1;
                    E2Entry e;
                    memset(&e, 0, sizeof(e));
                    snprintf(e.path, sizeof(e.path), "%s", full);
                    e.is_dir = (cin.i_mode & 0xF000) == 0x4000 ? 1 : 0;
                    e.mode = cin.i_mode;
                    e.uid = (uint32_t)cin.i_uid_lo |
                            ((uint32_t)cin.i_uid_high << 16);
                    e.gid = (uint32_t)cin.i_gid_lo |
                            ((uint32_t)cin.i_gid_high << 16);
                    e.mtime = cin.i_mtime;
                    e.is_symlink = (cin.i_mode & 0xF000) == 0xA000 ? 1 : 0;
                    /* Regular files use i_size_high when the filesystem
                     * advertises large_file; directories and symlinks never
                     * do (the same rule cfs_ext4_fs follows). */
                    e.size = cin.i_size_lo;
                    if (!e.is_dir && !e.is_symlink &&
                        (w->ro_compat & 0x0002u))
                        e.size |= (uint64_t)cin.i_size_high << 32;

                    if (e.is_dir) {
                        if (w->cb(&e, NULL, w->ctx)) { w->stop = 1; return 0; }
                        if (dir_walk(w, de->inode, full)) return -1;
                    } else if (e.is_symlink) {
                        /* ext4 fast symlink: target is inline in i_block
                         * (extents flag clear); otherwise it is a normal
                         * extent-mapped file. */
                        uint32_t tlen = cin.i_size_lo;
                        if (tlen > sizeof(e.link) - 1) tlen = sizeof(e.link) - 1;
                        if (!(cin.i_flags & 0x00080000)) {
                            size_t n = tlen > 60 ? 60 : tlen;
                            memcpy(e.link, (const uint8_t *)cin.i_block, n);
                            e.link[n] = 0;
                        } else {
                            uint32_t nblk2 = (tlen + BS - 1) / BS;
                            uint32_t done = 0;
                            for (uint32_t b2 = 0; b2 < nblk2 && done < tlen; b2++) {
                                uint32_t phys;
                                if (extent_blocks(w, &cin, b2, &phys)) return -1;
                                if ((uint64_t)(phys + 1) * BS > w->sz) return -1;
                                uint32_t n = tlen - done < BS ? tlen - done : BS;
                                memcpy(e.link + done,
                                       w->img + (uint64_t)phys * BS, n);
                                done += n;
                            }
                            e.link[tlen] = 0;
                        }
                        if (w->cb(&e, NULL, w->ctx)) { w->stop = 1; return 0; }
                    } else {
                        /* assemble file content from its extents */
                        uint16_t entries = (uint16_t)(cin.i_block[0] >> 16);
                        uint16_t fdepth = (uint16_t)(cin.i_block[1] >> 16);
                        uint64_t nfile_blk = (e.size + BS - 1) / BS;
                        uint8_t *buf = NULL;
                        const uint8_t *data = NULL;
                        if (nfile_blk > w->sz / BS) return -1;
                        if (e.size) {
                            if (entries == 1 && fdepth == 0) {
                                uint32_t phys;
                                if (extent_blocks(w, &cin, 0, &phys)) return -1;
                                if ((uint64_t)(phys + 1) * BS > w->sz) return -1;
                                data = w->img + (uint64_t)phys * BS;
                            } else {
                                buf = malloc((size_t)nfile_blk * BS);
                                if (!buf) return -1;
                                for (uint64_t b2 = 0; b2 < nfile_blk; b2++) {
                                    uint32_t phys;
                                    if (extent_blocks(w, &cin, (uint32_t)b2, &phys)) {
                                        free(buf); return -1;
                                    }
                                    if ((uint64_t)(phys + 1) * BS > w->sz) {
                                        free(buf); return -1;
                                    }
                                    memcpy(buf + (size_t)b2 * BS,
                                           w->img + (uint64_t)phys * BS, BS);
                                }
                                data = buf;
                            }
                            if (w->cb(&e, data, w->ctx)) { free(buf); w->stop = 1; return 0; }
                            free(buf);
                        } else {
                            if (w->cb(&e, NULL, w->ctx)) { w->stop = 1; return 0; }
                        }
                    }
                }
            }
            if (pos + rl >= BS) break;
            pos += rl;
        }
        if (w->stop) return 0;
    }
    return 0;
}

int ext2_walk(const uint8_t *img, size_t sz,
              int (*cb)(const E2Entry *, const uint8_t *, void *), void *ctx) {
    if (!img || sz < 4096) return -1;
    const Ext4Super *s = (const Ext4Super *)(img + 1024);
    if (s->s_magic != 0xEF53) return -1;
    if (sz < (uint64_t)4 * BS) return -1;
    /* This walker is written for the installer's geometry; refuse anything
     * else rather than misread it. */
    if ((1024u << (s->s_log_block_size & 7u)) != BS) return -1;
    if (s->s_inode_size != 256) return -1;
    if (!s->s_inodes_per_group) return -1;

    WalkCtx w;
    memset(&w, 0, sizeof(w));
    w.img = img; w.sz = sz; w.cb = cb; w.ctx = ctx;
    w.ipg = s->s_inodes_per_group;
    w.gdt_blk = 1 + s->s_first_data_block;
    w.ro_compat = s->s_feature_ro_compat;
    w.ic = s->s_inodes_count;
    w.visited = calloc(1, (w.ic + 7) / 8);
    if (!w.visited) return -1;

    int rc = dir_walk(&w, 2, "/");
    free(w.visited);
    return rc;
}
