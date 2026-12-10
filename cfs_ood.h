#ifndef CFS_OOD_H
#define CFS_OOD_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "cfs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CfsOod CfsOod;

/* Internal hooks called by cfs.c */
ssize_t cfs_ood_read(CFS *c, void *buf, size_t size, off_t offset);
int     cfs_ood_write(CFS *c, const void *buf, size_t size, off_t offset);
void    cfs_ood_destroy(CFS *c);

/* Internal helpers provided by cfs.c for cfs_ood.c */
ssize_t cfs_block_read_direct(CFS *c, void *buf, size_t size, off_t offset);
int     cfs_block_write_direct(CFS *c, const void *buf, size_t size, off_t offset);
int     cfs_block_pack_domain(CFS *c, const uint8_t *seg, size_t len,
                              uint8_t **out, size_t *out_cl);
int     cfs_block_read_comp_domain(CFS *c, uint64_t domain_id,
                                   uint8_t **out_buf, size_t *out_len,
                                   size_t *out_orig);
int     cfs_block_commit_domain(CFS *c, uint64_t domain_id,
                                const uint8_t *raw_fallback,
                                uint8_t *comp_buf, size_t comp_len,
                                size_t orig_len);

#ifdef __cplusplus
}
#endif

#endif /* CFS_OOD_H */
