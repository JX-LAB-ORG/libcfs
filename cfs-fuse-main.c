/* Standalone cfs-fuse entry point.  The FUSE logic lives in cfs-fuse.c so
 * cfs-tool's FUSE-enabled build can link the same implementation. */
extern int cfs_fuse_main(int argc, char *argv[]);

int main(int argc, char *argv[]) {
    return cfs_fuse_main(argc, argv);
}
