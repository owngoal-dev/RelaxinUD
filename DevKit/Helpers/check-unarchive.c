/* Tests that libjailbreak's util.c reports an archive it could not unpack. See check-kernel-info.py. */
#include "util.c"

struct system_info gSystemInfo;

static int gFailures;

void JBLogErrorFunction(const char *format, ...) {
    (void)format;
}

static void check(bool passed, const char *what) {
    if (passed)
        return;
    fprintf(stderr, "error: unarchive: %s\n", what);
    gFailures++;
}

static void write_file(const char *path, const void *bytes, size_t size) {
    int file = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (file < 0 || write(file, bytes, size) != (ssize_t)size)
        exit(2);
    close(file);
}

static void add_entry(struct archive *archive, const char *path, mode_t type, const char *content) {
    struct archive_entry *entry = archive_entry_new();
    archive_entry_set_pathname(entry, path);
    archive_entry_set_filetype(entry, type);
    archive_entry_set_perm(entry, type == S_IFDIR ? 0755 : 0644);
    archive_entry_set_uid(entry, getuid());
    archive_entry_set_gid(entry, getgid());
    archive_entry_set_size(entry, (la_int64_t)strlen(content));
    if (archive_write_header(archive, entry) != ARCHIVE_OK
        || archive_write_data(archive, content, strlen(content)) != (la_ssize_t)strlen(content))
        exit(2);
    archive_entry_free(entry);
}

int main(int argc, char *argv[]) {
    if (argc != 2 || chdir(argv[1]) != 0)
        return 2;
    static const uint8_t zeros[0x8000];
    struct stat metadata;

    struct archive *archive = archive_write_new();
    archive_write_set_format_ustar(archive);
    if (archive_write_open_filename(archive, "good.tar") != ARCHIVE_OK)
        return 2;
    add_entry(archive, "usr", S_IFDIR, "");
    add_entry(archive, "usr/file", S_IFREG, "content");
    archive_write_close(archive);
    archive_write_free(archive);

    mkdir("good", 0755);
    check(libarchive_unarchive("good.tar", "good") == 0, "a good archive is refused");
    check(stat("good/usr/file", &metadata) == 0 && metadata.st_size == 7, "a file is missing");

    mkdir("none", 0755);
    write_file("empty.tar", zeros, 0);
    check(libarchive_unarchive("empty.tar", "none") != 0, "an empty file counts as unpacked");
    write_file("zeros.tar", zeros, sizeof(zeros));
    check(libarchive_unarchive("zeros.tar", "none") != 0, "a file of zeros counts as unpacked");
    check(libarchive_unarchive("missing.tar", "none") != 0, "a missing file counts as unpacked");

    mkdir("closed", 0555);
    check(libarchive_unarchive("good.tar", "closed") != 0, "a folder that takes no files counts as unpacked");

    return gFailures ? 1 : 0;
}
