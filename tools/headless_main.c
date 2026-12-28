/* Headless boot harness for the Mac/CI compile test.
 *
 * tools/compile_lifted.sh --link adds this file (host builds
 * only, never the iOS guest: the guest shell has its own main
 * and resolves applex360_boot via dlsym). Without it the linked
 * objects had no main and the "link + headless boot" step in
 * docs/COMPILE-TEST.md could not run at all.
 *
 * Usage: guest-headless <basefile.pe> [game-dir]
 *   game-dir defaults to $APPLEX360_GAME_DIR, else the folder
 *   containing basefile.pe. HLE file I/O resolves game:\ paths
 *   under it.
 *
 * Honest scope: reaching main and calling applex360_boot is
 * bring-up evidence only. Loud HLE/kernel stubs abort by
 * design; the first fault / stub name is the work queue, not
 * a playable claim. Exit: boot return code, 2 on usage/IO.
 */
#define _POSIX_C_SOURCE 200809L /* setenv/strdup under -std=c11 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int applex360_boot(const uint8_t *image, size_t image_size);

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) {
        fprintf(stderr,
                "usage: %s <basefile.pe> [game-dir]\n", argv[0]);
        return 2;
    }
    const char *image_path = argv[1];

    if (argc == 3) {
        setenv("APPLEX360_GAME_DIR", argv[2], 1);
    } else if (!getenv("APPLEX360_GAME_DIR")) {
        /* Default: the export folder holding basefile.pe. */
        char *copy = strdup(image_path);
        char *slash = copy ? strrchr(copy, '/') : NULL;
        if (slash && slash != copy) {
            *slash = '\0';
            setenv("APPLEX360_GAME_DIR", copy, 1);
        } else if (slash == copy) {
            setenv("APPLEX360_GAME_DIR", "/", 1);
        } else {
            setenv("APPLEX360_GAME_DIR", ".", 1);
        }
        free(copy);
    }

    FILE *f = fopen(image_path, "rb");
    if (!f) {
        fprintf(stderr, "STOP: cannot open %s\n", image_path);
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "STOP: cannot seek %s\n", image_path);
        fclose(f);
        return 2;
    }
    long size = ftell(f);
    if (size <= 0) {
        fprintf(stderr, "STOP: %s is empty\n", image_path);
        fclose(f);
        return 2;
    }
    rewind(f);
    uint8_t *image = malloc((size_t)size);
    if (!image) {
        fprintf(stderr, "STOP: out of memory for %ld bytes\n", size);
        fclose(f);
        return 2;
    }
    if (fread(image, 1, (size_t)size, f) != (size_t)size) {
        fprintf(stderr, "STOP: short read on %s\n", image_path);
        free(image);
        fclose(f);
        return 2;
    }
    fclose(f);
    if (size < 2 || image[0] != 'M' || image[1] != 'Z') {
        fprintf(stderr,
                "STOP: %s is not an MZ image (basefile.pe?)\n",
                image_path);
        free(image);
        return 2;
    }

    fprintf(stderr,
            "[headless] booting %s (%ld bytes), game dir %s\n",
            image_path, size, getenv("APPLEX360_GAME_DIR"));
    fprintf(stderr,
            "[headless] bring-up only: loud stub / crash diag "
            "is expected first evidence, not playable\n");
    int rc = applex360_boot(image, (size_t)size);
    fprintf(stderr, "[headless] applex360_boot returned %d\n", rc);
    free(image);
    return rc;
}
