// Fuzz the flutter-pi command line parser, flutterpi_parse_cmdline_args() (flutter-pi.h):
// getopt_long option table, orientation/rotation/dimensions/pixel-format/videomode/drm-fd
// parsing and the bundle path / engine argv split. The input is split on NUL bytes into argv
// (argv[0] = "flutter-pi"), the same way upstream's test/flutterpi_test.c drives it.
#include <getopt.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "flutter-pi.h"

#define MAX_ARGS 64

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 4096) return -1;
    char *buf = malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = '\0';

    char *argv[MAX_ARGS + 2];
    int argc = 0;
    argv[argc++] = "flutter-pi";
    for (size_t i = 0; i <= size && argc < MAX_ARGS + 1;) {
        argv[argc++] = buf + i;
        i += strlen(buf + i) + 1;
    }
    argv[argc] = NULL;

    // getopt keeps state between calls (its position inside a clustered option); the parser
    // only resets optind to 1, so fully re-initialise getopt for each input (optind = 0).
    static char *reset_argv[] = { "flutter-pi", NULL };
    optind = 0;
    opterr = 0;
    while (getopt_long(1, reset_argv, "+", NULL, NULL) != -1) {}
    opterr = 1;

    struct flutterpi_cmdline_args args;
    memset(&args, 0, sizeof args);
    if (flutterpi_parse_cmdline_args(argc, argv, &args)) {
        free(args.bundle_path);
        free(args.desired_videomode);
    }
    free(buf);
    return 0;
}
