// Fuzz flutter-pi's system locale parsing, locales_new() (locales.h): it reads
// LANGUAGE / LC_ALL / LC_MESSAGES / LANG, splits the colon-separated list and parses each
// language_territory.codeset@modifier entry into FlutterLocales. Byte 0 picks which variable
// carries the input; the others are unset so each run depends only on its input.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "locales.h"

static const char *const vars[] = { "LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG" };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 4096) return -1;
    char *value = malloc(size);
    memcpy(value, data + 1, size - 1);
    value[size - 1] = '\0';

    for (size_t i = 0; i < sizeof vars / sizeof vars[0]; i++) unsetenv(vars[i]);
    setenv(vars[data[0] % 4], value, 1);

    struct locales *l = locales_new();
    if (l != NULL) {
        const FlutterLocale **fl = NULL;
        size_t n = 0;
        if (locales_get_flutter_locales(l, &fl, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                volatile size_t len = strlen(fl[i]->language_code);
                (void) len;
            }
        }
        (void) locales_get_default_flutter_locale(l);
        locales_destroy(l);
    }
    for (size_t i = 0; i < sizeof vars / sizeof vars[0]; i++) unsetenv(vars[i]);
    free(value);
    return 0;
}
