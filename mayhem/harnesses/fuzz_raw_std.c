// Fuzz the zero-copy Flutter Standard codec (raw_std_* in platformchannel.h), used by
// services.c and the gstreamer/sentry plugins. Byte 0 selects which *_check validates the
// message; only if it accepts the buffer (the API's documented contract) is the value walked
// with the raw_std accessors and iteration macros.
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "platformchannel.h"

static volatile size_t sink;

static void walk(const struct raw_std_value *v, int depth) {
    if (depth > 64) return;
    sink += raw_std_value_equals(v, v);
    switch (raw_std_value_get_type(v)) {
        case kStdNull: sink += raw_std_value_is_null(v); break;
        case kStdTrue:
        case kStdFalse: sink += raw_std_value_as_bool(v); break;
        case kStdInt32:
        case kStdInt64: sink += (size_t) raw_std_value_as_int(v); break;
        case kStdFloat64: sink += (size_t) (raw_std_value_as_float64(v) != 0.0); break;
        case kStdString: {
            char *s = raw_std_string_dup(v);
            if (s) { sink += raw_std_string_equals(v, s); free(s); }
            sink += raw_std_string_get_length(v) + raw_std_value_get_size(v);
            break;
        }
        case kStdUInt8Array: if (raw_std_value_get_size(v)) sink += raw_std_value_get_size(v) + raw_std_value_as_uint8array(v)[0]; break;
        case kStdInt32Array: if (raw_std_value_get_size(v)) sink += raw_std_value_get_size(v) + (size_t) raw_std_value_as_int32array(v)[0]; break;
        case kStdInt64Array: if (raw_std_value_get_size(v)) sink += raw_std_value_get_size(v) + (size_t) raw_std_value_as_int64array(v)[0]; break;
        case kStdFloat64Array: if (raw_std_value_get_size(v)) sink += raw_std_value_get_size(v) + (size_t) (raw_std_value_as_float64array(v)[0] != 0.0); break;
        case kStdFloat32Array: if (raw_std_value_get_size(v)) sink += raw_std_value_get_size(v) + (size_t) (raw_std_value_as_float32array(v)[0] != 0.0f); break;
        case kStdList: {
            size_t n = raw_std_list_get_size(v);
            sink += raw_std_value_get_size(v);
            // raw_std_list_get_first_element() asserts a non-empty list (its precondition).
            if (n) for_each_element_in_raw_std_list(e, v) walk(e, depth + 1);
            if (n) walk(raw_std_list_get_nth_element(v, n - 1), depth + 1);
            break;
        }
        case kStdMap: {
            sink += (size_t) raw_std_map_find_str(v, "method") + raw_std_map_get_size(v);
            // raw_std_map_get_first_key() asserts a non-empty map (its precondition).
            if (raw_std_map_get_size(v)) for_each_entry_in_raw_std_map(k, val, v) {
                walk(k, depth + 1);
                walk(val, depth + 1);
                sink += (size_t) raw_std_map_find(v, k);
                if (raw_std_value_is_string(k)) {
                    char *s = raw_std_string_dup(k);
                    if (s) { sink += (size_t) raw_std_map_find_str(v, s); free(s); }
                }
            }
            break;
        }
        default: break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    unsigned mode = data[0] % 4;
    size_t n = size - 1;
    // Platform messages are 16-byte aligned (upstream's tests use alignas(16)); exact size so
    // ASan catches any read past the message.
    void *p = NULL;
    if (posix_memalign(&p, 16, n ? n : 1) != 0) return 0;
    if (n) memcpy(p, data + 1, n);
    const struct raw_std_value *v = p;

    switch (mode) {
        case 0:
            if (raw_std_value_check(v, n)) walk(v, 0);
            break;
        case 1:
            if (raw_std_method_call_check(v, n)) {
                const struct raw_std_value *m = raw_std_method_call_get_method(v);
                char *s = raw_std_method_call_get_method_dup(v);
                if (s) { sink += raw_std_method_call_is_method(v, s); free(s); }
                walk(m, 0);
                walk(raw_std_method_call_get_arg(v), 0);
            }
            break;
        default: {
            // Method call responses / events: byte 0 is the success flag, the values follow it.
            bool ok = mode == 2 ? raw_std_method_call_response_check(v, n) : raw_std_event_check(v, n);
            if (ok) {
                const struct raw_std_value *first = (const void *) ((const uint8_t *) p + 1);
                walk(first, 0);
                // Error response: code string, then message (string or null). The check
                // validates only these two, so the details value after them is not walked.
                if (((const uint8_t *) p)[0] == 0) walk(raw_std_value_after(first), 0);
            }
            break;
        }
    }
    free(p);
    return 0;
}
