// Fuzz the Flutter Standard message codecs (platformchannel.h public API):
// platch_decode() for kStandardMessageCodec / kStandardMethodCall /
// kStandardMethodCallResponse, then stdvalue_equals / stdmap_get_str on the
// decoded value, platch_encode() of it, and platch_free_obj().
// Byte 0 selects the codec; the rest is the platform message body.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "platformchannel.h"

static void walk(struct std_value *v, int depth) {
    if (depth > 64) return;
    (void) stdvalue_equals(v, v);
    if (v->type == kStdMap) {
        (void) stdmap_get_str(v, "method");
        for (size_t i = 0; i < v->size; i++) {
            if (v->keys[i].type == kStdString) (void) stdmap_get_str(v, v->keys[i].string_value);
            walk(&v->values[i], depth + 1);
        }
    } else if (v->type == kStdList) {
        for (size_t i = 0; i < v->size; i++) walk(&v->list[i], depth + 1);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const enum platch_codec codecs[] = { kStandardMessageCodec, kStandardMethodCall, kStandardMethodCallResponse };
    if (size < 1) return -1;
    enum platch_codec codec = codecs[data[0] % 3];
    size_t n = size - 1;
    uint8_t *buf = malloc(n ? n : 1);
    if (n) memcpy(buf, data + 1, n);

    struct platch_obj obj;
    memset(&obj, 0, sizeof obj);
    if (platch_decode(buf, n, codec, &obj) == 0) {
        if (codec == kStandardMessageCodec) {
            walk(&obj.std_value, 0);
        } else if (codec == kStandardMethodCall) {
            walk(&obj.std_arg, 0);
        } else if (obj.success) {
            walk(&obj.std_result, 0);
        } else {
            walk(&obj.std_error_details, 0);
        }
        uint8_t *out = NULL;
        size_t out_size = 0;
        if (platch_encode(&obj, &out, &out_size) == 0) free(out);
        platch_free_obj(&obj);
    }
    free(buf);
    return 0;
}
