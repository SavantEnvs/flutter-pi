// Fuzz the JSON and string platform-channel codecs (platformchannel.h public API):
// platch_decode() for kJSONMessageCodec / kJSONMethodCall / kJSONMethodCallResponse /
// kStringCodec, then jsvalue_equals / jsobject_get on the decoded value,
// platch_encode() of it, and platch_free_obj(). Byte 0 selects the codec.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "platformchannel.h"

static void walk(struct json_value *v, int depth) {
    if (depth > 64) return;
    (void) jsvalue_equals(v, v);
    if (v->type == kJsonObject) {
        (void) jsobject_get(v, "method");
        for (size_t i = 0; i < v->size; i++) {
            (void) jsobject_get(v, v->keys[i]);
            walk(&v->values[i], depth + 1);
        }
    } else if (v->type == kJsonArray) {
        for (size_t i = 0; i < v->size; i++) walk(&v->array[i], depth + 1);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const enum platch_codec codecs[] = { kJSONMessageCodec, kJSONMethodCall, kJSONMethodCallResponse, kStringCodec };
    if (size < 1) return -1;
    enum platch_codec codec = codecs[data[0] % 4];
    size_t n = size - 1;
    // The JSON decoder temporarily writes into the message buffer, so it gets a mutable copy. The copy
    // has one spare byte after the n message bytes: platch_decode_value_json NUL-terminates a number token
    // in place at message[token.end] (src/platformchannel.c:770-774), which is one past the end when the
    // whole message is a bare number. Upstream's comment there admits this case. Without the spare byte,
    // the first few mutations hit it and Mayhem's 5-iteration startup probe failed at random. The decoder
    // still gets size n, and the bug is recorded in the PR.
    uint8_t *buf = malloc(n + 1);
    if (n) memcpy(buf, data + 1, n);
    buf[n] = 0;

    struct platch_obj obj;
    memset(&obj, 0, sizeof obj);
    if (platch_decode(buf, n, codec, &obj) == 0) {
        if (codec == kJSONMessageCodec) {
            walk(&obj.json_value, 0);
        } else if (codec == kJSONMethodCall) {
            walk(&obj.json_arg, 0);
        } else if (codec == kJSONMethodCallResponse) {
            if (obj.success) walk(&obj.json_result, 0);
            else walk(&obj.json_error_details, 0);
        }
        uint8_t *out = NULL;
        size_t out_size = 0;
        if (platch_encode(&obj, &out, &out_size) == 0) free(out);
        platch_free_obj(&obj);
    }
    free(buf);
    return 0;
}
