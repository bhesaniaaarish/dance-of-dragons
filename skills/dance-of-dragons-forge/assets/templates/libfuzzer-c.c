/*
 * libFuzzer harness for {{NAME}}.
 *
 * Build:
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -o {{NAME}} \
 *         {{NAME}}_fuzz.c <target sources>
 *
 * Replace {{NAME}}_parse with the real entry point. It must take a byte buffer
 * and a length, and must not require any global setup.
 */
#include <stddef.h>
#include <stdint.h>

/* provided by the code under test */
int {{NAME}}_parse(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Bounded: a huge input spends the budget in the allocator. */
    if (size < 8 || size > (1u << 20)) {
        return 0;
    }
    /* The return value is deliberately ignored: we are looking for crashes
     * and sanitizer reports, not for a particular parse result. */
    (void){{NAME}}_parse(data, size);
    return 0;
}
