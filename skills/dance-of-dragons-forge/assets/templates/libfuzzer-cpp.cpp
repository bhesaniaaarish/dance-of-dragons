/*
 * libFuzzer + FuzzedDataProvider harness for {{NAME}}.
 *
 * Build:
 *   clang++ -g -O1 -fsanitize=fuzzer,address,undefined -o {{NAME}} \
 *           {{NAME}}_fuzz.cpp <target sources>
 *
 * FuzzedDataProvider is used when the format has fields before the payload, so
 * mutations land in the payload instead of corrupting a length field.
 */
#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

namespace dod {
int {{NAME}}_parse(std::uint8_t version, std::uint8_t flags,
                   const std::uint8_t *payload, std::size_t size);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    if (size < 8 || size > (1u << 20)) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    const std::uint8_t version = provider.ConsumeIntegralInRange<std::uint8_t>(1, 3);
    const std::uint8_t flags = provider.ConsumeIntegral<std::uint8_t>();
    const auto payload = provider.ConsumeRemainingBytes<std::uint8_t>();
    dod::{{NAME}}_parse(version, flags, payload.data(), payload.size());
    return 0;
}
