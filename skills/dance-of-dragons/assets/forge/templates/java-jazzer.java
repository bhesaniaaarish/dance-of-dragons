// Jazzer harness for {{NAME}}.
//
//   jazzer --cp=target/classes:target/dependency/* \
//          --target_class={{NAME}}Fuzzer \
//          -- -max_total_time=600
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public final class {{NAME}}Fuzzer {
    private {{NAME}}Fuzzer() {
    }

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        byte[] bytes = data.consumeRemainingAsBytes();
        if (bytes.length < 8 || bytes.length > (1 << 20)) {
            return;
        }
        try {
            Parser.parse(bytes); // replace with the real entry point
        } catch (IllegalArgumentException expected) {
            // documented behaviour for malformed input
        }
    }
}
