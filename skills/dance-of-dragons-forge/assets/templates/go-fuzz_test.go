package {{NAME}}

// Native Go fuzzing harness for {{NAME}}.
//
//   go test -run=^$ -fuzz=Fuzz{{NAME}}Parse -fuzztime=10m
//   go test -run=Fuzz{{NAME}}Parse/seed -v      # replay the seed corpus only
//
// Go's fuzzer recovers panics. Pair it with `go test -race` over the corpus to
// catch data races, which the fuzzer itself does not report.

import "testing"

func Fuzz{{NAME}}Parse(f *testing.F) {
	// Seed with at least one valid input; replace this with a real fixture.
	f.Add([]byte("MAGIC\x01\x00\x00\x00payload"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 || len(data) > 1<<20 {
			return
		}
		_, _ = Parse(data) // the error is expected for malformed input
	})
}
