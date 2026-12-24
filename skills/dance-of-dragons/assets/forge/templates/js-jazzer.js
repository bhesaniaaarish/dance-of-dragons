// Jazzer.js harness for {{NAME}}.
//
//   npx jazzer {{NAME}}_fuzz.js -- -max_total_time=600
const { FuzzedDataProvider } = require("@jazzer.js/core");
const { parse } = require("../lib/{{NAME}}");

module.exports.fuzz = function (data) {
  const provider = new FuzzedDataProvider(data);
  const buffer = Buffer.from(provider.consumeRemainingAsBytes());
  if (buffer.length < 8 || buffer.length > 1 << 20) {
    return;
  }
  try {
    parse(buffer);
  } catch (err) {
    // only swallow the documented parse error
    if (err.name !== "ParseError") {
      throw err;
    }
  }
};
