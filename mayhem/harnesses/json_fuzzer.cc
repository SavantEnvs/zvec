// Fuzz zvec's JSON layer (src/ailego/encoding/json/mod_json.c through the public
// zvec/ailego/encoding/json.h wrappers) and ailego::Params::ParseFromBuffer, which
// zvec uses to read index/query parameters supplied as JSON text.
//
// Byte 0 selects the parser options (comments, unstrict, simple, single quotes)
// and whether depth limits are set; the rest is the JSON text. A parsed value is
// dumped back to text and re-parsed, and the same text is fed to Params.
#include <cstddef>
#include <cstdint>
#include <string>

#include <zvec/ailego/container/params.h>
#include <zvec/ailego/encoding/json.h>

using namespace zvec::ailego;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  const uint8_t opts = data[0];
  // The parser takes a NUL-terminated C string (JsonParser::parse(const char*)).
  std::string text(reinterpret_cast<const char *>(data + 1), size - 1);

  JsonParser parser;
  if (opts & 0x01) parser.set_comment(true);
  if (opts & 0x02) parser.set_unstrict(true);
  if (opts & 0x04) parser.set_simple(true);
  if (opts & 0x08) parser.set_squote(true);
  if (opts & 0x10) {
    parser.set_object_depth((opts >> 5) + 1);
    parser.set_array_depth((opts >> 5) + 1);
  }

  JsonValue val;
  if (parser.parse(text.c_str(), &val)) {
    JsonDumper dumper;
    if (dumper.dump(val)) {
      JsonValue again;
      (void)again.parse(dumper.result().as_stl_string());
    }
  }

  JsonValue plain;
  (void)plain.parse(text);

  Params params;
  if (Params::ParseFromBuffer(text, &params)) {
    std::string out;
    Params::SerializeToBuffer(params, &out);
    Params back;
    (void)Params::ParseFromBuffer(out, &back);
  }
  return 0;
}
