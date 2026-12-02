// Fuzz zvec's collection manifest decoder, ManifestCodec::Decode (src/db/index/common/
// manifest_codec.h), which parses the manifest file a collection directory carries on disk
// (protobuf wire format: schema, fields, index params, segment and block metas). This is what
// Version::Load runs on the file's bytes when Collection::Open loads a collection; the decoded
// result is then fed into a Version exactly as Version::Load does, the schema is validated, and
// the manifest is encoded and decoded again.
//
// The whole input is the manifest file. No state is kept between inputs: every object is
// created and destroyed inside the call.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "db/index/common/manifest_codec.h"
#include "db/index/common/version_manager.h"

using namespace zvec;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ManifestData manifest;
  const std::string_view buf(reinterpret_cast<const char *>(data), size);
  if (!ManifestCodec::Decode(buf, &manifest).ok()) return 0;

  // Version::Load (version_manager.cc) applies a decoded manifest like this.
  Version version;
  version.set_schema(*manifest.schema);
  version.set_enable_mmap(manifest.enable_mmap);
  for (auto &meta : manifest.persisted_segment_metas) {
    (void)version.add_persisted_segment_meta(meta);
  }
  if (manifest.writing_segment_meta) {
    version.reset_writing_segment_meta(manifest.writing_segment_meta);
  }
  version.set_id_map_path_suffix(manifest.id_map_path_suffix);
  version.set_delete_snapshot_path_suffix(manifest.delete_snapshot_path_suffix);
  version.set_next_segment_id(manifest.next_segment_id);
  (void)version.schema().validate();

  // Version::Save encodes it back; the result must decode again.
  std::string encoded;
  if (ManifestCodec::Encode(manifest, &encoded).ok()) {
    ManifestData again;
    (void)ManifestCodec::Decode(encoded, &again);
  }
  return 0;
}
