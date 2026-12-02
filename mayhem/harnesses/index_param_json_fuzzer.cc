// Fuzz zvec's index/query parameter JSON decoding through the public zvec/core/interface API:
// IndexFactory::DeserializeIndexParamFromJson (index_type dispatch, then the per-kind
// deserialize_from_json_object) and IndexFactory::QueryParamDeserializeFromJson<...>.
// A decoded index param is serialized back to JSON and decoded again, and handed to
// IndexFactory::CreateAndInitIndex, which is how zvec turns a stored param into an index.
//
// Byte 0 selects the query-param kind; the rest is the JSON text. No state is kept
// between inputs: every object is created and destroyed inside the call.
#include <cstddef>
#include <cstdint>
#include <string>

#include <zvec/core/interface/index.h>
#include <zvec/core/interface/index_factory.h>
#include <zvec/core/interface/index_param.h>

using namespace zvec::core_interface;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  const uint8_t sel = data[0];
  const std::string json(reinterpret_cast<const char *>(data + 1), size - 1);

  if (auto param = IndexFactory::DeserializeIndexParamFromJson(json)) {
    const std::string again = param->serialize_to_json();
    (void)IndexFactory::DeserializeIndexParamFromJson(again);
    if (auto index = IndexFactory::CreateAndInitIndex(*param)) {
      index->close();
    }
  }

  switch (sel % 5) {
    case 0:
      (void)IndexFactory::QueryParamDeserializeFromJson<BaseIndexQueryParam>(json);
      break;
    case 1:
      if (auto q = IndexFactory::QueryParamDeserializeFromJson<FlatQueryParam>(json))
        (void)IndexFactory::QueryParamSerializeToJson(*q);
      break;
    case 2:
      if (auto q = IndexFactory::QueryParamDeserializeFromJson<HNSWQueryParam>(json))
        (void)IndexFactory::QueryParamSerializeToJson(*q);
      break;
    case 3:
      if (auto q = IndexFactory::QueryParamDeserializeFromJson<IVFQueryParam>(json))
        (void)IndexFactory::QueryParamSerializeToJson(*q);
      break;
    default:
      (void)IndexFactory::QueryParamDeserializeFromJson<VamanaQueryParam>(json);
      break;
  }
  return 0;
}
