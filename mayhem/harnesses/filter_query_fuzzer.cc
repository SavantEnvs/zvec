// Fuzz zvec's SQL filter path: the ANTLR SQLParser and the sqlengine analyzer/planner
// (src/db/sqlengine) that Collection::query() runs on SearchQuery::filter_, a string
// that comes straight from the application's user.
//
// LLVMFuzzerInitialize creates one collection in a fresh temp dir with scalar fields of
// every common type (some inverted-indexed, some forward-only, an array, nullable
// values) and inserts a few documents. Queries do not change the collection, so every
// input runs against the same state. The whole input is the filter text.
#include <stdlib.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <zvec/db/collection.h>
#include <zvec/db/index_params.h>

using namespace zvec;

// Never destroyed: closing a collection flushes through Arrow's default memory pool, which is
// already gone by the time atexit handlers run. The process exits right after; only the
// temp dir is removed.
static Collection::Ptr *g_collection = new Collection::Ptr;
static std::string g_dir;

static void Cleanup() {
  if (!g_dir.empty()) std::filesystem::remove_all(g_dir);
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  const char *tmp = getenv("TMPDIR");
  std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/zvec_filter_fuzz_XXXXXX";
  if (!mkdtemp(tmpl.data())) abort();
  g_dir = tmpl;
  atexit(Cleanup);
  const std::string path = g_dir + "/c";

  CollectionSchema schema("filter_fuzz");
  auto inv = [] { return std::make_shared<InvertIndexParams>(); };
  bool ok =
      schema.add_field(std::make_shared<FieldSchema>("id", DataType::INT32, false, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("u", DataType::UINT64, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("price", DataType::FLOAT, false, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("w", DataType::DOUBLE, true)).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("name", DataType::STRING, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("note", DataType::STRING, true)).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("flag", DataType::BOOL, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("tags", DataType::ARRAY_INT32, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("labels", DataType::ARRAY_STRING, true)).ok();
  if (!ok) abort();
  auto opened = Collection::CreateAndOpen(path, schema, CollectionOptions{});
  if (!opened.has_value()) abort();
  *g_collection = std::move(opened.value());

  std::vector<Doc> docs;
  static const char *kNames[] = {"alpha", "beta", "gamma", "delta", "a_b%c", ""};
  for (int i = 0; i < 24; ++i) {
    Doc doc;
    doc.set_pk("pk" + std::to_string(i));
    doc.set<int32_t>("id", i - 5);
    if (i % 3) doc.set<uint64_t>("u", static_cast<uint64_t>(i) * 1000003u);
    doc.set<float>("price", 0.5f * i);
    if (i % 4) doc.set<double>("w", 1.0 / (i + 1));
    if (i % 5) doc.set<std::string>("name", kNames[i % 6]);
    doc.set<std::string>("note", std::string(kNames[(i + 1) % 6]) + " note");
    if (i % 2) doc.set<bool>("flag", i % 4 == 1);
    if (i % 3 != 2) doc.set<std::vector<int32_t>>("tags", {i, i * 2, 7});
    doc.set<std::vector<std::string>>("labels", {kNames[i % 6], "x"});
    docs.push_back(std::move(doc));
  }
  // The first half is flushed to disk; the rest stays in the writing segment, so filters run
  // over both the persisted and the in-memory stores.
  std::vector<Doc> first(docs.begin(), docs.begin() + 12), rest(docs.begin() + 12, docs.end());
  if (!(*g_collection)->insert(first).has_value()) abort();
  if (!(*g_collection)->flush().ok()) abort();
  if (!(*g_collection)->insert(rest).has_value()) abort();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 4096) return -1;
  SearchQuery query;
  query.filter_.assign(reinterpret_cast<const char *>(data), size);
  query.topk_ = 100;
  auto result = (*g_collection)->query(query);
  if (result.has_value()) {
    for (const auto &doc : result.value()) (void)doc->pk();
  }
  return 0;
}
