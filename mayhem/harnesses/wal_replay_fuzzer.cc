// Fuzz zvec's WAL replay: Collection::Open -> SegmentImpl::recover() -> WalFile::next() ->
// Doc::deserialize -> internal_insert/update/upsert/delete. The WAL is what a crashed or
// killed process leaves on disk, and Open replays whatever it finds there.
//
// LLVMFuzzerInitialize creates one seed collection in a fresh $TMPDIR dir (scalar fields,
// inverted and forward, an array, nullable values, an HNSW vector field), flushes half its
// documents and leaves the other half pending in the writing block's WAL. That collection is
// never written again (and never destroyed: closing it at exit would flush through Arrow's
// default memory pool after it is gone).
//
// Per input: one per-process run dir is wiped and refilled from the seed. Files a reopen
// never writes (RocksDB .sst tables and the persisted blocks' files) are hard-linked, the
// writing block's preallocated files are recreated empty (Open removes and recreates them
// as "crash residue" anyway), and everything else (manifest, delete map, RocksDB metadata)
// is copied. The copy's WAL is replaced by the input's records, the copy is opened (which
// replays the WAL), one filtered vector query runs and the collection is closed. Nothing
// carries over between inputs.
//
// Disk use is bounded: each process holds a flock on <root>/lock for its whole life, and at
// startup every zvec_wal_fuzz_* dir whose lock nobody holds (its process is gone, e.g.
// killed by ASan, where atexit never runs) is removed. A setup or I/O failure of the
// harness itself (full disk, mkdtemp, copy) exits with _exit(1) and an "environment/setup
// failure" message, never abort() or an exception, so it is not reported as a zvec crash.
//
// Input: a sequence of WAL record payloads, each a little-endian uint16 length followed by
// that many bytes. The harness writes them with zvec's own WalFile::append, which frames each
// record and computes its CRC32C, so the bytes reach Doc::deserialize instead of stopping at
// the checksum. The seeds are records in Doc::serialize's format (insert, upsert, update and
// delete, nulls, an unknown field).
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <system_error>
#include <string>
#include <vector>

#include <zvec/db/collection.h>
#include <zvec/db/index_params.h>
#include <zvec/db/query_params.h>
#include "db/index/storage/wal/wal_file.h"

using namespace zvec;
namespace fs = std::filesystem;

static Collection::Ptr *g_seed = new Collection::Ptr;
static std::string g_root;
static fs::path g_seed_dir;
static fs::path g_run_dir;
static fs::path g_wal_rel;  // the writing block's WAL, relative to the collection dir

enum class Action { kCopy, kLink, kEmpty };
struct SeedFile {
  fs::path rel;
  Action action;
};
static std::vector<fs::path> *g_seed_dirs = new std::vector<fs::path>;
static std::vector<SeedFile> *g_seed_files = new std::vector<SeedFile>;

[[noreturn]] static void SetupFail(const char *what, const std::string &detail) {
  fprintf(stderr,
          "wal_replay_fuzzer: environment/setup failure, not a target bug: %s: %s\n",
          what, detail.c_str());
  _exit(1);
}

static void Cleanup() {
  std::error_code ec;
  if (!g_root.empty()) fs::remove_all(g_root, ec);
}

// Remove the dirs of earlier processes that are gone. A live process holds an exclusive
// flock on <dir>/lock; a dir without a lock file is either from an older harness version
// or a process still between mkdtemp and flock, so it is only removed once it is a minute old.
static void RemoveStaleDirs(const fs::path &base) {
  std::error_code ec;
  fs::directory_iterator it(base, ec), end;
  for (; !ec && it != end; it.increment(ec)) {
    const fs::path dir = it->path();
    if (dir.filename().string().rfind("zvec_wal_fuzz_", 0) != 0) continue;
    std::error_code e2;
    if (!fs::is_directory(fs::symlink_status(dir, e2))) continue;
    bool stale = false;
    int fd = open((dir / "lock").c_str(), O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
      stale = flock(fd, LOCK_EX | LOCK_NB) == 0;
      close(fd);
    } else {
      struct stat st;
      stale = stat(dir.c_str(), &st) == 0 && time(nullptr) - st.st_mtime > 60;
    }
    if (stale) fs::remove_all(dir, e2);
  }
}

// "<name>.<id>.<ext>" -> id, or -1.
static long BlockId(const std::string &name) {
  size_t a = name.find('.');
  if (a == std::string::npos) return -1;
  size_t b = name.find('.', a + 1);
  if (b == std::string::npos) return -1;
  std::string id = name.substr(a + 1, b - a - 1);
  if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos) return -1;
  return std::stol(id);
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  const char *tmp = getenv("TMPDIR");
  const fs::path base = tmp && *tmp ? tmp : "/tmp";
  RemoveStaleDirs(base);
  std::string tmpl = (base / "zvec_wal_fuzz_XXXXXX").string();
  if (!mkdtemp(tmpl.data())) SetupFail("mkdtemp", tmpl);
  g_root = tmpl;
  int lock_fd = open((fs::path(g_root) / "lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) SetupFail("lock", g_root);
  // lock_fd stays open (and locked) until the process ends.
  atexit(Cleanup);
  g_seed_dir = fs::path(g_root) / "seed";
  g_run_dir = fs::path(g_root) / "run";

  CollectionSchema schema("wal_fuzz");
  auto inv = [] { return std::make_shared<InvertIndexParams>(); };
  bool ok =
      schema.add_field(std::make_shared<FieldSchema>("id", DataType::INT32, false, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("u", DataType::UINT64, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("w", DataType::DOUBLE, true)).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("name", DataType::STRING, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("flag", DataType::BOOL, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("tags", DataType::ARRAY_INT32, true, inv())).ok() &&
      schema.add_field(std::make_shared<FieldSchema>("labels", DataType::ARRAY_STRING, true)).ok() &&
      schema.add_field(std::make_shared<FieldSchema>(
          "vec", DataType::VECTOR_FP32, 4, false,
          std::make_shared<HnswIndexParams>(MetricType::L2, 8, 100))).ok();
  if (!ok) SetupFail("schema", "add_field");
  auto created = Collection::CreateAndOpen(g_seed_dir.string(), schema, CollectionOptions{});
  if (!created.has_value()) SetupFail("Collection::CreateAndOpen", g_seed_dir.string());
  *g_seed = std::move(created.value());

  std::vector<Doc> docs;
  static const char *kNames[] = {"alpha", "beta", "gamma", "delta", ""};
  for (int i = 0; i < 16; ++i) {
    Doc doc;
    doc.set_pk("pk" + std::to_string(i));
    doc.set<int32_t>("id", i - 3);
    if (i % 3) doc.set<uint64_t>("u", static_cast<uint64_t>(i) * 1000003u);
    if (i % 4) doc.set<double>("w", 1.0 / (i + 1));
    if (i % 5) doc.set<std::string>("name", kNames[i % 5]);
    if (i % 2) doc.set<bool>("flag", i % 4 == 1);
    if (i % 3 != 2) doc.set<std::vector<int32_t>>("tags", {i, i * 2, 7});
    doc.set<std::vector<std::string>>("labels", {kNames[i % 5], "x"});
    doc.set<std::vector<float>>("vec", {static_cast<float>(i), 1, 2, 3});
    docs.push_back(std::move(doc));
  }
  std::vector<Doc> first(docs.begin(), docs.begin() + 8), rest(docs.begin() + 8, docs.end());
  if (!(*g_seed)->insert(first).has_value()) SetupFail("seed insert", "first");
  if (!(*g_seed)->flush().ok()) SetupFail("seed flush", g_seed_dir.string());
  if (!(*g_seed)->insert(rest).has_value()) SetupFail("seed insert", "rest");  // stays in the WAL

  std::error_code ec;
  std::vector<fs::path> files;
  for (fs::recursive_directory_iterator it(g_seed_dir, ec), end; !ec && it != end;
       it.increment(ec)) {
    const fs::path rel = fs::relative(it->path(), g_seed_dir);
    if (it->is_directory()) {
      g_seed_dirs->push_back(rel);
    } else if (it->is_regular_file()) {
      files.push_back(rel);
      if (rel.extension() == ".wal") {
        if (!g_wal_rel.empty()) SetupFail("seed", "more than one writing block");
        g_wal_rel = rel;
      }
    }
  }
  if (ec) SetupFail("scan seed", ec.message());
  if (g_wal_rel.empty()) SetupFail("seed", "no WAL file");
  // Blocks are numbered in creation order, so the writing block's files have ids at or
  // above its WAL's; everything below belongs to persisted blocks that a reopen only reads.
  const long writing_id = std::stol(g_wal_rel.stem().string());
  const fs::path seg_dir = g_wal_rel.parent_path();
  for (const auto &rel : files) {
    if (rel == g_wal_rel) continue;  // written per input
    Action a = Action::kCopy;
    const std::string name = rel.filename().string();
    const long id = rel.parent_path() == seg_dir ? BlockId(name) : -1;
    if (rel.extension() == ".sst") {
      a = Action::kLink;  // RocksDB never modifies a table file in place
    } else if (id >= 0 && id < writing_id) {
      a = Action::kLink;  // persisted block
    } else if (id >= writing_id && rel.extension() == ".proxima") {
      a = Action::kEmpty;  // writing block residue: Open removes and recreates it
    }
    g_seed_files->push_back({rel, a});
  }
  return 0;
}

static void PrepareRunDir() {
  std::error_code ec;
  fs::remove_all(g_run_dir, ec);
  if (ec) SetupFail("remove run dir", ec.message());
  if (!fs::create_directory(g_run_dir, ec)) SetupFail("create run dir", ec.message());
  for (const auto &d : *g_seed_dirs) {
    fs::create_directories(g_run_dir / d, ec);
    if (ec) SetupFail("create dir", (g_run_dir / d).string() + ": " + ec.message());
  }
  for (const auto &f : *g_seed_files) {
    const fs::path src = g_seed_dir / f.rel, dst = g_run_dir / f.rel;
    switch (f.action) {
      case Action::kLink:
        fs::create_hard_link(src, dst, ec);
        break;
      case Action::kCopy:
        fs::copy_file(src, dst, ec);
        break;
      case Action::kEmpty: {
        int fd = open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd < 0) ec = std::error_code(errno, std::generic_category());
        else close(fd);
        break;
      }
    }
    if (ec) SetupFail("populate run dir", dst.string() + ": " + ec.message());
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 65536) return -1;
  PrepareRunDir();

  const fs::path wal = g_run_dir / g_wal_rel;
  {
    WalFilePtr file;
    WalOptions opt;
    opt.create_new = true;
    if (WalFile::CreateAndOpen(wal.string(), opt, &file) != 0)
      SetupFail("WalFile::CreateAndOpen", wal.string());
    size_t pos = 0;
    while (pos + 2 <= size) {
      size_t len = data[pos] | (static_cast<size_t>(data[pos + 1]) << 8);
      pos += 2;
      if (len > size - pos) len = size - pos;
      if (file->append(std::string(reinterpret_cast<const char *>(data + pos), len)) != 0)
        SetupFail("WalFile::append", wal.string());
      pos += len;
    }
    if (file->flush() != 0 || file->close() != 0) SetupFail("WalFile::flush", wal.string());
  }

  {
    auto opened = Collection::Open(g_run_dir.string(), CollectionOptions{});
    if (opened.has_value()) {
      Collection::Ptr c = std::move(opened.value());
      SearchQuery q;
      q.topk_ = 16;
      q.filter_ = "id > 0 or name = 'beta'";
      q.target_.field_name_ = "vec";
      q.target_.query_params_ = std::make_shared<HnswQueryParams>(50);
      const float v[4] = {4.5f, 1, 2, 3};
      q.target_.set_vector(std::string(reinterpret_cast<const char *>(v), sizeof(v)));
      auto result = c->query(q);
      if (result.has_value()) {
        for (const auto &doc : result.value()) (void)doc->pk();
      }
      (void)c->close();
    }
  }
  return 0;
}
