// Fuzz zvec's core vector-index file loader through the public zvec/core/interface API:
// IndexFactory::CreateAndInitIndex + Index::open on an on-disk index file whose bytes come
// from the fuzzer (index_unpacker/index_meta/index_format, mmap storage, the Flat/HNSW
// searcher load), then one search and a few fetches over whatever loaded.
//
// zvec's writers preallocate whole segments (Flat: 4 MiB, HNSW: 1 MiB chunks), so a real
// index file is megabytes of zeros around a few KB of data. Writing that per input would make
// the fuzzer spend its time on I/O and mutate zeros, so the input describes the file sparsely:
//   byte 0      selector: bit0 = HNSW (else Flat), bit1 = inner product (else L2)
//   bytes 1..4  file length, little-endian, taken modulo kMaxFileSize
//   then        records [u32 LE offset][u16 LE length][length bytes], written at that offset
//               (clipped to the file length; a short last record keeps the bytes it has)
// Every file up to kMaxFileSize is expressible; unwritten ranges are zero (a sparse hole, so
// ftruncate costs no I/O). The file is a fresh mkstemp() file under $TMPDIR, removed per input.
#include <unistd.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <zvec/core/interface/index.h>
#include <zvec/core/interface/index_factory.h>
#include <zvec/core/interface/index_param_builders.h>

using namespace zvec::core_interface;

static constexpr uint32_t kDim = 4;
static constexpr uint32_t kMaxFileSize = 16u * 1024 * 1024;

static uint32_t rd32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  const uint8_t sel = data[0];
  const char *tmpdir = getenv("TMPDIR");
  std::string path = std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/zvec_index_XXXXXX";
  int fd = mkstemp(&path[0]);
  if (fd < 0) return 0;
  const uint8_t *p = data + 1;
  size_t left = size - 1;
  uint32_t file_len = 0;
  if (left >= 4) {
    file_len = rd32(p) % kMaxFileSize;
    p += 4;
    left -= 4;
  }
  if (ftruncate(fd, file_len) != 0) {
    close(fd);
    unlink(path.c_str());
    return 0;
  }
  while (left >= 6) {
    const uint32_t off = rd32(p);
    size_t len = static_cast<size_t>(p[4]) | (static_cast<size_t>(p[5]) << 8);
    p += 6;
    left -= 6;
    if (len > left) len = left;
    if (off < file_len) {
      const size_t n = std::min<size_t>(len, file_len - off);
      if (n && pwrite(fd, p, n, off) != static_cast<ssize_t>(n)) break;
    }
    p += len;
    left -= len;
  }
  close(fd);

  const MetricType metric =
      (sel & 0x02) ? MetricType::kInnerProduct : MetricType::kL2sq;
  BaseIndexParam::Pointer param;
  BaseIndexQueryParam::Pointer query_param;
  if (sel & 0x01) {
    param = HNSWIndexParamBuilder()
                .with_metric_type(metric)
                .with_data_type(DataType::DT_FP32)
                .with_dimension(kDim)
                .with_is_sparse(false)
                .build();
    query_param = HNSWQueryParamBuilder().with_ef_search(16).with_topk(5)
                      .with_fetch_vector(true).build();
  } else {
    param = FlatIndexParamBuilder()
                .with_metric_type(metric)
                .with_data_type(DataType::DT_FP32)
                .with_dimension(kDim)
                .with_is_sparse(false)
                .build();
    query_param = FlatQueryParamBuilder().with_topk(5).with_fetch_vector(true).build();
  }

  auto index = IndexFactory::CreateAndInitIndex(*param);
  if (index) {
    StorageOptions opts;
    opts.type = StorageOptions::StorageType::kMMAP;
    opts.create_new = false;
    opts.read_only = true;
    if (index->open(path, opts) == 0) {
      std::vector<float> q(kDim, 0.5f);
      VectorData vd{DenseVector{q.data()}};
      SearchResult result;
      (void)index->search(vd, query_param, &result);
      for (uint32_t id = 0; id < 4; ++id) {
        VectorDataBuffer buf;
        (void)index->fetch(id, &buf);
      }
      index->close();
    }
  }
  unlink(path.c_str());
  return 0;
}
