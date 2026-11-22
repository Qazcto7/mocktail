#include "mocktail/graphics/etc2_decoder.h"

#include "mocktail/mocktail_rust.h"

#include <cstddef>
#include <cstdint>

namespace mocktail::graphics {

static_assert(sizeof(EtcFormat) == sizeof(MocktailRustEtcFormat));
static_assert(sizeof(EtcDecodeJob) == sizeof(MocktailRustEtcDecodeJob));
static_assert(offsetof(EtcDecodeJob, format) ==
              offsetof(MocktailRustEtcDecodeJob, format));
static_assert(offsetof(EtcDecodeJob, source) ==
              offsetof(MocktailRustEtcDecodeJob, source));
static_assert(offsetof(EtcDecodeJob, source_bytes) ==
              offsetof(MocktailRustEtcDecodeJob, source_bytes));
static_assert(offsetof(EtcDecodeJob, width) ==
              offsetof(MocktailRustEtcDecodeJob, width));
static_assert(offsetof(EtcDecodeJob, height) ==
              offsetof(MocktailRustEtcDecodeJob, height));
static_assert(offsetof(EtcDecodeJob, destination) ==
              offsetof(MocktailRustEtcDecodeJob, destination));
static_assert(offsetof(EtcDecodeJob, destination_bytes) ==
              offsetof(MocktailRustEtcDecodeJob, destination_bytes));
static_assert(offsetof(EtcDecodeJob, ok) ==
              offsetof(MocktailRustEtcDecodeJob, ok));

std::size_t EtcBlockBytes(EtcFormat format) {
  switch (format) {
    case EtcFormat::kEtc2Rgba8:
    case EtcFormat::kEacRg11:
    case EtcFormat::kEacRg11Signed:
      return 16;
    default:
      return 8;
  }
}

std::size_t EtcDecodedTexelBytes(EtcFormat format) {
  switch (format) {
    case EtcFormat::kEacR11:
    case EtcFormat::kEacR11Signed:
      return 2;
    default:
      return 4;
  }
}

bool DecodeEtcImage(EtcFormat format, const std::uint8_t* source,
                    std::size_t source_bytes, std::uint32_t width,
                    std::uint32_t height, std::uint8_t* destination,
                    std::size_t destination_bytes) {
  const std::uint32_t blocks_high = static_cast<std::uint32_t>(
      (static_cast<std::uint64_t>(height) + 3) / 4);
  return DecodeEtcImageBlockRows(format, source, source_bytes, width, height, 0,
                                 blocks_high, destination, destination_bytes);
}

void DecodeEtcJobs(EtcDecodeJob* jobs, std::size_t count,
                   unsigned worker_count) {
  if (jobs == nullptr || count == 0) {
    return;
  }
  mocktail_rust_decode_etc_jobs(
      reinterpret_cast<MocktailRustEtcDecodeJob*>(jobs), count, worker_count);
}

bool DecodeEtcImageBlockRows(EtcFormat format, const std::uint8_t* source,
                             std::size_t source_bytes, std::uint32_t width,
                             std::uint32_t height,
                             std::uint32_t first_block_row,
                             std::uint32_t block_row_count,
                             std::uint8_t* destination,
                             std::size_t destination_bytes) {
  return mocktail_rust_decode_etc_image_block_rows(
             static_cast<MocktailRustEtcFormat>(format), source, source_bytes,
             width, height, first_block_row, block_row_count, destination,
             destination_bytes) == 1;
}

}  // namespace mocktail::graphics
