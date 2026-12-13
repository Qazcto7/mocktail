// Thin Android libmediandk.so ABI shim backed by memory-safe Rust
// implementations in rust/mocktail-core/src/mediandk.rs.

#include <sys/types.h>

#include <cstddef>
#include <cstdint>

#include "mocktail/mocktail_rust.h"

struct AMediaCodec;
using AMediaFormat = MocktailRustMediaFormat;
struct AImage;
struct AImageReader;
struct ANativeWindow;
struct AHardwareBuffer;

using media_status_t = int32_t;

// Keys exported as global const char* symbols (required by Roblox at link time).
extern "C" {

const char* AMEDIAFORMAT_KEY_MIME             = "mime";
const char* AMEDIAFORMAT_KEY_WIDTH            = "width";
const char* AMEDIAFORMAT_KEY_HEIGHT           = "height";
const char* AMEDIAFORMAT_KEY_BIT_RATE         = "bitrate";
const char* AMEDIAFORMAT_KEY_FRAME_RATE       = "frame-rate";
const char* AMEDIAFORMAT_KEY_COLOR_FORMAT     = "color-format";
const char* AMEDIAFORMAT_KEY_CHANNEL_COUNT    = "channel-count";
const char* AMEDIAFORMAT_KEY_SAMPLE_RATE      = "sample-rate";
const char* AMEDIAFORMAT_KEY_I_FRAME_INTERVAL = "i-frame-interval";
const char* AMEDIAFORMAT_KEY_STRIDE           = "stride";

AMediaFormat* AMediaFormat_new() {
  return mocktail_rust_media_format_new();
}

void AMediaFormat_delete(AMediaFormat* fmt) {
  mocktail_rust_media_format_delete(fmt);
}

bool AMediaFormat_getInt32(AMediaFormat* fmt, const char* name, int32_t* out) {
  return mocktail_rust_media_format_get_int32(fmt, name, out);
}

bool AMediaFormat_getInt64(AMediaFormat* fmt, const char* name, int64_t* out) {
  return mocktail_rust_media_format_get_int64(fmt, name, out);
}

bool AMediaFormat_getFloat(AMediaFormat* fmt, const char* name, float* out) {
  return mocktail_rust_media_format_get_float(fmt, name, out);
}

bool AMediaFormat_getString(AMediaFormat* fmt, const char* name,
                            const char** out) {
  return mocktail_rust_media_format_get_string(fmt, name, out);
}

bool AMediaFormat_getBuffer(AMediaFormat* fmt, const char* name, void** data,
                            size_t* size) {
  return mocktail_rust_media_format_get_buffer(fmt, name, data, size);
}

void AMediaFormat_setInt32(AMediaFormat* fmt, const char* name, int32_t value) {
  mocktail_rust_media_format_set_int32(fmt, name, value);
}

void AMediaFormat_setInt64(AMediaFormat* fmt, const char* name, int64_t value) {
  mocktail_rust_media_format_set_int64(fmt, name, value);
}

void AMediaFormat_setFloat(AMediaFormat* fmt, const char* name, float value) {
  mocktail_rust_media_format_set_float(fmt, name, value);
}

void AMediaFormat_setString(AMediaFormat* fmt, const char* name,
                            const char* value) {
  mocktail_rust_media_format_set_string(fmt, name, value);
}

void AMediaFormat_setBuffer(AMediaFormat* fmt, const char* name,
                            const void* data, size_t size) {
  mocktail_rust_media_format_set_buffer(fmt, name, data, size);
}

const char* AMediaFormat_toString(AMediaFormat* fmt) {
  return mocktail_rust_media_format_to_string(fmt);
}

AMediaCodec* AMediaCodec_createCodecByName(const char* name) {
  return static_cast<AMediaCodec*>(
      mocktail_rust_media_codec_create_by_name(name));
}

AMediaCodec* AMediaCodec_createDecoderByType(const char* mime_type) {
  return static_cast<AMediaCodec*>(
      mocktail_rust_media_codec_create_decoder_by_type(mime_type));
}

AMediaCodec* AMediaCodec_createEncoderByType(const char* mime_type) {
  return static_cast<AMediaCodec*>(
      mocktail_rust_media_codec_create_encoder_by_type(mime_type));
}

media_status_t AMediaCodec_delete(AMediaCodec* codec) {
  return mocktail_rust_media_codec_delete(codec);
}

media_status_t AMediaCodec_configure(AMediaCodec* codec,
                                     const AMediaFormat* format, void* surface,
                                     void* crypto, uint32_t flags) {
  return mocktail_rust_media_codec_configure(codec, format, surface, crypto,
                                             flags);
}

media_status_t AMediaCodec_start(AMediaCodec* codec) {
  return mocktail_rust_media_codec_start(codec);
}

media_status_t AMediaCodec_stop(AMediaCodec* codec) {
  return mocktail_rust_media_codec_stop(codec);
}

media_status_t AMediaCodec_flush(AMediaCodec* codec) {
  return mocktail_rust_media_codec_flush(codec);
}

uint8_t* AMediaCodec_getInputBuffer(AMediaCodec* codec, size_t idx,
                                    size_t* out_size) {
  return mocktail_rust_media_codec_get_input_buffer(codec, idx, out_size);
}

uint8_t* AMediaCodec_getOutputBuffer(AMediaCodec* codec, size_t idx,
                                     size_t* out_size) {
  return mocktail_rust_media_codec_get_output_buffer(codec, idx, out_size);
}

ssize_t AMediaCodec_dequeueInputBuffer(AMediaCodec* codec, int64_t timeout_us) {
  return static_cast<ssize_t>(
      mocktail_rust_media_codec_dequeue_input_buffer(codec, timeout_us));
}

ssize_t AMediaCodec_dequeueOutputBuffer(AMediaCodec* codec, void* info,
                                        int64_t timeout_us) {
  return static_cast<ssize_t>(
      mocktail_rust_media_codec_dequeue_output_buffer(codec, info, timeout_us));
}

media_status_t AMediaCodec_queueInputBuffer(AMediaCodec* codec, size_t idx,
                                            size_t offset, size_t size,
                                            uint64_t time, uint32_t flags) {
  return mocktail_rust_media_codec_queue_input_buffer(codec, idx, offset, size,
                                                      time, flags);
}

media_status_t AMediaCodec_releaseOutputBuffer(AMediaCodec* codec, size_t idx,
                                               bool render) {
  return mocktail_rust_media_codec_release_output_buffer(codec, idx, render);
}

AMediaFormat* AMediaCodec_getOutputFormat(AMediaCodec* codec) {
  return mocktail_rust_media_codec_get_output_format(codec);
}

media_status_t AImageReader_newWithUsage(int32_t width, int32_t height,
                                         int32_t format, uint64_t usage,
                                         int32_t max_images,
                                         AImageReader** reader) {
  return mocktail_rust_image_reader_new_with_usage(
      width, height, format, usage, max_images,
      reinterpret_cast<void**>(reader));
}

void AImageReader_delete(AImageReader* reader) {
  mocktail_rust_image_reader_delete(reader);
}

media_status_t AImageReader_getWindow(AImageReader* reader,
                                      ANativeWindow** window) {
  return mocktail_rust_image_reader_get_window(
      reader, reinterpret_cast<void**>(window));
}

media_status_t AImageReader_acquireNextImage(AImageReader* reader,
                                             AImage** image) {
  return mocktail_rust_image_reader_acquire_next_image(
      reader, reinterpret_cast<void**>(image));
}

void AImage_delete(AImage* image) {
  mocktail_rust_image_delete(image);
}

media_status_t AImage_getTimestamp(const AImage* image, int64_t* timestamp) {
  return mocktail_rust_image_get_timestamp(image, timestamp);
}

media_status_t AImage_getHardwareBuffer(const AImage* image,
                                        AHardwareBuffer** buffer) {
  return mocktail_rust_image_get_hardware_buffer(
      image, reinterpret_cast<void**>(buffer));
}

void AHardwareBuffer_acquire(AHardwareBuffer* buffer) {
  mocktail_rust_hardware_buffer_acquire(buffer);
}

void AHardwareBuffer_release(AHardwareBuffer* buffer) {
  mocktail_rust_hardware_buffer_release(buffer);
}

}  // extern "C"
