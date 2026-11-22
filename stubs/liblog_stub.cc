// Redirects Android logging calls to stderr on the host.

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>

#include "mocktail/platform/android_log_observer.h"

// Android log priorities
enum AndroidLogPriority {
  ANDROID_LOG_UNKNOWN = 0,
  ANDROID_LOG_DEFAULT,
  ANDROID_LOG_VERBOSE,
  ANDROID_LOG_DEBUG,
  ANDROID_LOG_INFO,
  ANDROID_LOG_WARN,
  ANDROID_LOG_ERROR,
  ANDROID_LOG_FATAL,
  ANDROID_LOG_SILENT,
};

static const char* PriorityChar(int prio) {
  switch (prio) {
    case ANDROID_LOG_VERBOSE: return "V";
    case ANDROID_LOG_DEBUG:   return "D";
    case ANDROID_LOG_INFO:    return "I";
    case ANDROID_LOG_WARN:    return "W";
    case ANDROID_LOG_ERROR:   return "E";
    case ANDROID_LOG_FATAL:   return "F";
    default:                  return "?";
  }
}

namespace {

std::atomic<MocktailAndroidLogObserver> g_log_observer{nullptr};

void NotifyObserver(int priority, const char* tag, const char* message) {
  MocktailAndroidLogObserver observer =
      g_log_observer.load(std::memory_order_acquire);
  if (observer != nullptr) {
    observer(priority, tag, message);
  }
}

}  // namespace

extern "C" {

void mocktail_android_log_set_observer(MocktailAndroidLogObserver observer) {
  g_log_observer.store(observer, std::memory_order_release);
}

int __android_log_print(int prio, const char* tag, const char* fmt, ...) {
  const char* safe_tag = tag ? tag : "?";
  const MocktailAndroidLogObserver observer =
      g_log_observer.load(std::memory_order_acquire);

  va_list args;
  va_start(args, fmt);

  // Fast single-format path: avoid zeroing 4 KiB, avoid formatting twice, and
  // issue a single fwrite(stderr) instead of three separate locked fprintf calls.
  char line[4096];
  const int prefix_len =
      std::snprintf(line, sizeof(line), "[%s/%s] ", PriorityChar(prio),
                    safe_tag);
  if (prefix_len > 0 && static_cast<size_t>(prefix_len) + 2 < sizeof(line)) {
    int body_len = 0;
    if (fmt != nullptr) {
      va_list copy;
      va_copy(copy, args);
      body_len = std::vsnprintf(
          line + prefix_len, sizeof(line) - static_cast<size_t>(prefix_len) - 1,
          fmt, copy);
      va_end(copy);
    }
    const size_t avail_body =
        sizeof(line) - static_cast<size_t>(prefix_len) - 2;
    if (body_len >= 0 && static_cast<size_t>(body_len) <= avail_body) {
      const size_t msg_end =
          static_cast<size_t>(prefix_len) + static_cast<size_t>(body_len);
      line[msg_end] = '\n';
      (void)std::fwrite(line, 1, msg_end + 1, stderr);
      if (observer != nullptr) {
        line[msg_end] = '\0';
        observer(prio, tag, line + prefix_len);
      }
      va_end(args);
      return body_len;
    }
  }

  // Overflow fallback for >4 KiB messages: preserve full output on stderr.
  char truncated[4096];
  if (observer != nullptr) {
    va_list copy;
    va_copy(copy, args);
    if (fmt != nullptr) {
      (void)std::vsnprintf(truncated, sizeof(truncated), fmt, copy);
    } else {
      truncated[0] = '\0';
    }
    va_end(copy);
  }
  std::fprintf(stderr, "[%s/%s] ", PriorityChar(prio), safe_tag);
  const int ret = fmt != nullptr ? std::vfprintf(stderr, fmt, args) : 0;
  std::fputc('\n', stderr);
  va_end(args);
  if (observer != nullptr) {
    observer(prio, tag, truncated);
  }
  return ret;
}

int __android_log_write(int prio, const char* tag, const char* text) {
  const int result = fprintf(stderr, "[%s/%s] %s\n", PriorityChar(prio),
                             tag ? tag : "?", text ? text : "");
  NotifyObserver(prio, tag, text ? text : "");
  return result;
}

void __android_log_assert(const char* cond, const char* tag,
                           const char* fmt, ...) {
  fprintf(stderr, "[F/%s] Assert failed: %s\n", tag ? tag : "?",
          cond ? cond : "");
  if (fmt) {
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fprintf(stderr, "\n");
  }
  __builtin_trap();
}

int __android_log_buf_write(int, int prio, const char* tag,
                             const char* text) {
  return __android_log_write(prio, tag, text);
}

}  // extern "C"
