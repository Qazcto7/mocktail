#ifndef MOCKTAIL_RUNTIME_ROBLOX_APP_LIFECYCLE_H_
#define MOCKTAIL_RUNTIME_ROBLOX_APP_LIFECYCLE_H_

#include <jni.h>

#include <atomic>
#include <string>
#include <vector>

#include "runtime/roblox_capability_resolver.h"

namespace mocktail {
namespace runtime {

using NativeAppBridgeV2PauseAppFn = void (*)(JNIEnv *env, jclass clazz);
using SetTaskSchedulerBackgroundModeFn = void (*)(JNIEnv *env, jclass clazz,
                                                  jboolean enabled,
                                                  jstring context);
using NativeAppBridgeV2DestroyAppFn = void (*)(JNIEnv *env, jclass clazz);
using NativeCallMessagesFromMainThreadFn = void (*)(JNIEnv *env, jclass clazz);
using AcquireShutdownWorkerJniEnvFn = JNIEnv *(*)(void *context);
using ShutdownHostPumpFn = void (*)(void *context);

struct RobloxAppShutdownOptions {
  // Optional: when provided, PauseApp and DestroyApp run on a dedicated worker
  // thread while the main thread pumps both Roblox main-thread messages and
  // host window/Wayland events so shutdown cannot deadlock or starve the
  // compositor.
  AcquireShutdownWorkerJniEnvFn acquire_worker_env = nullptr;
  void *acquire_worker_env_context = nullptr;
  ShutdownHostPumpFn host_pump = nullptr;
  void *host_pump_context = nullptr;
  int step_timeout_ms = 15000;
};

struct RobloxAppLifecycleSymbols {
  NativeAppBridgeV2PauseAppFn app_bridge_v2_pause_app = nullptr;
  SetTaskSchedulerBackgroundModeFn set_task_scheduler_background_mode = nullptr;
  NativeAppBridgeV2DestroyAppFn app_bridge_v2_destroy_app = nullptr;
  // Optional: pumped after PauseApp/DestroyApp so queued main-thread work
  // (including GlobalBasicSettings_13.xml flush) finishes before exit.
  NativeCallMessagesFromMainThreadFn call_messages_from_main_thread = nullptr;

  bool complete() const;
};

enum class RobloxAppLifecycleResolutionStatus {
  kReady,
  kInvalidLookup,
  kMissingRequiredSymbols,
};

class RobloxAppLifecycleResolution final {
public:
  RobloxAppLifecycleResolutionStatus status() const { return status_; }
  bool ok() const {
    return status_ == RobloxAppLifecycleResolutionStatus::kReady;
  }
  const RobloxAppLifecycleSymbols *symbols() const {
    return ok() ? &symbols_ : nullptr;
  }
  const std::vector<std::string> &missing_required_symbols() const {
    return missing_required_symbols_;
  }

private:
  friend RobloxAppLifecycleResolution
  ResolveRobloxAppLifecycleSymbols(const RobloxSymbolLookup &lookup);

  RobloxAppLifecycleResolutionStatus status_ =
      RobloxAppLifecycleResolutionStatus::kInvalidLookup;
  RobloxAppLifecycleSymbols symbols_;
  std::vector<std::string> missing_required_symbols_;
};

RobloxAppLifecycleResolution
ResolveRobloxAppLifecycleSymbols(const RobloxSymbolLookup &lookup);

enum class RobloxAppShutdownStatus {
  kStopped,
  kAlreadyStopped,
  kShutdownInProgress,
  kMissingRequiredSymbols,
  kInvalidJniState,
  kReasonAllocationFailed,
};

struct RobloxAppShutdownResult {
  RobloxAppShutdownStatus status =
      RobloxAppShutdownStatus::kMissingRequiredSymbols;
  const char *message = "lifecycle symbols are incomplete";

  bool ok() const {
    return status == RobloxAppShutdownStatus::kStopped ||
           status == RobloxAppShutdownStatus::kAlreadyStopped;
  }
};

// Owns only lifecycle state and function pointers. The Android library
// handle and WSI resources remain owned by composition, ensuring
// they stay mapped/alive throughout native teardown.
class RobloxAppLifecycle final {
public:
  explicit RobloxAppLifecycle(RobloxAppLifecycleSymbols symbols);

  RobloxAppLifecycle(const RobloxAppLifecycle &) = delete;
  RobloxAppLifecycle &operator=(const RobloxAppLifecycle &) = delete;

  // Runs the supported ASMA shutdown sequence exactly once:
  //   pause app -> scheduler background(true, "ASMA.stop") -> destroy app.
  RobloxAppShutdownResult Shutdown(JNIEnv *env, jclass native_gl_class);
  RobloxAppShutdownResult Shutdown(JNIEnv *env, jclass native_gl_class,
                                   const RobloxAppShutdownOptions &options);

  bool stopped() const;

private:
  enum class State {
    kReady,
    kStopping,
    kStopped,
  };

  RobloxAppLifecycleSymbols symbols_;
  std::atomic<State> state_{State::kReady};
};

const char *RobloxAppLifecycleResolutionStatusName(
    RobloxAppLifecycleResolutionStatus status);
const char *RobloxAppShutdownStatusName(RobloxAppShutdownStatus status);

} // namespace runtime
} // namespace mocktail

#endif // MOCKTAIL_RUNTIME_ROBLOX_APP_LIFECYCLE_H_
