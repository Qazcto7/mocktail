#include "runtime/roblox_app_lifecycle.h"

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <utility>

#include "mocktail/mocktail_rust.h"
#include "runtime/owned_pthread.h"

namespace mocktail {
namespace runtime {
namespace {

constexpr char kPauseAppSymbol[] =
    "Java_com_roblox_engine_jni_NativeGLInterface_"
    "nativeAppBridgeV2PauseApp";
constexpr char kBackgroundModeSymbol[] =
    "Java_com_roblox_engine_jni_NativeGLInterface_"
    "setTaskSchedulerBackgroundMode";
constexpr char kDestroyAppSymbol[] =
    "Java_com_roblox_engine_jni_NativeGLInterface_"
    "nativeAppBridgeV2DestroyApp";
constexpr char kCallMessagesFromMainThreadSymbol[] =
    "Java_com_roblox_engine_jni_NativeGLInterface_"
    "nativeCallMessagesFromMainThread";
constexpr char kShutdownContext[] = "ASMA.stop";
constexpr std::size_t kShutdownWorkerStackSize = 64ULL * 1024 * 1024;
constexpr int kDefaultShutdownStepTimeoutMs = 15000;

using LifecycleVoidStepFn = void (*)(JNIEnv *env, jclass clazz);

struct PumpedShutdownStep {
  AcquireShutdownWorkerJniEnvFn acquire_worker_env = nullptr;
  void *acquire_worker_env_context = nullptr;
  LifecycleVoidStepFn operation = nullptr;
  jclass native_gl_class = nullptr;
  JNIEnv *main_env = nullptr;
  NativeCallMessagesFromMainThreadFn call_messages = nullptr;
  ShutdownHostPumpFn host_pump = nullptr;
  void *host_pump_context = nullptr;
  bool invoked = false;
};

void *RunPumpedShutdownStep(void *opaque) {
  auto *step = static_cast<PumpedShutdownStep *>(opaque);
  if (step == nullptr || step->operation == nullptr ||
      step->acquire_worker_env == nullptr) {
    return nullptr;
  }
  JNIEnv *worker_env =
      step->acquire_worker_env(step->acquire_worker_env_context);
  if (worker_env == nullptr) {
    return nullptr;
  }
  step->operation(worker_env, step->native_gl_class);
  if (worker_env->functions != nullptr &&
      worker_env->functions->ExceptionCheck != nullptr &&
      worker_env->ExceptionCheck() == JNI_TRUE &&
      worker_env->functions->ExceptionClear != nullptr) {
    worker_env->ExceptionClear();
  }
  step->invoked = true;
  return nullptr;
}

void PumpMainDuringShutdownStep(void *opaque) {
  auto *step = static_cast<PumpedShutdownStep *>(opaque);
  if (step == nullptr) {
    return;
  }
  if (step->host_pump != nullptr) {
    step->host_pump(step->host_pump_context);
  }
  if (step->call_messages != nullptr && step->main_env != nullptr) {
    step->call_messages(step->main_env, step->native_gl_class);
    if (step->main_env->functions != nullptr &&
        step->main_env->functions->ExceptionCheck != nullptr &&
        step->main_env->ExceptionCheck() == JNI_TRUE &&
        step->main_env->functions->ExceptionClear != nullptr) {
      step->main_env->ExceptionClear();
    }
  }
}

template <typename Function>
void ResolveRequired(const RobloxSymbolLookup &lookup, const char *symbol_name,
                     Function *destination,
                     std::vector<std::string> *missing_symbols) {
  *destination = reinterpret_cast<Function>(lookup.Find(symbol_name));
  if (*destination == nullptr) {
    missing_symbols->emplace_back(symbol_name);
  }
}

} // namespace

bool RobloxAppLifecycleSymbols::complete() const {
  return app_bridge_v2_pause_app != nullptr &&
         set_task_scheduler_background_mode != nullptr &&
         app_bridge_v2_destroy_app != nullptr;
}

RobloxAppLifecycleResolution
ResolveRobloxAppLifecycleSymbols(const RobloxSymbolLookup &lookup) {
  RobloxAppLifecycleResolution resolution;
  if (!lookup.valid()) {
    return resolution;
  }

  ResolveRequired(lookup, kPauseAppSymbol,
                  &resolution.symbols_.app_bridge_v2_pause_app,
                  &resolution.missing_required_symbols_);
  ResolveRequired(lookup, kBackgroundModeSymbol,
                  &resolution.symbols_.set_task_scheduler_background_mode,
                  &resolution.missing_required_symbols_);
  ResolveRequired(lookup, kDestroyAppSymbol,
                  &resolution.symbols_.app_bridge_v2_destroy_app,
                  &resolution.missing_required_symbols_);
  resolution.symbols_.call_messages_from_main_thread =
      reinterpret_cast<NativeCallMessagesFromMainThreadFn>(
          lookup.Find(kCallMessagesFromMainThreadSymbol));
  resolution.status_ =
      resolution.missing_required_symbols_.empty()
          ? RobloxAppLifecycleResolutionStatus::kReady
          : RobloxAppLifecycleResolutionStatus::kMissingRequiredSymbols;
  return resolution;
}

RobloxAppLifecycle::RobloxAppLifecycle(RobloxAppLifecycleSymbols symbols)
    : symbols_(std::move(symbols)) {}

RobloxAppShutdownResult RobloxAppLifecycle::Shutdown(JNIEnv *env,
                                                     jclass native_gl_class) {
  return Shutdown(env, native_gl_class, RobloxAppShutdownOptions{});
}

RobloxAppShutdownResult RobloxAppLifecycle::Shutdown(
    JNIEnv *env, jclass native_gl_class,
    const RobloxAppShutdownOptions &options) {
  if (!symbols_.complete()) {
    return {RobloxAppShutdownStatus::kMissingRequiredSymbols,
            "lifecycle symbols are incomplete"};
  }
  if (env == nullptr || native_gl_class == nullptr) {
    return {RobloxAppShutdownStatus::kInvalidJniState,
            "JNI environment and NativeGLInterface class are required"};
  }

  const State current = state_.load(std::memory_order_acquire);
  if (current == State::kStopped) {
    return {RobloxAppShutdownStatus::kAlreadyStopped,
            "Roblox app is already stopped"};
  }
  if (current == State::kStopping) {
    return {RobloxAppShutdownStatus::kShutdownInProgress,
            "Roblox app shutdown is already in progress"};
  }

  jstring context = env->NewStringUTF(kShutdownContext);
  if (context == nullptr) {
    return {RobloxAppShutdownStatus::kReasonAllocationFailed,
            "could not allocate ASMA.stop JNI string"};
  }

  State expected = State::kReady;
  if (!state_.compare_exchange_strong(expected, State::kStopping,
                                      std::memory_order_acq_rel)) {
    env->DeleteLocalRef(context);
    if (expected == State::kStopped) {
      return {RobloxAppShutdownStatus::kAlreadyStopped,
              "Roblox app is already stopped"};
    }
    return {RobloxAppShutdownStatus::kShutdownInProgress,
            "Roblox app shutdown is already in progress"};
  }

  auto pump_main_thread = [env, native_gl_class, &options](
                              NativeCallMessagesFromMainThreadFn pump,
                              int passes, unsigned int interval_us) {
    if (pump == nullptr) {
      if (options.host_pump != nullptr) {
        options.host_pump(options.host_pump_context);
      }
      return;
    }
    for (int pass = 0; pass < passes; ++pass) {
      if (pass > 0 && interval_us > 0) {
        ::usleep(interval_us);
      }
      if (options.host_pump != nullptr) {
        options.host_pump(options.host_pump_context);
      }
      pump(env, native_gl_class);
      if (env->functions != nullptr && env->functions->ExceptionCheck != nullptr &&
          env->ExceptionCheck() == JNI_TRUE &&
          env->functions->ExceptionClear != nullptr) {
        env->ExceptionClear();
        break;
      }
    }
  };

  auto invoke_step = [&](LifecycleVoidStepFn op, const char *step_name) {
    if (options.acquire_worker_env == nullptr) {
      if (options.host_pump != nullptr) {
        options.host_pump(options.host_pump_context);
      }
      op(env, native_gl_class);
      return;
    }
    PumpedShutdownStep step;
    step.acquire_worker_env = options.acquire_worker_env;
    step.acquire_worker_env_context = options.acquire_worker_env_context;
    step.operation = op;
    step.native_gl_class = native_gl_class;
    step.main_env = env;
    step.call_messages = symbols_.call_messages_from_main_thread;
    step.host_pump = options.host_pump;
    step.host_pump_context = options.host_pump_context;

    OwnedPthread worker;
    if (worker.Start(&RunPumpedShutdownStep, &step,
                     kShutdownWorkerStackSize) != 0) {
      op(env, native_gl_class);
      return;
    }
    const int timeout_ms = options.step_timeout_ms > 0
                               ? options.step_timeout_ms
                               : kDefaultShutdownStepTimeoutMs;
    const OwnedPthreadWaitResult wait = worker.WaitFor(
        timeout_ms, 5, &PumpMainDuringShutdownStep, &step);
    if (!wait.joined()) {
      std::fprintf(stderr,
                   "[FATAL] %s did not finish after %d ms during shutdown; "
                   "terminating instead of hanging with live guest workers\n",
                   step_name, timeout_ms);
      std::fflush(stderr);
      std::_Exit(EXIT_FAILURE);
    }
    if (!step.invoked) {
      op(env, native_gl_class);
    }
  };

  invoke_step(symbols_.app_bridge_v2_pause_app, "nativeAppBridgeV2PauseApp");
  pump_main_thread(symbols_.call_messages_from_main_thread, 2, 5000U);
  if (options.host_pump != nullptr) {
    options.host_pump(options.host_pump_context);
  }
  symbols_.set_task_scheduler_background_mode(env, native_gl_class, JNI_TRUE,
                                              context);
  invoke_step(symbols_.app_bridge_v2_destroy_app, "nativeAppBridgeV2DestroyApp");
  pump_main_thread(symbols_.call_messages_from_main_thread, 8, 25000U);
  env->DeleteLocalRef(context);
  state_.store(State::kStopped, std::memory_order_release);
  return {RobloxAppShutdownStatus::kStopped,
          "Roblox app lifecycle shutdown completed"};
}

bool RobloxAppLifecycle::stopped() const {
  return state_.load(std::memory_order_acquire) == State::kStopped;
}

const char *RobloxAppLifecycleResolutionStatusName(
    RobloxAppLifecycleResolutionStatus status) {
  return mocktail_rust_app_lifecycle_status_name_ptr(
      static_cast<int32_t>(status));
}

const char *RobloxAppShutdownStatusName(RobloxAppShutdownStatus status) {
  return mocktail_rust_app_shutdown_status_name_ptr(
      static_cast<int32_t>(status));
}

} // namespace runtime
} // namespace mocktail
