#include "runtime/roblox_app_lifecycle.h"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstring>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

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

struct Probe {
  std::vector<std::string> calls;
  std::string reason;
  jboolean background_enabled = JNI_FALSE;
  bool fail_string_allocation = false;
  int pump_count = 0;
};

Probe *g_probe = nullptr;

void Pause(JNIEnv *, jclass) { g_probe->calls.emplace_back("pause"); }

void Pump(JNIEnv *, jclass) {
  g_probe->calls.emplace_back("pump");
  ++g_probe->pump_count;
}

void Background(JNIEnv *env, jclass, jboolean enabled, jstring context) {
  g_probe->calls.emplace_back("background");
  g_probe->background_enabled = enabled;
  const char *text = env->GetStringUTFChars(context, nullptr);
  g_probe->reason = text == nullptr ? "" : text;
  if (text != nullptr) {
    env->ReleaseStringUTFChars(context, text);
  }
}

void Destroy(JNIEnv *, jclass) { g_probe->calls.emplace_back("destroy"); }

jstring NewStringUtf(JNIEnv *, const char *text) {
  if (g_probe->fail_string_allocation) {
    return nullptr;
  }
  return reinterpret_cast<jstring>(const_cast<char *>(text));
}

const char *GetStringUtfChars(JNIEnv *, jstring string, jboolean *) {
  return reinterpret_cast<const char *>(string);
}

void ReleaseStringUtfChars(JNIEnv *, jstring, const char *) {}
void DeleteLocalRef(JNIEnv *, jobject) {}

struct FakeJni {
  FakeJni() {
    functions.NewStringUTF = NewStringUtf;
    functions.GetStringUTFChars = GetStringUtfChars;
    functions.ReleaseStringUTFChars = ReleaseStringUtfChars;
    functions.DeleteLocalRef = DeleteLocalRef;
    env.functions = &functions;
  }

  JNINativeInterface_ functions{};
  JNIEnv_ env{};
};

void *Lookup(void *context, const char *name) {
  const auto *symbols =
      static_cast<const std::unordered_map<std::string, void *> *>(context);
  const auto found = symbols->find(name);
  return found == symbols->end() ? nullptr : found->second;
}

std::unordered_map<std::string, void *> CompleteSymbolMap() {
  return {
      {kPauseAppSymbol, reinterpret_cast<void *>(Pause)},
      {kBackgroundModeSymbol, reinterpret_cast<void *>(Background)},
      {kDestroyAppSymbol, reinterpret_cast<void *>(Destroy)},
  };
}

RobloxAppLifecycleSymbols CompleteSymbols() {
  return {Pause, Background, Destroy};
}

class RobloxAppLifecycleTest : public testing::Test {
protected:
  void SetUp() override { g_probe = &probe_; }
  void TearDown() override { g_probe = nullptr; }

  Probe probe_;
  FakeJni jni_;
  jclass clazz_ = reinterpret_cast<jclass>(0x1234);
};

TEST_F(RobloxAppLifecycleTest, ResolvesAllExportsByStableNames) {
  auto symbols = CompleteSymbolMap();

  const RobloxAppLifecycleResolution result =
      ResolveRobloxAppLifecycleSymbols(RobloxSymbolLookup(Lookup, &symbols));

  ASSERT_TRUE(result.ok());
  ASSERT_NE(result.symbols(), nullptr);
  EXPECT_TRUE(result.symbols()->complete());
  EXPECT_TRUE(result.missing_required_symbols().empty());
}

TEST_F(RobloxAppLifecycleTest, MissingExportFailsClosedWithoutPartialTable) {
  auto symbols = CompleteSymbolMap();
  symbols.erase(kBackgroundModeSymbol);

  const RobloxAppLifecycleResolution result =
      ResolveRobloxAppLifecycleSymbols(RobloxSymbolLookup(Lookup, &symbols));

  EXPECT_EQ(result.status(),
            RobloxAppLifecycleResolutionStatus::kMissingRequiredSymbols);
  EXPECT_EQ(result.symbols(), nullptr);
  ASSERT_EQ(result.missing_required_symbols().size(), 1U);
  EXPECT_EQ(result.missing_required_symbols().front(), kBackgroundModeSymbol);
}

TEST_F(RobloxAppLifecycleTest, InvalidLookupFailsClosed) {
  const RobloxAppLifecycleResolution result =
      ResolveRobloxAppLifecycleSymbols(RobloxSymbolLookup());

  EXPECT_EQ(result.status(),
            RobloxAppLifecycleResolutionStatus::kInvalidLookup);
  EXPECT_EQ(result.symbols(), nullptr);
}

TEST_F(RobloxAppLifecycleTest, ShutdownUsesSupportedOrderAndContext) {
  RobloxAppLifecycle lifecycle(CompleteSymbols());

  const RobloxAppShutdownResult result = lifecycle.Shutdown(&jni_.env, clazz_);

  EXPECT_TRUE(result.ok());
  EXPECT_EQ(result.status, RobloxAppShutdownStatus::kStopped);
  const std::vector<std::string> expected = {"pause", "background", "destroy"};
  EXPECT_EQ(probe_.calls, expected);
  EXPECT_EQ(probe_.background_enabled, JNI_TRUE);
  EXPECT_EQ(probe_.reason, "ASMA.stop");
  EXPECT_TRUE(lifecycle.stopped());
}

TEST_F(RobloxAppLifecycleTest, RepeatedShutdownIsIdempotent) {
  RobloxAppLifecycle lifecycle(CompleteSymbols());
  ASSERT_TRUE(lifecycle.Shutdown(&jni_.env, clazz_).ok());

  const RobloxAppShutdownResult repeated =
      lifecycle.Shutdown(&jni_.env, clazz_);

  EXPECT_EQ(repeated.status, RobloxAppShutdownStatus::kAlreadyStopped);
  const std::vector<std::string> expected = {"pause", "background", "destroy"};
  EXPECT_EQ(probe_.calls, expected);
}

TEST_F(RobloxAppLifecycleTest, InvalidJniStateDoesNotStartShutdown) {
  RobloxAppLifecycle lifecycle(CompleteSymbols());

  EXPECT_EQ(lifecycle.Shutdown(nullptr, clazz_).status,
            RobloxAppShutdownStatus::kInvalidJniState);
  EXPECT_EQ(lifecycle.Shutdown(&jni_.env, nullptr).status,
            RobloxAppShutdownStatus::kInvalidJniState);
  EXPECT_TRUE(probe_.calls.empty());
  EXPECT_FALSE(lifecycle.stopped());
}

TEST_F(RobloxAppLifecycleTest, StringAllocationFailureDoesNotPartiallyStop) {
  RobloxAppLifecycle lifecycle(CompleteSymbols());
  probe_.fail_string_allocation = true;

  const RobloxAppShutdownResult result = lifecycle.Shutdown(&jni_.env, clazz_);

  EXPECT_EQ(result.status, RobloxAppShutdownStatus::kReasonAllocationFailed);
  EXPECT_TRUE(probe_.calls.empty());
  EXPECT_FALSE(lifecycle.stopped());
}

TEST_F(RobloxAppLifecycleTest, IncompleteSymbolsNeverInvokeNativeCode) {
  RobloxAppLifecycleSymbols symbols = CompleteSymbols();
  symbols.app_bridge_v2_destroy_app = nullptr;
  RobloxAppLifecycle lifecycle(symbols);

  const RobloxAppShutdownResult result = lifecycle.Shutdown(&jni_.env, clazz_);

  EXPECT_EQ(result.status, RobloxAppShutdownStatus::kMissingRequiredSymbols);
  EXPECT_TRUE(probe_.calls.empty());
}

TEST_F(RobloxAppLifecycleTest, ShutdownPumpsMainThreadMessagesWhenAvailable) {
  auto symbols_map = CompleteSymbolMap();
  symbols_map.emplace(
      "Java_com_roblox_engine_jni_NativeGLInterface_"
      "nativeCallMessagesFromMainThread",
      reinterpret_cast<void *>(Pump));
  const RobloxAppLifecycleResolution resolution =
      ResolveRobloxAppLifecycleSymbols(RobloxSymbolLookup(Lookup, &symbols_map));
  ASSERT_TRUE(resolution.ok());
  ASSERT_NE(resolution.symbols()->call_messages_from_main_thread, nullptr);

  RobloxAppLifecycle lifecycle(*resolution.symbols());
  const RobloxAppShutdownResult result = lifecycle.Shutdown(&jni_.env, clazz_);
  EXPECT_TRUE(result.ok());
  EXPECT_GT(probe_.pump_count, 0);
  EXPECT_EQ(probe_.calls.front(), "pause");
  EXPECT_EQ(probe_.calls.back(), "pump");
}

TEST_F(RobloxAppLifecycleTest,
       ShutdownPumpsMainThreadAndHostWhileWorkerBlocksOnPause) {
  static std::atomic<bool> main_thread_pumped{false};
  static std::atomic<int> host_pump_calls{0};
  static std::thread::id main_tid;
  static std::thread::id pause_tid;
  static std::thread::id background_tid;
  static std::thread::id destroy_tid;
  main_thread_pumped.store(false);
  host_pump_calls.store(0);
  main_tid = std::this_thread::get_id();
  pause_tid = {};
  background_tid = {};
  destroy_tid = {};

  RobloxAppLifecycleSymbols symbols = CompleteSymbols();
  symbols.app_bridge_v2_pause_app = [](JNIEnv *, jclass) {
    pause_tid = std::this_thread::get_id();
    while (!main_thread_pumped.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
  };
  symbols.set_task_scheduler_background_mode = [](JNIEnv *, jclass, jboolean,
                                                  jstring) {
    background_tid = std::this_thread::get_id();
  };
  symbols.app_bridge_v2_destroy_app = [](JNIEnv *, jclass) {
    destroy_tid = std::this_thread::get_id();
  };
  symbols.call_messages_from_main_thread = [](JNIEnv *, jclass) {
    if (std::this_thread::get_id() == main_tid) {
      main_thread_pumped.store(true, std::memory_order_release);
    }
  };

  RobloxAppShutdownOptions options;
  options.acquire_worker_env = [](void *ctx) -> JNIEnv * {
    return static_cast<JNIEnv *>(ctx);
  };
  options.acquire_worker_env_context = &jni_.env;
  options.host_pump = [](void *) {
    if (std::this_thread::get_id() == main_tid) {
      host_pump_calls.fetch_add(1, std::memory_order_relaxed);
    }
  };
  options.step_timeout_ms = 5000;

  RobloxAppLifecycle lifecycle(symbols);
  const RobloxAppShutdownResult result =
      lifecycle.Shutdown(&jni_.env, clazz_, options);
  EXPECT_TRUE(result.ok());
  EXPECT_NE(pause_tid, main_tid);
  EXPECT_EQ(background_tid, main_tid);
  EXPECT_NE(destroy_tid, main_tid);
  EXPECT_TRUE(main_thread_pumped.load(std::memory_order_acquire));
  EXPECT_GT(host_pump_calls.load(std::memory_order_relaxed), 0);
}

} // namespace
} // namespace runtime
} // namespace mocktail
