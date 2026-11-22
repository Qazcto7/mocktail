#include "jni_references.h"

#include <atomic>
#include <cstdlib>

namespace jnivm {
// Encoded handles are also read by the guest ABI boundary.
void* my_segment[100000] = {};
int g_jni_ref_index = 1;
}  // namespace jnivm

namespace jnivm::internal {

enum class SegmentType : uint8_t {
  kEmpty = 0,
  kObject = 1,
  kClass = 2,
  kSingleton = 3,
};

// Class handles are interned by binary name. Real JNI resolves the same class
// to the same runtime class object, and class handles are never released, so
// every FindClass/GetObjectClass used to consume a fresh permanent segment
// slot and exhaust the table during long sessions.
void ReleaseLocalJniFrameStorage(std::vector<std::vector<jobject>>* frames);

struct LocalJniFramesOwner {
  std::vector<std::vector<jobject>> frames;
  ~LocalJniFramesOwner() { ReleaseLocalJniFrameStorage(&frames); }
};

thread_local LocalJniFramesOwner g_local_frames;
std::recursive_mutex g_jni_state_mutex;
constexpr uint32_t kJniSegmentCapacity = 100000;
constexpr uint32_t kJniHandleShift = 16;
std::unique_ptr<Object> g_segment_objects[kJniSegmentCapacity];
std::atomic<uint32_t> g_segment_ref_counts[kJniSegmentCapacity] = {};
std::shared_ptr<void> g_segment_owners[kJniSegmentCapacity];
std::unordered_set<jclass> g_known_classes;
std::unordered_map<std::string, jclass> g_class_handle_cache;
std::unordered_map<std::string, jobject> g_singleton_objects;
std::unordered_set<jobject> g_singleton_object_handles;
std::unordered_map<jobject, jlong> g_direct_buffer_capacities;
static std::atomic<bool> g_has_direct_buffers{false};
std::unordered_map<std::string, std::shared_ptr<Class>> g_fallback_classes;
std::unordered_map<jarray, std::unique_ptr<PseudoArray>> g_array_storage;
static std::atomic<uint8_t> g_segment_types[kJniSegmentCapacity] = {};
std::vector<int> g_free_slots;

static std::atomic<bool> g_shutting_down_jnivm{false};

struct JniVmShutdownHook {
  JniVmShutdownHook() {
    std::atexit([]() {
      g_shutting_down_jnivm.store(true, std::memory_order_release);
    });
  }
  ~JniVmShutdownHook() {
    g_shutting_down_jnivm.store(true, std::memory_order_release);
  }
};
static JniVmShutdownHook g_shutdown_hook;

bool TraceEnabled() {
  static const bool enabled = std::getenv("MOCKTAIL_JNI_TRACE") != nullptr;
  return enabled;
}

jobject JniHandleFromIndex(uint32_t index) {
  return reinterpret_cast<jobject>(static_cast<uintptr_t>(index)
                                   << kJniHandleShift);
}

uint32_t JniIndexFromHandle(jobject obj) {
  return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(obj) >>
                               kJniHandleShift);
}

void EnsureLocalFrame() {
  if (g_local_frames.frames.empty()) {
    g_local_frames.frames.emplace_back();
  }
}

void RegisterLocalRef(jobject obj) {
  if (obj == nullptr) {
    return;
  }
  EnsureLocalFrame();
  g_local_frames.frames.back().push_back(obj);
}

void UnregisterLocalRef(jobject obj) {
  if (obj == nullptr || g_local_frames.frames.empty()) {
    return;
  }
  auto& top = g_local_frames.frames.back();
  if (!top.empty() && top.back() == obj) {
    top.pop_back();
    return;
  }
  for (auto frame = g_local_frames.frames.rbegin();
       frame != g_local_frames.frames.rend(); ++frame) {
    for (auto it = frame->rbegin(); it != frame->rend(); ++it) {
      if (*it == obj) {
        frame->erase(std::next(it).base());
        return;
      }
    }
  }
}

void RetainJniReference(jobject obj) {
  if (obj == nullptr) {
    return;
  }
  // Lock-free fast path for segment handles (classes/singletons are immortal;
  // live objects use atomic strong-refcount CAS without taking g_jni_state_mutex).
  if (IsSegmentHandle(obj)) {
    const uint32_t index = JniIndexFromHandle(obj);
    if (index > 0 && index < kJniSegmentCapacity) {
      const uint8_t type =
          g_segment_types[index].load(std::memory_order_acquire);
      if (type == static_cast<uint8_t>(SegmentType::kClass) ||
          type == static_cast<uint8_t>(SegmentType::kSingleton)) {
        return;
      }
      if (type == static_cast<uint8_t>(SegmentType::kObject)) {
        uint32_t cur =
            g_segment_ref_counts[index].load(std::memory_order_relaxed);
        while (cur >= 1) {
          if (g_segment_ref_counts[index].compare_exchange_weak(
                  cur, cur + 1, std::memory_order_relaxed,
                  std::memory_order_relaxed)) {
            return;
          }
        }
        return;
      }
    }
  }
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto arr_it = g_array_storage.find(reinterpret_cast<jarray>(obj));
  if (arr_it != g_array_storage.end() && arr_it->second != nullptr) {
    ++arr_it->second->ref_count;
  }
}

int AllocateSegmentSlot(void* value, std::shared_ptr<void> owner = nullptr,
                        SegmentType type = SegmentType::kObject,
                        std::unique_ptr<Object> owned_object = nullptr) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  int index = 0;
  if (!g_free_slots.empty()) {
    index = g_free_slots.back();
    g_free_slots.pop_back();
  } else if (g_jni_ref_index > 0 &&
             static_cast<uint32_t>(g_jni_ref_index) < kJniSegmentCapacity) {
    index = g_jni_ref_index++;
  } else {
    return 0;
  }
  my_segment[index] = value;
  g_segment_owners[index] = std::move(owner);
  g_segment_objects[index] = std::move(owned_object);
  g_segment_ref_counts[index].store(
      type == SegmentType::kObject ? 1u : 0u, std::memory_order_relaxed);
  g_segment_types[index].store(static_cast<uint8_t>(type),
                               std::memory_order_release);
  return index;
}

std::shared_ptr<Class> FallbackClassForName(const std::string& class_name) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto it = g_fallback_classes.find(class_name);
  if (it != g_fallback_classes.end()) {
    return it->second;
  }
  auto cls = std::make_shared<Class>(class_name);
  g_fallback_classes[class_name] = cls;
  return cls;
}

std::shared_ptr<Class> ClassFromJClass(jclass clazz) {
  if (!clazz) {
    return nullptr;
  }
  const uint32_t index = JniIndexFromHandle(reinterpret_cast<jobject>(clazz));
  if (index > 0 && index < kJniSegmentCapacity &&
      g_segment_types[index].load(std::memory_order_acquire) ==
          static_cast<uint8_t>(SegmentType::kClass)) {
    // Class handles are immortal once published with release semantics, so
    // copying g_segment_owners[index] is lock-free and race-free.
    if (g_segment_owners[index]) {
      return std::static_pointer_cast<Class>(g_segment_owners[index]);
    }
  }
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  Class* cls = nullptr;
  if (index > 0 && index < kJniSegmentCapacity) {
    cls = reinterpret_cast<Class*>(my_segment[index]);
    if (g_segment_owners[index]) {
      return std::static_pointer_cast<Class>(g_segment_owners[index]);
    }
  } else {
    cls = reinterpret_cast<Class*>(clazz);
  }
  if (!cls) {
    return nullptr;
  }
  return FallbackClassForName(cls->GetName());
}

jclass StoreClass(std::shared_ptr<Class> cls) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  if (!cls) {
    return nullptr;
  }
  const std::string& name = cls->GetName();
  if (const auto cached = g_class_handle_cache.find(name);
      cached != g_class_handle_cache.end()) {
    return cached->second;
  }
  Class* raw_ptr = cls.get();
  int index = AllocateSegmentSlot(raw_ptr, cls, SegmentType::kClass);
  if (index <= 0) {
    return nullptr;
  }
  jclass handle = reinterpret_cast<jclass>(
      JniHandleFromIndex(static_cast<uint32_t>(index)));
  g_known_classes.insert(handle);
  g_class_handle_cache.emplace(name, handle);
  return handle;
}

jobject StoreObject(std::unique_ptr<Object> object) {
  Object* raw_ptr = object.get();
  int index = AllocateSegmentSlot(raw_ptr, nullptr, SegmentType::kObject,
                                  std::move(object));
  if (index <= 0) {
    return nullptr;
  }
  jobject handle = JniHandleFromIndex(static_cast<uint32_t>(index));
  RegisterLocalRef(handle);
  return handle;
}

void ReleaseLocalJniFrameStorage(std::vector<std::vector<jobject>>* frames) {
  if (frames == nullptr || frames->empty()) {
    return;
  }
  std::vector<std::vector<jobject>> drained;
  drained.swap(*frames);
  if (g_shutting_down_jnivm.load(std::memory_order_acquire)) {
    return;
  }
  for (auto frame = drained.rbegin(); frame != drained.rend(); ++frame) {
    for (jobject obj : *frame) {
      ReleaseJniReference(obj);
    }
  }
}

void ReleaseAllLocalJniFrames() {
  ReleaseLocalJniFrameStorage(&g_local_frames.frames);
}

void RegisterDirectBufferCapacity(jobject buffer, jlong capacity) {
  if (buffer == nullptr || capacity < 0 ||
      g_shutting_down_jnivm.load(std::memory_order_acquire)) {
    return;
  }
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  g_direct_buffer_capacities[buffer] = capacity;
  g_has_direct_buffers.store(true, std::memory_order_release);
}

jlong DirectBufferCapacityValue(jobject buffer) {
  if (buffer == nullptr ||
      !g_has_direct_buffers.load(std::memory_order_acquire) ||
      g_shutting_down_jnivm.load(std::memory_order_acquire)) {
    return -1;
  }
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  const auto found = g_direct_buffer_capacities.find(buffer);
  return found != g_direct_buffer_capacities.end() ? found->second : -1;
}

void ReleaseJniReference(jobject obj) {
  if (obj == nullptr || g_shutting_down_jnivm.load(std::memory_order_acquire)) {
    return;
  }

  const bool is_segment = IsSegmentHandle(obj);
  const uint32_t seg_index = is_segment ? JniIndexFromHandle(obj) : 0;
  if (is_segment && seg_index > 0 && seg_index < kJniSegmentCapacity) {
    const uint8_t type =
        g_segment_types[seg_index].load(std::memory_order_acquire);
    if (type == static_cast<uint8_t>(SegmentType::kClass) ||
        type == static_cast<uint8_t>(SegmentType::kSingleton)) {
      return;
    }
    if (type == static_cast<uint8_t>(SegmentType::kObject)) {
      uint32_t cur =
          g_segment_ref_counts[seg_index].load(std::memory_order_relaxed);
      while (cur > 1) {
        if (g_segment_ref_counts[seg_index].compare_exchange_weak(
                cur, cur - 1, std::memory_order_acq_rel,
                std::memory_order_relaxed)) {
          return;
        }
      }
    }
  }

  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  if (g_shutting_down_jnivm.load(std::memory_order_acquire)) {
    return;
  }

  if (is_segment && seg_index > 0 && seg_index < kJniSegmentCapacity) {
    const uint8_t type =
        g_segment_types[seg_index].load(std::memory_order_acquire);
    if (type == static_cast<uint8_t>(SegmentType::kClass) ||
        type == static_cast<uint8_t>(SegmentType::kSingleton)) {
      return;
    }
    uint32_t cur =
        g_segment_ref_counts[seg_index].load(std::memory_order_acquire);
    while (cur > 0) {
      if (g_segment_ref_counts[seg_index].compare_exchange_weak(
              cur, cur - 1, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        if (cur > 1) {
          return;
        }
        break;
      }
    }
  } else {
    auto arr_it = g_array_storage.find(reinterpret_cast<jarray>(obj));
    if (arr_it != g_array_storage.end()) {
      if (arr_it->second != nullptr && arr_it->second->ref_count > 1) {
        --arr_it->second->ref_count;
        return;
      }
      std::unique_ptr<PseudoArray> dying_array = std::move(arr_it->second);
      g_array_storage.erase(arr_it);
      return;
    }
  }

  if (g_known_classes.find(reinterpret_cast<jclass>(obj)) !=
      g_known_classes.end()) {
    return;
  }
  if (g_singleton_object_handles.find(obj) != g_singleton_object_handles.end()) {
    return;
  }
  if (g_has_direct_buffers.load(std::memory_order_relaxed)) {
    g_direct_buffer_capacities.erase(obj);
  }
  std::unique_ptr<Object> dying_object;
  if (is_segment && seg_index > 0 && seg_index < kJniSegmentCapacity &&
      g_segment_objects[seg_index] != nullptr) {
    dying_object = std::move(g_segment_objects[seg_index]);
    if (g_segment_types[seg_index].load(std::memory_order_acquire) !=
        static_cast<uint8_t>(SegmentType::kEmpty)) {
      g_segment_types[seg_index].store(static_cast<uint8_t>(SegmentType::kEmpty),
                                       std::memory_order_release);
      my_segment[seg_index] = nullptr;
      g_segment_owners[seg_index].reset();
      g_free_slots.push_back(static_cast<int>(seg_index));
    }
  }
}

PseudoJavaObject* PseudoObjectFromRef(jobject obj) {
  if (__builtin_expect(obj == nullptr, 0)) {
    return nullptr;
  }
  const uint32_t index = JniIndexFromHandle(obj);
  if (__builtin_expect(index > 0 && index < kJniSegmentCapacity, 1)) {
    const uint8_t type = g_segment_types[index].load(std::memory_order_acquire);
    if (__builtin_expect(
            type == static_cast<uint8_t>(SegmentType::kObject) ||
                type == static_cast<uint8_t>(SegmentType::kSingleton),
            1)) {
      void* raw_ptr = my_segment[index];
      if (__builtin_expect(raw_ptr != nullptr, 1)) {
        return static_cast<PseudoJavaObject*>(
            reinterpret_cast<Object*>(raw_ptr));
      }
    }
  }
  return nullptr;
}

bool IsSegmentHandle(jobject obj) {
  const uintptr_t value = reinterpret_cast<uintptr_t>(obj);
  return value != 0 && (value & 0xffff) == 0 &&
         (value >> 16) < kJniSegmentCapacity;
}

jobject MakeObjectForClass(const std::string& class_name) {
  auto cls = FallbackClassForName(class_name);
  return StoreObject(std::make_unique<PseudoJavaObject>(std::move(cls)));
}

jobject MakeObject(jclass clazz) {
  auto cls = ClassFromJClass(clazz);
  if (!cls) {
    cls = FallbackClassForName("java/lang/Object");
  }
  return StoreObject(std::make_unique<PseudoJavaObject>(std::move(cls)));
}

jobject SingletonObject(const std::string& class_name) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto it = g_singleton_objects.find(class_name);
  if (it != g_singleton_objects.end()) {
    return it->second;
  }
  jobject object = MakeObjectForClass(class_name);
  if (IsSegmentHandle(object)) {
    const uint32_t idx = JniIndexFromHandle(object);
    if (idx > 0 && idx < kJniSegmentCapacity) {
      g_segment_types[idx].store(static_cast<uint8_t>(SegmentType::kSingleton),
                                 std::memory_order_release);
    }
  }
  g_singleton_objects[class_name] = object;
  g_singleton_object_handles.insert(object);
  return object;
}

std::string_view ObjectClassName(jobject obj) {
  PseudoJavaObject* pseudo_object = PseudoObjectFromRef(obj);
  if (!pseudo_object || !pseudo_object->GetClass()) {
    return {};
  }
  return pseudo_object->GetClass()->GetName();
}

PseudoArray* ArrayFromRef(jarray array) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto it = g_array_storage.find(array);
  return it == g_array_storage.end() ? nullptr : it->second.get();
}

jbyteArray MakeByteArray(jsize len) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto array = std::make_unique<PseudoArray>();
  if (len > 0) {
    array->bytes.resize(static_cast<std::size_t>(len));
  }
  jbyteArray ref = reinterpret_cast<jbyteArray>(array.get());
  g_array_storage[ref] = std::move(array);
  RegisterLocalRef(reinterpret_cast<jobject>(ref));
  return ref;
}

jfloatArray MakeFloatArray(jsize len) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto array = std::make_unique<PseudoArray>();
  if (len > 0) {
    array->floats.resize(static_cast<std::size_t>(len));
  }
  jfloatArray ref = reinterpret_cast<jfloatArray>(array.get());
  g_array_storage[ref] = std::move(array);
  RegisterLocalRef(reinterpret_cast<jobject>(ref));
  return ref;
}

jobjectArray MakeObjectArray(jsize len, jobject init) {
  std::lock_guard<std::recursive_mutex> lock(g_jni_state_mutex);
  auto array = std::make_unique<PseudoArray>();
  if (len > 0) {
    array->objects.resize(static_cast<std::size_t>(len), init);
    for (jsize index = 0; index < len; ++index) RetainJniReference(init);
  }
  jobjectArray ref = reinterpret_cast<jobjectArray>(array.get());
  g_array_storage[ref] = std::move(array);
  RegisterLocalRef(reinterpret_cast<jobject>(ref));
  return ref;
}

PseudoJavaObject::~PseudoJavaObject() {
  if (fields_ != nullptr) {
    for (const auto& entry : fields_->entries) {
      if (entry.kind == PseudoFieldEntry::Kind::kObject &&
          entry.value.object_val != nullptr) {
        ReleaseJniReference(entry.value.object_val);
      }
    }
  }
}

PseudoArray::~PseudoArray() {
  for (jobject value : objects) ReleaseJniReference(value);
}

jobject NewLocalJniReference(jobject obj) {
  if (obj != nullptr) {
    RetainJniReference(obj);
    RegisterLocalRef(obj);
  }
  return obj;
}

void DeleteLocalJniReference(jobject obj) {
  UnregisterLocalRef(obj);
  ReleaseJniReference(obj);
}

void PushLocalJniFrame() {
  EnsureLocalFrame();
  g_local_frames.frames.emplace_back();
}

jobject PopLocalJniFrame(jobject result) {
  EnsureLocalFrame();
  RetainJniReference(result);
  std::vector<jobject> frame = std::move(g_local_frames.frames.back());
  if (g_local_frames.frames.size() > 1)
    g_local_frames.frames.pop_back();
  else
    g_local_frames.frames.back().clear();
  for (jobject obj : frame) ReleaseJniReference(obj);
  RegisterLocalRef(result);
  return result;
}

}  // namespace jnivm::internal
