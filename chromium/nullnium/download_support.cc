// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "nullnium/download_support.h"
#include <algorithm>
#include <array>
#include <map>
#include <utility>
#include "base/no_destructor.h"
#include "base/base_paths.h"
#include "base/native_library.h"
#include "base/path_service.h"
#include "base/scoped_native_library.h"
#include "base/strings/string_view_util.h"
#include "base/synchronization/lock.h"
#include "build/build_config.h"

extern "C" {
void* nullnium_hash_create(const uint8_t*, size_t);
void nullnium_hash_update(void*, const uint8_t*, size_t);
size_t nullnium_hash_finish(void*, uint8_t*, size_t);
void nullnium_hash_destroy(void*);
}
namespace nullnium {
namespace {
struct Registry {
  base::Lock lock;
  std::map<std::string, DownloadOptions> options;
  std::map<std::string, DownloadResult> results;
};
Registry& GetRegistry() {
  static base::NoDestructor<Registry> registry;
  return *registry;
}
struct HashLibrary {
  base::ScopedNativeLibrary library;
  decltype(&nullnium_hash_create) create = nullptr;
  decltype(&nullnium_hash_update) update = nullptr;
  decltype(&nullnium_hash_finish) finish = nullptr;
  decltype(&nullnium_hash_destroy) destroy = nullptr;
  HashLibrary() {
    base::FilePath directory;
    if (!base::PathService::Get(base::DIR_EXE, &directory)) return;
#if BUILDFLAG(IS_WIN)
    auto path = directory.AppendASCII("nullnium_hashes.dll");
#else
    auto path = directory.AppendASCII("libnullnium_hashes.so");
#endif
    base::NativeLibraryLoadError error;
    library = base::ScopedNativeLibrary(base::LoadNativeLibrary(path, &error));
    if (!library.is_valid()) return;
    create = reinterpret_cast<decltype(create)>(library.GetFunctionPointer("nullnium_hash_create"));
    update = reinterpret_cast<decltype(update)>(library.GetFunctionPointer("nullnium_hash_update"));
    finish = reinterpret_cast<decltype(finish)>(library.GetFunctionPointer("nullnium_hash_finish"));
    destroy = reinterpret_cast<decltype(destroy)>(library.GetFunctionPointer("nullnium_hash_destroy"));
    if (!create || !update || !finish || !destroy) create = nullptr;
  }
};
HashLibrary& GetLibrary() { static base::NoDestructor<HashLibrary> library; return *library; }
}
void SetDownloadOptions(const std::string& key, DownloadOptions options) {
  auto& registry = GetRegistry();
  base::AutoLock lock(registry.lock);
  registry.options[key] = std::move(options);
}
DownloadOptions GetDownloadOptions(const std::string& key) {
  auto& registry = GetRegistry();
  base::AutoLock lock(registry.lock);
  auto found = registry.options.find(key);
  return found == registry.options.end() ? DownloadOptions() : found->second;
}
void SetDownloadResult(const std::string& key, DownloadResult result) {
  auto& registry = GetRegistry();
  base::AutoLock lock(registry.lock);
  registry.results[key] = std::move(result);
}
DownloadResult GetDownloadResult(const std::string& key) {
  auto& registry = GetRegistry();
  base::AutoLock lock(registry.lock);
  auto found = registry.results.find(key);
  return found == registry.results.end() ? DownloadResult() : found->second;
}
bool IsDiscardedDownload(const std::string& key) {
  auto& registry = GetRegistry();
  base::AutoLock lock(registry.lock);
  auto options = registry.options.find(key);
  auto result = registry.results.find(key);
  return (options != registry.options.end() && options->second.discard) ||
      (result != registry.results.end() && result->second.discarded);
}
base::TimeDelta RetryDelay(const std::string& key, int attempt) {
  auto options = GetDownloadOptions(key);
  int64_t seconds = std::clamp(options.backoff_seconds, 1, 3600);
  seconds *= int64_t{1} << std::clamp(attempt - 1, 0, 20);
  return base::Seconds(std::min<int64_t>(seconds, options.maximum_backoff_seconds));
}
MultiHash::MultiHash(const std::string& algorithms)
    : state_(GetLibrary().create ? GetLibrary().create(reinterpret_cast<const uint8_t*>(algorithms.data()), algorithms.size()) : nullptr) {}
MultiHash::~MultiHash() = default;
void MultiHash::StateDeleter::operator()(void* state) const noexcept {
  GetLibrary().destroy(state);
}
void MultiHash::Update(base::span<const uint8_t> data) {
  if (state_ && !data.empty()) GetLibrary().update(state_.get(), data.data(), data.size());
}
std::string MultiHash::Finish() {
  std::array<uint8_t, 8192> buffer;
  // The Rust finish function consumes its Box even if the output is too small.
  // Transfer ownership before entering the FFI so destruction cannot free it twice.
  size_t length = state_ ? GetLibrary().finish(state_.release(), buffer.data(), buffer.size()) : 0;
  if (length > buffer.size()) return {};
  return std::string(base::as_string_view(base::span(buffer).first(length)));
}
}  // namespace nullnium
