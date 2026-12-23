// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#ifndef NULLNIUM_DOWNLOAD_SUPPORT_H_
#define NULLNIUM_DOWNLOAD_SUPPORT_H_

#include <cstdint>
#include <memory>
#include <string>
#include "base/containers/span.h"
#include "base/time/time.h"

namespace nullnium {
struct DownloadOptions {
  bool configured = false;
  bool discard = false;
  bool cancelled = false;
  bool retry_from_start = true;
  int retries = 5;
  int backoff_seconds = 2;
  int maximum_backoff_seconds = 60;
  int idle_timeout_seconds = 120;
  std::string error_file = "keep";
  std::string algorithms = "SHA-256";
};
struct DownloadResult {
  bool discarded = false;
  std::string hashes;
};
void SetDownloadOptions(const std::string& key, DownloadOptions options);
DownloadOptions GetDownloadOptions(const std::string& key);
void SetDownloadResult(const std::string& key, DownloadResult result);
DownloadResult GetDownloadResult(const std::string& key);
bool IsDiscardedDownload(const std::string& key);
base::TimeDelta RetryDelay(const std::string& key, int attempt);
class MultiHash {
 public:
  explicit MultiHash(const std::string& algorithms);
  ~MultiHash();
  MultiHash(const MultiHash&) = delete;
  MultiHash& operator=(const MultiHash&) = delete;
  bool valid() const { return state_ != nullptr; }
  void Update(base::span<const uint8_t> data);
  std::string Finish();
 private:
  struct StateDeleter {
    void operator()(void* state) const noexcept;
  };
  std::unique_ptr<void, StateDeleter> state_;
};
}  // namespace nullnium
#endif
