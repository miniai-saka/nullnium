// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "nullnium/download_support.h"
#include <string_view>
#include "base/files/file_util.h"
#include "base/files/scoped_temp_dir.h"
#include "base/functional/callback_helpers.h"
#include "base/test/bind.h"
#include "base/test/task_environment.h"
#include "components/download/public/common/base_file.h"
#include "components/download/public/common/download_item_impl.h"
#include "components/download/public/common/download_item_impl_delegate.h"
#include "components/download/public/common/download_utils.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "url/gurl.h"

namespace nullnium {
TEST(NullniumHash, FinalizationConsumesStateExactlyOnce) {
  MultiHash hashes("SHA-256");
  ASSERT_TRUE(hashes.valid());
  hashes.Update(base::as_byte_span(std::string_view("abc")));
  const auto result = hashes.Finish();
  EXPECT_FALSE(hashes.valid());
  EXPECT_NE(std::string::npos, result.find(
      "SHA-256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  hashes.Update(base::as_byte_span(std::string_view("ignored")));
  EXPECT_TRUE(hashes.Finish().empty());
}

TEST(NullniumHash, InvalidConfigurationOwnsNoState) {
  MultiHash hashes("UNKNOWN");
  EXPECT_FALSE(hashes.valid());
  EXPECT_TRUE(hashes.Finish().empty());
}

TEST(NullniumDownload, CancelAndHistoryDeletePreserveExistingFiles) {
  base::test::TaskEnvironment environment;
  base::ScopedTempDir directory;
  ASSERT_TRUE(directory.CreateUniqueTempDir());
  auto target = directory.GetPath().AppendASCII("existing.bin");
  ASSERT_TRUE(base::WriteFile(target, "keep me"));
  download::DownloadItemImplDelegate delegate;
  {
    download::DownloadItemImpl item(&delegate, 27, target, target.BaseName(),
        GURL("https://example.test/file"), "application/octet-stream", base::DoNothing());
    DownloadOptions options; options.configured = true; options.discard = true;
    SetDownloadOptions(item.GetGuid(), options);
    item.Cancel(true);
    environment.RunUntilIdle();
    EXPECT_TRUE(base::PathExists(target));
  }
  {
    download::DownloadItemImpl item(&delegate, 28, target, target.BaseName(),
        GURL("https://example.test/file"), "application/octet-stream", base::DoNothing());
    SetDownloadResult(item.GetGuid(), {true, ""});
    item.SetStateForTesting(download::DownloadItem::COMPLETE);
    bool deleted = false;
    item.DeleteFile(base::BindLambdaForTesting([&](bool success) { deleted = success; }));
    environment.RunUntilIdle();
    EXPECT_TRUE(deleted);
    bool copied = true;
    item.CopyDownload(base::BindLambdaForTesting([&](const base::FilePath& path) { copied = !path.empty(); }));
    EXPECT_FALSE(copied);
    bool renamed = true;
    item.Rename(base::FilePath(FILE_PATH_LITERAL("renamed.bin")), base::BindLambdaForTesting(
        [&](download::DownloadItem::DownloadRenameResult result) { renamed = result == download::DownloadItem::SUCCESS; }));
    environment.RunUntilIdle();
    EXPECT_FALSE(renamed);
    EXPECT_FALSE(base::PathExists(directory.GetPath().AppendASCII("renamed.bin")));
    std::string contents;
    ASSERT_TRUE(base::ReadFileToString(target, &contents));
    EXPECT_EQ("keep me", contents);
  }
}
TEST(NullniumDownload, NetworkRetryKeepsPauseAndSecurityRestrictions) {
  const GURL url("https://example.test/file");
  using download::GetDownloadResumeMode;
  using download::ResumeMode;
  EXPECT_EQ(ResumeMode::USER_CONTINUE, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_NETWORK_FAILED, false, false));
  EXPECT_EQ(ResumeMode::IMMEDIATE_CONTINUE, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_NETWORK_FAILED, false, false, true));
  EXPECT_EQ(ResumeMode::USER_CONTINUE, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_NETWORK_FAILED, false, true, true));
  EXPECT_EQ(ResumeMode::IMMEDIATE_RESTART, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_SERVER_NO_RANGE, false, false, true));
  EXPECT_EQ(ResumeMode::INVALID, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_SERVER_UNAUTHORIZED, false, false, true));
  EXPECT_EQ(ResumeMode::INVALID, GetDownloadResumeMode(url,
      download::DOWNLOAD_INTERRUPT_REASON_USER_CANCELED, false, false, true));
}
TEST(NullniumDownload, DiscardCreatesNoFileAndPreservesExistingTargets) {
  base::test::TaskEnvironment environment;
  base::ScopedTempDir directory;
  ASSERT_TRUE(directory.CreateUniqueTempDir());
  auto target = directory.GetPath().AppendASCII("existing.bin");
  ASSERT_TRUE(base::WriteFile(target, "keep me"));
  DownloadOptions options;
  options.configured = true; options.discard = true;
  SetDownloadOptions("discard-guid", options);
  download::BaseFile file(7, "discard-guid");
  int64_t wasted = 0;
  ASSERT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE,
      file.Initialize({}, directory.GetPath(), base::File(), 0, "", std::nullopt, false, &wasted));
  EXPECT_FALSE(base::PathExists(file.full_path()));
  EXPECT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE, file.AppendDataToFile(base::as_byte_span("abc")));
  EXPECT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE, file.Rename(target));
  file.Finish();
  file.Cancel();
  std::string contents;
  ASSERT_TRUE(base::ReadFileToString(target, &contents));
  EXPECT_EQ("keep me", contents);
  EXPECT_TRUE(GetDownloadResult("discard-guid").discarded);
}

TEST(NullniumDownload, IdenticalNumericIdsDoNotSharePolicy) {
  DownloadOptions discarded; discarded.configured = true; discarded.discard = true;
  DownloadOptions saved; saved.configured = true; saved.discard = false;
  SetDownloadOptions("profile-a-guid", discarded);
  download::BaseFile first(17, "profile-a-guid");
  SetDownloadOptions("profile-b-guid", saved);
  download::BaseFile second(17, "profile-b-guid");
  EXPECT_TRUE(first.nullnium_options().discard);
  EXPECT_FALSE(second.nullnium_options().discard);
  EXPECT_TRUE(GetDownloadOptions("profile-a-guid").discard);
}

TEST(NullniumDownload, HashesMatchTheSavedByteStream) {
  base::test::TaskEnvironment environment;
  base::ScopedTempDir directory;
  ASSERT_TRUE(directory.CreateUniqueTempDir());
  DownloadOptions options;
  options.configured = true; options.algorithms = "SHA-256,MD5,CRC32";
  SetDownloadOptions("hash-guid", options);
  download::BaseFile file(19, "hash-guid");
  int64_t wasted = 0;
  ASSERT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE,
      file.Initialize({}, directory.GetPath(), base::File(), 0, "", std::nullopt, false, &wasted));
  ASSERT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE, file.AppendDataToFile(base::as_byte_span(std::string_view("a"))));
  ASSERT_EQ(download::DOWNLOAD_INTERRUPT_REASON_NONE, file.AppendDataToFile(base::as_byte_span(std::string_view("bc"))));
  file.Finish();
  std::string contents;
  ASSERT_TRUE(base::ReadFileToString(file.full_path(), &contents));
  EXPECT_EQ("abc", contents);
  auto result = GetDownloadResult("hash-guid");
  EXPECT_NE(std::string::npos, result.hashes.find("SHA-256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  EXPECT_NE(std::string::npos, result.hashes.find("MD5: 900150983cd24fb0d6963f7d28e17f72"));
  EXPECT_NE(std::string::npos, result.hashes.find("CRC32: 352441c2"));
}
}
