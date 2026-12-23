// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "chrome/browser/nullnium/service.h"
#include <algorithm>
#include <array>
#include <utility>
#include "base/base64.h"
#include "base/functional/bind.h"
#include "base/strings/string_util.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/nullnium/runtime_broker.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/simple_message_box.h"
#include "components/download/public/common/download_item.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "components/os_crypt/async/common/encryptor.h"
#include "components/prefs/pref_registry_simple.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "content/public/browser/download_item_utils.h"
#include "content/public/browser/web_contents.h"
#include "nullnium/download_support.h"

namespace nullnium {
namespace {
constexpr char kServiceKey[] = "nullnium-service";
base::DictValue DefaultDownloads() {
  base::DictValue value;
  value.Set("discard", false);
  value.Set("algorithms", base::ListValue().Append("SHA-256"));
  value.Set("retries", 5);
  value.Set("backoffSeconds", 2);
  value.Set("maximumBackoffSeconds", 60);
  value.Set("idleTimeoutSeconds", 120);
  value.Set("retryFromStart", true);
  value.Set("errorFile", "keep");
  return value;
}
base::DictValue* FindProfile(base::DictValue& config, const std::string& id) {
  auto* profiles = config.FindList("profiles");
  if (!profiles) return nullptr;
  for (auto& item : *profiles) if (item.is_dict() && item.GetDict().FindString("id") && *item.GetDict().FindString("id") == id) return &item.GetDict();
  return nullptr;
}
bool IntegerIn(const base::DictValue& value, const char* name, int minimum, int maximum) {
  auto number = value.FindInt(name);
  return number && *number >= minimum && *number <= maximum;
}
bool IsPrivateDownload(download::DownloadItem* item) {
  auto* context = content::DownloadItemUtils::GetBrowserContext(item);
  return context && context->IsOffTheRecord();
}
DownloadOptions ReadDownloadOptions(const base::DictValue& value) {
  DownloadOptions options;
  options.configured = true;
  options.discard = value.FindBool("discard").value_or(false);
  options.retries = std::clamp(value.FindInt("retries").value_or(5), 0, 100);
  options.backoff_seconds = std::clamp(value.FindInt("backoffSeconds").value_or(2), 1, 3600);
  options.maximum_backoff_seconds = std::clamp(value.FindInt("maximumBackoffSeconds").value_or(60), 1, 86400);
  options.idle_timeout_seconds = std::clamp(value.FindInt("idleTimeoutSeconds").value_or(120), 5, 86400);
  options.retry_from_start = value.FindBool("retryFromStart").value_or(true);
  if (const auto* policy = value.FindString("errorFile")) options.error_file = *policy;
  options.algorithms.clear();
  if (const auto* algorithms = value.FindList("algorithms")) for (const auto& algorithm : *algorithms) {
    if (!algorithm.is_string()) continue;
    if (!options.algorithms.empty()) options.algorithms += ',';
    options.algorithms += algorithm.GetString();
  }
  return options;
}
bool ValidateProfile(const base::DictValue& value) {
  for (const char* key : {"id", "name", "protocol", "server", "endpointAddress", "identity", "serverIdentity", "userName", "includedNetworks", "cipher", "integrity"}) {
    const auto* text = value.FindString(key);
    if (!text || text->size() > 1024 || text->find_first_of("\r\n\0", 0, 3) != std::string::npos) return false;
  }
  for (const char* key : {"autoReconnect", "killSwitch", "alwaysOn", "startup", "defaultRoute"}) if (!value.FindBool(key)) return false;
  return !value.FindString("id")->empty() && value.FindString("id")->size() <= 64 &&
      !value.FindString("name")->empty() && value.FindString("name")->size() <= 160 &&
      (*value.FindString("protocol") == "ikev2" || *value.FindString("protocol") == "l2tp") &&
      IntegerIn(value, "identityKind", 1, 11) && IntegerIn(value, "dhGroup", 2, 20) &&
      IntegerIn(value, "mtu", 576, 1400) && IntegerIn(value, "dpdSeconds", 5, 600) &&
      IntegerIn(value, "childRekeySeconds", 60, 86400) && IntegerIn(value, "ikeRekeySeconds", 300, 604800) &&
      (!value.FindBool("alwaysOn").value_or(false) || value.FindBool("killSwitch").value_or(false));
}
}
void Service::RegisterPrefs(PrefRegistrySimple* registry) {
  registry->RegisterDictionaryPref(kSettings);
  registry->RegisterDictionaryPref(kHashes);
}
Service::Service(Profile* profile) : profile_(profile) {}
Service::~Service() = default;
Service& Service::Get(Profile* profile) {
  profile = profile->GetOriginalProfile();
  auto* found = static_cast<Service*>(profile->GetUserData(kServiceKey));
  if (found) return *found;
  auto created = std::make_unique<Service>(profile);
  auto* result = created.get();
  profile->SetUserData(kServiceKey, std::move(created));
  result->Start();
  return *result;
}
base::DictValue Service::Settings() const {
  auto value = profile_->GetPrefs()->GetDict(kSettings).Clone();
  if (!value.FindList("profiles")) value.Set("profiles", base::ListValue());
  if (!value.FindDict("downloads")) value.Set("downloads", DefaultDownloads());
  return value;
}
void Service::Start() {
  static bool gateway_initialized = false;
  RuntimeBroker::Get().Start();
  if (gateway_initialized) return;
  gateway_initialized = true;
  auto config = Settings();
  auto* id = config.FindString("startupProfile");
  if (id && FindProfile(config, *id)) {
    Connect(*id, base::BindOnce([](std::string) {}));
  } else {
    base::DictValue command;
    command.Set("action", "disconnect"); command.Set("block", false);
    RuntimeBroker::Get().Send(std::move(command));
  }
}
base::DictValue Service::PublicState() const {
  auto config = Settings();
  for (auto& value : *config.FindList("profiles")) {
    if (!value.is_dict()) continue;
    auto& profile = value.GetDict();
    profile.Set("hasPsk", profile.FindString("encryptedPsk") != nullptr);
    profile.Set("hasPassword", profile.FindString("encryptedPassword") != nullptr);
    for (const char* secret : {"psk", "password", "encryptedPsk", "encryptedPassword"}) profile.Remove(secret);
  }
  base::DictValue result;
  result.Set("settings", std::move(config));
  result.Set("runtime", RuntimeBroker::Get().GetState());
  return result;
}
void Service::SaveProfile(base::DictValue profile, Result callback) {
  if (!ValidateProfile(profile)) { std::move(callback).Run("入力内容を確認してください。"); return; }
  base::DictValue clean;
  for (const char* key : {"id", "name", "protocol", "server", "endpointAddress", "identity", "identityKind", "serverIdentity", "userName", "psk", "password", "cipher", "integrity", "dhGroup", "mtu", "dpdSeconds", "childRekeySeconds", "ikeRekeySeconds", "autoReconnect", "killSwitch", "alwaysOn", "startup", "defaultRoute", "includedNetworks"})
    if (const auto* value = profile.Find(key)) clean.Set(key, value->Clone());
  profile = std::move(clean);
  if (*profile.FindString("id") == RuntimeBroker::Get().ActiveProfile()) { std::move(callback).Run("接続中のプロファイルは編集できません。"); return; }
  g_browser_process->os_crypt_async()->GetInstance(base::BindOnce(
      [](base::WeakPtr<Service> self, base::DictValue profile, Result callback, scoped_refptr<os_crypt_async::Encryptor> encryptor) {
        if (!self) return;
        const std::string id = *profile.FindString("id");
        if (id == RuntimeBroker::Get().ActiveProfile()) { std::move(callback).Run("接続中のプロファイルは編集できません。"); return; }
        auto config = self->Settings();
        auto* old = FindProfile(config, id);
        for (const auto& [plain_key, encrypted_key] : {std::pair{"psk", "encryptedPsk"}, std::pair{"password", "encryptedPassword"}}) {
          const auto* plain = profile.FindString(plain_key);
          if (plain && !plain->empty()) {
            std::string encrypted;
            if (plain->size() > 1024 || !encryptor->IsEncryptionAvailable() || !encryptor->EncryptString(*plain, &encrypted)) {
              std::move(callback).Run("OS の暗号化ストレージを利用できません。"); return;
            }
            profile.Set(encrypted_key, base::Base64Encode(encrypted));
          } else if (old && old->FindString(encrypted_key)) profile.Set(encrypted_key, *old->FindString(encrypted_key));
          else profile.Remove(encrypted_key);
          profile.Remove(plain_key);
        }
        if (!profile.FindString("encryptedPsk")) { std::move(callback).Run("事前共有鍵を入力してください。"); return; }
        profile.Remove("hasPsk"); profile.Remove("hasPassword");
        bool startup = profile.FindBool("startup").value_or(false);
        bool always = profile.FindBool("alwaysOn").value_or(false);
        if (old) *old = std::move(profile); else config.FindList("profiles")->Append(std::move(profile));
        if (startup || always) config.Set("startupProfile", id);
        else if (config.FindString("startupProfile") && *config.FindString("startupProfile") == id) config.Remove("startupProfile");
        auto* startup_id = config.FindString("startupProfile");
        auto* startup_profile = startup_id ? FindProfile(config, *startup_id) : nullptr;
        bool launch = startup_profile && startup_profile->FindBool("startup").value_or(false);
        self->profile_->GetPrefs()->SetDict(kSettings, std::move(config));
        SetLaunchAtLogin(launch, self->profile_->GetPath());
        std::move(callback).Run("");
      }, weak_factory_.GetWeakPtr(), std::move(profile), std::move(callback)));
}
std::string Service::RemoveProfile(const std::string& id) {
  if (id == RuntimeBroker::Get().ActiveProfile()) return "接続中のプロファイルは削除できません。";
  auto config = Settings();
  config.FindList("profiles")->EraseIf([&](const base::Value& value) { return value.is_dict() && value.GetDict().FindString("id") && *value.GetDict().FindString("id") == id; });
  if (config.FindString("startupProfile") && *config.FindString("startupProfile") == id) { config.Remove("startupProfile"); SetLaunchAtLogin(false, profile_->GetPath()); }
  profile_->GetPrefs()->SetDict(kSettings, std::move(config));
  return "";
}
std::string Service::SaveDownloads(base::DictValue downloads) {
  auto* names = downloads.FindList("algorithms");
  constexpr auto algorithms = std::to_array<const char*>({"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "BLAKE2b-512", "BLAKE2s-256", "BLAKE3-256", "CRC16-ARC", "CRC16-CCITT-FALSE", "CRC16-MODBUS", "CRC16-X25", "CRC32", "CRC32C"});
  if (!names || names->size() > algorithms.size() || !downloads.FindBool("discard") || !downloads.FindBool("retryFromStart") ||
      !IntegerIn(downloads, "retries", 0, 100) || !IntegerIn(downloads, "backoffSeconds", 1, 3600) ||
      !IntegerIn(downloads, "maximumBackoffSeconds", 1, 86400) || !IntegerIn(downloads, "idleTimeoutSeconds", 5, 86400)) return "ダウンロード設定を確認してください。";
  for (const auto& name : *names) if (!name.is_string() || !std::ranges::any_of(algorithms, [&](const char* known) { return name.GetString() == known; })) return "未対応のハッシュです。";
  auto* policy = downloads.FindString("errorFile");
  if (!policy || (*policy != "keep" && *policy != "delete")) return "エラーファイル設定を確認してください。";
  auto config = Settings(); config.Set("downloads", std::move(downloads));
  profile_->GetPrefs()->SetDict(kSettings, std::move(config));
  return "";
}
void Service::Connect(const std::string& id, Result callback) {
  auto config = Settings();
  auto* profile = FindProfile(config, id);
  if (!profile || !ValidateProfile(*profile)) { std::move(callback).Run("プロファイルが無効です。"); return; }
  g_browser_process->os_crypt_async()->GetInstance(base::BindOnce(
      [](base::WeakPtr<Service> self, base::DictValue profile, Result callback, scoped_refptr<os_crypt_async::Encryptor> encryptor) {
        if (!self) return;
        for (const auto& [plain_key, encrypted_key] : {std::pair{"psk", "encryptedPsk"}, std::pair{"password", "encryptedPassword"}}) {
          std::string clear, encrypted;
          const auto* saved = profile.FindString(encrypted_key);
          if (saved && (!base::Base64Decode(*saved, &encrypted) || !encryptor->DecryptString(encrypted, &clear))) { std::move(callback).Run("保存した認証情報を復号できません。"); return; }
          profile.Set(plain_key, std::move(clear)); profile.Remove(encrypted_key);
        }
        base::DictValue command;
        command.Set("action", "connect"); command.Set("profile", std::move(profile));
        RuntimeBroker::Get().Send(std::move(command));
        std::move(callback).Run("");
      }, weak_factory_.GetWeakPtr(), profile->Clone(), std::move(callback)));
}
void Service::Disconnect(bool disable) {
  bool block = !disable;
  if (!disable) {
    auto config = Settings();
    auto* profile = FindProfile(config, RuntimeBroker::Get().ActiveProfile());
    block = profile && (profile->FindBool("killSwitch").value_or(false) || profile->FindBool("alwaysOn").value_or(false));
  }
  base::DictValue command;
  command.Set("action", "disconnect"); command.Set("block", block);
  RuntimeBroker::Get().Send(std::move(command));
}
void Service::PrepareDownload(download::DownloadItem* item, base::OnceCallback<void(bool)> callback) {
  auto config = Settings(); const auto& value = *config.FindDict("downloads");
  auto options = ReadDownloadOptions(value);
  SetDownloadOptions(item->GetGuid(), options);
  if (!IsPrivateDownload(item)) {
    ScopedDictPrefUpdate update(profile_->GetPrefs(), kHashes);
    base::DictValue metadata;
    metadata.Set("options", value.Clone()); metadata.Set("discarded", options.discard);
    update.Get().Set(item->GetGuid(), std::move(metadata));
  }
  if (!options.discard) { std::move(callback).Run(true); return; }
  auto* contents = content::DownloadItemUtils::GetWebContents(item);
  chrome::ShowQuestionMessageBoxAsync(contents ? contents->GetTopLevelNativeWindow() : gfx::NativeWindow(),
      u"ダウンロードを破棄しますか？", u"null モードが有効です。受信内容は保存されず、元に戻せません。選択したハッシュだけを計算します。",
      base::BindOnce([](base::OnceCallback<void(bool)> callback, chrome::MessageBoxResult result) { std::move(callback).Run(result == chrome::MESSAGE_BOX_RESULT_YES); }, std::move(callback)));
}
void Service::StoreDownloadResult(download::DownloadItem* item) {
  if (IsPrivateDownload(item)) return;
  auto result = GetDownloadResult(item->GetGuid());
  const auto& saved = profile_->GetPrefs()->GetDict(kHashes);
  const auto* previous = saved.FindDict(item->GetGuid());
  if (previous && previous->FindString("hashes") && *previous->FindString("hashes") == result.hashes) return;
  base::DictValue value = previous ? previous->Clone() : base::DictValue();
  ScopedDictPrefUpdate update(profile_->GetPrefs(), kHashes);
  auto& values = update.Get();
  if (values.size() >= 10000) values.Remove(values.begin()->first);
  value.Set("hashes", result.hashes); value.Set("discarded", result.discarded);
  values.Set(item->GetGuid(), std::move(value));
}
void Service::RestoreDownload(download::DownloadItem* item) {
  if (IsPrivateDownload(item)) return;
  const auto* saved = profile_->GetPrefs()->GetDict(kHashes).FindDict(item->GetGuid());
  if (!saved) return;
  if (const auto* options = saved->FindDict("options")) SetDownloadOptions(item->GetGuid(), ReadDownloadOptions(*options));
  else if (saved->FindBool("discarded").value_or(false)) {
    DownloadOptions restored_options;
    restored_options.configured = true;
    restored_options.discard = true;
    SetDownloadOptions(item->GetGuid(), std::move(restored_options));
  }
  DownloadResult result;
  result.discarded = saved->FindBool("discarded").value_or(false);
  if (const auto* hashes = saved->FindString("hashes")) result.hashes = *hashes;
  SetDownloadResult(item->GetGuid(), std::move(result));
}
}
