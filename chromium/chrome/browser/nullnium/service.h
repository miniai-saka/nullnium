// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#ifndef CHROME_BROWSER_NULLNIUM_SERVICE_H_
#define CHROME_BROWSER_NULLNIUM_SERVICE_H_
#include <string>
#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/supports_user_data.h"
#include "base/values.h"
class Profile;
class PrefRegistrySimple;
namespace download { class DownloadItem; }
namespace nullnium {
inline constexpr char kSettings[] = "nullnium.settings";
inline constexpr char kHashes[] = "nullnium.download_hashes";
class Service : public base::SupportsUserData::Data {
 public:
  using Result = base::OnceCallback<void(std::string)>;
  static Service& Get(Profile* profile);
  static void RegisterPrefs(PrefRegistrySimple* registry);
  explicit Service(Profile* profile);
  ~Service() override;
  base::DictValue PublicState() const;
  void SaveProfile(base::DictValue profile, Result callback);
  std::string RemoveProfile(const std::string& id);
  std::string SaveDownloads(base::DictValue downloads);
  void Connect(const std::string& id, Result callback);
  void Disconnect(bool disable);
  void PrepareDownload(download::DownloadItem* item, base::OnceCallback<void(bool)> callback);
  void StoreDownloadResult(download::DownloadItem* item);
  void RestoreDownload(download::DownloadItem* item);
 private:
  void Start();
  base::DictValue Settings() const;
  raw_ptr<Profile> profile_;
  base::WeakPtrFactory<Service> weak_factory_{this};
};
void SetLaunchAtLogin(bool enabled, const base::FilePath& profile_path);
}
#endif
