// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#ifndef CHROME_BROWSER_NULLNIUM_SETTINGS_HANDLER_H_
#define CHROME_BROWSER_NULLNIUM_SETTINGS_HANDLER_H_
#include "base/memory/raw_ptr.h"
#include "base/callback_list.h"
#include "base/memory/weak_ptr.h"
#include "chrome/browser/ui/webui/settings/settings_page_ui_handler.h"
class Profile;
namespace nullnium {
class SettingsHandler : public settings::SettingsPageUIHandler {
 public:
  explicit SettingsHandler(Profile* profile);
  ~SettingsHandler() override;
  void RegisterMessages() override;
  void OnJavascriptAllowed() override;
  void OnJavascriptDisallowed() override;
 private:
  void GetState(const base::ListValue& args);
  void Mutate(const base::ListValue& args);
  void Resolve(std::string callback_id, std::string error);
  void StateChanged();
  raw_ptr<Profile> profile_;
  base::CallbackListSubscription subscription_;
  base::WeakPtrFactory<SettingsHandler> weak_factory_{this};
};
}
#endif
