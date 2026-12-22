// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "chrome/browser/nullnium/settings_handler.h"
#include "base/functional/bind.h"
#include "chrome/browser/nullnium/service.h"
#include "chrome/browser/nullnium/runtime_broker.h"
#include "content/public/browser/web_ui.h"
namespace nullnium {
SettingsHandler::SettingsHandler(Profile* profile) : profile_(profile) {}
SettingsHandler::~SettingsHandler() = default;
void SettingsHandler::RegisterMessages() {
  web_ui()->RegisterMessageCallback("getNullniumState", base::BindRepeating(&SettingsHandler::GetState, base::Unretained(this)));
  web_ui()->RegisterMessageCallback("mutateNullnium", base::BindRepeating(&SettingsHandler::Mutate, base::Unretained(this)));
}
void SettingsHandler::OnJavascriptAllowed() {
  subscription_ = RuntimeBroker::Get().Observe(base::BindRepeating(&SettingsHandler::StateChanged, weak_factory_.GetWeakPtr()));
}
void SettingsHandler::OnJavascriptDisallowed() { subscription_ = {}; weak_factory_.InvalidateWeakPtrs(); }
void SettingsHandler::StateChanged() { FireWebUIListener("nullnium-state-changed", base::Value(Service::Get(profile_).PublicState())); }
void SettingsHandler::GetState(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) return;
  AllowJavascript();
  ResolveJavascriptCallback(args[0], base::Value(Service::Get(profile_).PublicState()));
}
void SettingsHandler::Resolve(std::string callback_id, std::string error) {
  base::DictValue result;
  result.Set("error", std::move(error));
  result.Set("state", Service::Get(profile_).PublicState());
  ResolveJavascriptCallback(base::Value(callback_id), base::Value(std::move(result)));
}
void SettingsHandler::Mutate(const base::ListValue& args) {
  if (args.size() != 3 || !args[0].is_string() || !args[1].is_string() || !args[2].is_dict()) return;
  AllowJavascript();
  auto reply = base::BindOnce(&SettingsHandler::Resolve, weak_factory_.GetWeakPtr(), args[0].GetString());
  auto& service = Service::Get(profile_);
  const auto& action = args[1].GetString();
  const auto& payload = args[2].GetDict();
  const auto* id = payload.FindString("id");
  if (action == "saveProfile") service.SaveProfile(payload.Clone(), std::move(reply));
  else if (action == "saveDownloads") std::move(reply).Run(service.SaveDownloads(payload.Clone()));
  else if (action == "connect" && id) service.Connect(*id, std::move(reply));
  else if (action == "removeProfile" && id) std::move(reply).Run(service.RemoveProfile(*id));
  else if (action == "disconnect" || action == "disable") { service.Disconnect(action == "disable"); std::move(reply).Run(""); }
  else std::move(reply).Run("操作が無効です。");
}
}
