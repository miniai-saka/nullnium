// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "chrome/browser/nullnium/service.h"
#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/path_service.h"
#include "base/strings/string_util.h"
#include "base/task/thread_pool.h"
#include "build/build_config.h"
#if BUILDFLAG(IS_WIN)
#include "base/win/registry.h"
#elif BUILDFLAG(IS_LINUX)
#include "base/environment.h"
#include "base/nix/xdg_util.h"
#endif

namespace nullnium {
void SetLaunchAtLogin(bool enabled, const base::FilePath& profile_path) {
  base::ThreadPool::PostTask(FROM_HERE, {base::MayBlock()}, base::BindOnce([](bool enabled, base::FilePath profile_path) {
    base::FilePath executable;
    if (!base::PathService::Get(base::FILE_EXE, &executable)) return;
    base::CommandLine command(executable);
    command.AppendSwitchPath("user-data-dir", profile_path.DirName());
    command.AppendSwitchNative("profile-directory", profile_path.BaseName().value());
#if BUILDFLAG(IS_WIN)
    base::win::RegKey key;
    if (key.Create(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_SET_VALUE) != ERROR_SUCCESS) return;
    if (enabled) key.WriteValue(L"nullnium", command.GetCommandLineString().c_str());
    else key.DeleteValue(L"nullnium");
#elif BUILDFLAG(IS_LINUX)
    auto environment = base::Environment::Create();
    auto config = base::nix::GetXDGDirectory(environment.get(),
        base::nix::kXdgConfigHomeEnvVar, base::nix::kDotConfigDir);
    if (!config.IsAbsolute()) return;
    auto directory = config.AppendASCII("autostart");
    auto path = directory.AppendASCII("nullnium.desktop");
    if (!enabled) { base::DeleteFile(path); return; }
    if (!base::CreateDirectory(directory)) return;
    auto quote = [](std::string value) {
      base::ReplaceSubstringsAfterOffset(&value, 0, "\\", "\\\\");
      base::ReplaceSubstringsAfterOffset(&value, 0, "\"", "\\\"");
      base::ReplaceSubstringsAfterOffset(&value, 0, "$", "\\$");
      base::ReplaceSubstringsAfterOffset(&value, 0, "`", "\\`");
      base::ReplaceSubstringsAfterOffset(&value, 0, "%", "%%");
      return "\"" + value + "\"";
    };
    std::string exec;
    for (const auto& argument : command.argv()) { if (!exec.empty()) exec += ' '; exec += quote(argument); }
    base::WriteFile(path, "[Desktop Entry]\nType=Application\nName=nullnium\nExec=" + exec + "\nTerminal=false\n");
#endif
  }, enabled, profile_path));
}
}
