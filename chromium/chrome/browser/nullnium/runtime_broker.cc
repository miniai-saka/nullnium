// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#include "chrome/browser/nullnium/runtime_broker.h"
#include <array>
#include <utility>
#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/files/file.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/path_service.h"
#include "base/process/launch.h"
#include "base/process/process.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_view_util.h"
#include "base/task/thread_pool.h"
#include "build/build_config.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#if BUILDFLAG(IS_WIN)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace nullnium {
struct RuntimeBroker::Runtime {
  base::File input;
  base::File output;
  base::Process child;
};
RuntimeBroker::RuntimeBroker()
    : writer_(base::ThreadPool::CreateSequencedTaskRunner({base::MayBlock(), base::TaskPriority::USER_BLOCKING})) {
  state_.Set("state", "blocked");
}
RuntimeBroker::~RuntimeBroker() = default;
RuntimeBroker& RuntimeBroker::Get() {
  static base::NoDestructor<RuntimeBroker> broker;
  return *broker;
}
void RuntimeBroker::Start() {
  if (started_) return;
  started_ = true;
  auto reply = base::SequencedTaskRunner::GetCurrentDefault();
  base::ThreadPool::PostTask(FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_BLOCKING, base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
      base::BindOnce([](scoped_refptr<base::SequencedTaskRunner> reply) {
        auto runtime = std::make_shared<Runtime>();
        base::File child_input, child_output, null_error;
        base::LaunchOptions options;
        base::FilePath directory;
        base::PathService::Get(base::DIR_EXE, &directory);
#if BUILDFLAG(IS_WIN)
        HANDLE in_read = nullptr, in_write = nullptr, out_read = nullptr, out_write = nullptr;
        SECURITY_ATTRIBUTES attributes = {sizeof(attributes), nullptr, TRUE};
        if (!CreatePipe(&in_read, &in_write, &attributes, 0)) {
          reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get()))); return;
        }
        child_input = base::File(in_read);
        runtime->input = base::File(in_write);
        if (!CreatePipe(&out_read, &out_write, &attributes, 0)) {
          reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get()))); return;
        }
        runtime->output = base::File(out_read);
        child_output = base::File(out_write);
        SetHandleInformation(in_write, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);
        null_error = base::File(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                          &attributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        options.stdin_handle = in_read;
        options.stdout_handle = out_write;
        options.stderr_handle = null_error.GetPlatformFile();
        options.handles_to_inherit = {in_read, out_write, null_error.GetPlatformFile()};
        options.start_hidden = true;
        base::CommandLine command(directory.AppendASCII("nullnium-vpn.exe"));
#else
        int input[2], output[2];
        if (pipe(input) != 0) { reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get()))); return; }
        child_input = base::File(input[0]); runtime->input = base::File(input[1]);
        if (pipe(output) != 0) { reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get()))); return; }
        runtime->output = base::File(output[0]); child_output = base::File(output[1]);
        null_error = base::File(open("/dev/null", O_WRONLY | O_CLOEXEC));
        for (int descriptor : {input[0], input[1], output[0], output[1]}) fcntl(descriptor, F_SETFD, FD_CLOEXEC);
        options.fds_to_remap = {{input[0], STDIN_FILENO}, {output[1], STDOUT_FILENO}, {null_error.GetPlatformFile(), STDERR_FILENO}};
        base::CommandLine command(directory.AppendASCII("nullnium-vpn"));
#endif
        runtime->child = base::LaunchProcess(command, options);
        child_input.Close(); child_output.Close(); null_error.Close();
        if (!runtime->child.IsValid()) { reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get()))); return; }
        reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnLaunched, base::Unretained(&Get()), runtime));
        std::array<uint8_t, 4096> buffer;
        std::string pending;
        while (true) {
          auto count = runtime->output.ReadAtCurrentPos(base::span(buffer));
          if (!count || *count == 0) break;
          pending.append(base::as_string_view(base::span(buffer).first(*count)));
          if (pending.size() > 65536) break;
          size_t newline;
          while ((newline = pending.find('\n')) != std::string::npos) {
            auto line = pending.substr(0, newline);
            pending.erase(0, newline + 1);
            reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnMessage, base::Unretained(&Get()), std::move(line)));
          }
        }
        runtime->child.Terminate(1, false);
        reply->PostTask(FROM_HERE, base::BindOnce(&RuntimeBroker::OnStopped, base::Unretained(&Get())));
      }, reply));
}
void RuntimeBroker::OnLaunched(std::shared_ptr<Runtime> runtime) {
  runtime_ = std::move(runtime);
  for (auto& command : pending_) Write(std::move(command));
  pending_.clear();
}
void RuntimeBroker::OnMessage(std::string line) {
  auto value = base::JSONReader::Read(line, base::JSON_PARSE_RFC);
  if (!value || !value->is_dict()) return;
  state_ = std::move(value->GetDict());
  int port = state_.FindInt("port").value_or(0);
  if (port > 0 && port <= 65535) port_ = port;
  observers_.Notify();
}
void RuntimeBroker::OnStopped() {
  port_ = 9;
  state_.Set("state", "helper_failed");
  runtime_.reset();
  observers_.Notify();
}
void RuntimeBroker::Write(std::string message) {
  auto runtime = runtime_;
  writer_->PostTask(FROM_HERE, base::BindOnce([](std::shared_ptr<Runtime> runtime, std::string message) {
    if (!runtime) return;
    auto data = base::as_byte_span(message);
    while (!data.empty()) {
      auto count = runtime->input.WriteAtCurrentPos(data);
      if (!count || *count == 0) break;
      data = data.subspan(*count);
    }
  }, runtime, std::move(message)));
}
void RuntimeBroker::Send(base::DictValue command) {
  Start();
  auto message = base::WriteJson(command);
  if (!message) return;
  message->push_back('\n');
  if (runtime_) Write(std::move(*message)); else pending_.push_back(std::move(*message));
}
base::DictValue RuntimeBroker::GetState() const { return state_.Clone(); }
std::string RuntimeBroker::ActiveProfile() const {
  const auto* id = state_.FindString("profileId");
  return id ? *id : std::string();
}
base::CallbackListSubscription RuntimeBroker::Observe(base::RepeatingClosure callback) { return observers_.Add(std::move(callback)); }
net::ProxyConfigWithAnnotation RuntimeBroker::ProxyConfig() const {
  net::ProxyConfig config;
  config.proxy_rules().ParseFromString("socks5://127.0.0.1:" + base::NumberToString(port_));
  config.proxy_rules().bypass_rules.ParseFromString("<-loopback>");
  return net::ProxyConfigWithAnnotation(config, net::DefineNetworkTrafficAnnotation("nullnium_userspace_vpn", R"(
    semantics { sender: "nullnium" description: "Browser traffic through a local userspace gateway." trigger: "Browser network requests." data: "Requested browser traffic." destination: OTHER }
    policy { cookies_allowed: YES cookies_store: "user" setting: "VPN settings control the gateway mode." policy_exception_justification: "Custom browser networking gateway." }
  )"));
}
}
