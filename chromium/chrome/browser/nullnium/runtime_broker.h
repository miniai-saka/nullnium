// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
#ifndef CHROME_BROWSER_NULLNIUM_RUNTIME_BROKER_H_
#define CHROME_BROWSER_NULLNIUM_RUNTIME_BROKER_H_
#include <memory>
#include <string>
#include <vector>
#include "base/callback_list.h"
#include "base/memory/scoped_refptr.h"
#include "base/no_destructor.h"
#include "base/task/sequenced_task_runner.h"
#include "base/values.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"

namespace nullnium {
class RuntimeBroker {
 public:
  static RuntimeBroker& Get();
  void Start();
  void Send(base::DictValue command);
  base::DictValue GetState() const;
  std::string ActiveProfile() const;
  net::ProxyConfigWithAnnotation ProxyConfig() const;
  base::CallbackListSubscription Observe(base::RepeatingClosure callback);
 private:
  friend class base::NoDestructor<RuntimeBroker>;
  struct Runtime;
  RuntimeBroker();
  ~RuntimeBroker();
  void OnLaunched(std::shared_ptr<Runtime> runtime);
  void OnMessage(std::string line);
  void OnStopped();
  void Write(std::string message);
  bool started_ = false;
  int port_ = 9;
  base::DictValue state_;
  std::shared_ptr<Runtime> runtime_;
  std::vector<std::string> pending_;
  scoped_refptr<base::SequencedTaskRunner> writer_;
  base::RepeatingClosureList observers_;
};
}
#endif
