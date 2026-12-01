#pragma once
#include <algorithm>
#include <cstdlib>
#include <future>
#include <stdexcept>
#include <string>
#include <vector>
inline unsigned resnet20_threads() {
  const char *s = std::getenv("RESNET20_THREADS");
  if (!s)
    return 8;
  const int n = std::stoi(s);
  if (n < 1 || n > 64)
    throw std::invalid_argument("RESNET20_THREADS must be 1..64");
  return static_cast<unsigned>(n);
}
inline unsigned resnet20_keygen_threads() {
  const char *value = std::getenv("RESNET20_KEYGEN_THREADS");
  if (!value) return resnet20_threads();
  std::size_t used = 0;
  const std::string text(value);
  const auto n = std::stoul(text, &used);
  if (used != text.size() || n < 1 || n > 64)
    throw std::invalid_argument("RESNET20_KEYGEN_THREADS must be 1..64");
  return static_cast<unsigned>(n);
}
inline unsigned resnet20_bootstrap_threads() {
  const char *value = std::getenv("RESNET20_BOOTSTRAP_THREADS");
  if (!value)
    return resnet20_threads();
  size_t used = 0;
  const std::string text(value);
  const auto n = std::stoul(text, &used);
  if (used != text.size() || n < 1 || n > 64)
    throw std::invalid_argument("RESNET20_BOOTSTRAP_THREADS must be 1..64");
  return static_cast<unsigned>(n);
}
template <class Fn> void resnet20_parallel_workers(unsigned workers, Fn fn) {
  if (workers <= 1) {
    fn(0);
    return;
  }
  std::vector<std::future<void>> tasks;
  for (unsigned w = 0; w < workers; ++w)
    tasks.emplace_back(std::async(std::launch::async, [&, w] { fn(w); }));
  for (auto &t : tasks)
    t.get();
}
