#pragma once
#include <algorithm>
#include <cstdlib>
#include <future>
#include <stdexcept>
#include <string>
#include <vector>
template <class Fn> void neujeans_parallel_workers(unsigned workers, Fn fn) {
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
