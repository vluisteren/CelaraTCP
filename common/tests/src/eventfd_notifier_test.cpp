#include <atomic>
#include <cassert>
#include <exception>
#include <iostream>
#include <thread>

#include <asio/awaitable.hpp>
#include <asio/co_spawn.hpp>
#include <asio/io_context.hpp>
#include <asio/use_awaitable.hpp>

#include "eventfd_notifier.hpp"

namespace {

void
TestAsyncPushThenFetch()
{
  asio::io_context io;
  vluisteren::EventfdNotifier notifier(io.get_executor());

  bool push_done = false;
  bool fetch_done = false;
  asio::error_code push_ec;
  asio::error_code fetch_ec;
  uint64_t value = 0;

  notifier.async_fetch([&](asio::error_code ec, uint64_t v) {
    fetch_ec = ec;
    value = v;
    fetch_done = true;
  });

  notifier.async_push(7, [&](asio::error_code ec) {
    push_ec = ec;
    push_done = true;
  });

  io.run();

  assert(push_done);
  assert(fetch_done);
  assert(!push_ec);
  assert(!fetch_ec);
  assert(value == 7);
}

void
TestAsyncWaitAfterPush()
{
  asio::io_context io;
  vluisteren::EventfdNotifier notifier(io.get_executor());

  bool wait_done = false;
  bool push_done = false;
  asio::error_code wait_ec;
  asio::error_code push_ec;

  notifier.async_wait([&](asio::error_code ec) {
    wait_ec = ec;
    wait_done = true;
  });

  notifier.async_push(3, [&](asio::error_code ec) {
    push_ec = ec;
    push_done = true;
  });

  io.run();

  assert(wait_done);
  assert(push_done);
  assert(!wait_ec);
  assert(!push_ec);
}

void
TestMultiThreadedRunLoop()
{
  asio::io_context io;
  vluisteren::EventfdNotifier notifier(io.get_executor());

  std::atomic<int> done_count{ 0 };
  asio::error_code push_ec;
  asio::error_code fetch_ec;
  uint64_t value = 0;

  notifier.async_fetch([&](asio::error_code ec, uint64_t v) {
    fetch_ec = ec;
    value = v;
    ++done_count;
  });

  notifier.async_push(11, [&](asio::error_code ec) {
    push_ec = ec;
    ++done_count;
  });

  std::thread t1([&]() { io.run(); });
  std::thread t2([&]() { io.run(); });

  t1.join();
  t2.join();

  assert(done_count.load() == 2);
  assert(!push_ec);
  assert(!fetch_ec);
  assert(value == 11);
}

void
TestCoroutinePushAndFetch()
{
  asio::io_context io;
  vluisteren::EventfdNotifier notifier(io.get_executor());

  bool done = false;
  bool completion_called = false;
  bool completion_had_exception = false;
  uint64_t value = 0;

  asio::co_spawn(
      io,
      [&]() -> asio::awaitable<void> {
        co_await notifier.async_push(19, asio::use_awaitable);
        value = co_await notifier.async_fetch(asio::use_awaitable);
        done = true;
      },
      [&](std::exception_ptr ep) {
        completion_called = true;
        completion_had_exception = (ep != nullptr);
      });

  io.run();

  assert(done);
  assert(completion_called);
  assert(!completion_had_exception);
  assert(value == 19);
}

} // namespace

int
main()
{
  TestAsyncPushThenFetch();
  TestAsyncWaitAfterPush();
  TestMultiThreadedRunLoop();
  TestCoroutinePushAndFetch();

  std::cout << "eventfd_notifier_test: all checks passed\n";
  return 0;
}
