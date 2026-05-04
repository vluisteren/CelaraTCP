#pragma once

#include <cstdint>
#include <sys/eventfd.h>
#include <unistd.h>

#include <asio/any_io_executor.hpp>
#include <asio/buffer.hpp>
#include <asio/deferred.hpp>
#include <asio/error_code.hpp>
#include <asio/posix/stream_descriptor.hpp>

namespace vluisteren {

/**
 * @class EventfdNotifier
 * @brief ASIO-compatible wrapper for Linux eventfd for async notifications.
 *
 * Provides four async operations:
 * - async_wait(): Wait for any notification (ignores the value)
 * - async_notify(): Send a notification with a value
 * - async_fetch(): Read the current counter value
 * - async_push(): Write a counter value
 */
class EventfdNotifier
{
private:
  int fd_;
  asio::posix::stream_descriptor descriptor_;
  uint64_t buffer_;
  asio::const_buffer const_buffer_;
  asio::mutable_buffer mutable_buffer_;

public:
  /**
   * @brief Construct an EventfdNotifier with a given executor.
   * @param ex The ASIO executor to use for async operations.
   */
  EventfdNotifier(asio::any_io_executor ex)
      : fd_(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)), descriptor_(ex, fd_),
        buffer_(0), const_buffer_(&buffer_, sizeof(buffer_)),
        mutable_buffer_(&buffer_, sizeof(buffer_))
  {
    if (fd_ < 0) {
      throw std::runtime_error("Failed to create eventfd");
    }
  }

  /**
   * @brief Destructor. Closes the eventfd if open.
   */
  ~EventfdNotifier()
  {
    if (fd_ >= 0) {
      asio::error_code ec;
      descriptor_.close(ec);
      fd_ = -1;
    }
  }

  // Non-copyable, non-movable
  EventfdNotifier(const EventfdNotifier &) = delete;
  EventfdNotifier &operator=(const EventfdNotifier &) = delete;
  EventfdNotifier(EventfdNotifier &&) = delete;
  EventfdNotifier &operator=(EventfdNotifier &&) = delete;

  /**
   * @brief Asynchronously wait for any notification.
   *
   * Reads from the eventfd but discards the value. Wakes up when any
   * notification is received.
   *
   * @tparam CompletionToken The completion token type (use asio::use_awaitable
   *         for coroutines).
   * @param token The completion token.
   * @return Depends on the completion token (typically an awaitable).
   */
  template <typename CompletionToken>
  auto
  async_wait(CompletionToken &&token)
  {
    return asio::async_initiate<CompletionToken, void(asio::error_code)>(
        [this](auto handler) {
          descriptor_.async_read_some(
              mutable_buffer_, [handler = std::move(handler)](
                                   const asio::error_code &ec,
                                   std::size_t) mutable { handler(ec); });
        },
        token);
  }

  /**
   * @brief Asynchronously send a notification.
   *
   * Writes a pre-allocated notification value to the eventfd to wake up any
   * waiting readers. The value is fixed at 1 and does not need to be
   * specified.
   *
   * @tparam CompletionToken The completion token type.
   * @param token The completion token.
   * @return Depends on the completion token.
   */
  template <typename CompletionToken>
  auto
  async_notify(CompletionToken &&token)
  {
    return asio::async_initiate<CompletionToken, void(asio::error_code)>(
        [this](auto handler) {
          descriptor_.async_write_some(
              const_buffer_, [handler = std::move(handler)](
                                 const asio::error_code &ec,
                                 std::size_t) mutable { handler(ec); });
        },
        token);
  }

  /**
   * @brief Asynchronously read the current counter value from the eventfd.
   *
   * Returns the accumulated counter and resets it to 0. Waits if counter is 0.
   *
   * @tparam CompletionToken The completion token type.
   * @param token The completion token.
   * @return Depends on the completion token. The handler signature is
   *         void(asio::error_code, uint64_t).
   */
  template <typename CompletionToken>
  auto
  async_fetch(CompletionToken &&token)
  {
    return asio::async_initiate<CompletionToken,
                                void(asio::error_code, uint64_t)>(
        [this](auto handler) {
          descriptor_.async_read_some(
              mutable_buffer_,
              [this, handler = std::move(handler)](const asio::error_code &ec,
                                                   std::size_t) mutable {
                handler(ec, buffer_);
              });
        },
        token);
  }

  /**
   * @brief Asynchronously write a custom counter value to the eventfd.
   *
   * Copies the given value to the internal buffer and writes it to the
   * eventfd. Use this for custom values; for simple notifications, use
   * async_notify() instead.
   *
   * @tparam CompletionToken The completion token type.
   * @param val The value to write.
   * @param token The completion token.
   * @return Depends on the completion token.
   */
  template <typename CompletionToken>
  auto
  async_push(uint64_t val, CompletionToken &&token)
  {
    return asio::async_initiate<CompletionToken, void(asio::error_code)>(
        [this, val](auto handler) {
          buffer_ = val;
          descriptor_.async_write_some(
              const_buffer_, [handler = std::move(handler)](
                                 const asio::error_code &ec,
                                 std::size_t) mutable { handler(ec); });
        },
        token);
  }
};

} // namespace vluisteren
