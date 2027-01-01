#ifndef MESSAGE_QUEUE_HPP_
#define MESSAGE_QUEUE_HPP_

#include <errno.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <system_error>
#include <type_traits>
#include <utility>

namespace tbd {

template <typename T>
class message_queue
{
  public:
    message_queue()
        : eventfd_(::eventfd(0, EFD_SEMAPHORE))
        , queue_mtx_(std::make_unique<qmtx_type>())
#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
        , reader_mtx_(std::make_unique<rmtx_type>())
#endif
    {
        if (eventfd_ < 0) {
            throw std::system_error(errno, std::generic_category(), "message_queue: eventfd");
        }
    }

    message_queue(const message_queue&) = delete;
    message_queue& operator=(const message_queue&) = delete;
    message_queue(message_queue&& rhs) noexcept
        : eventfd_(std::exchange(rhs.eventfd_, -1))
        , mq_(std::move(rhs.mq_))
        , queue_mtx_(std::move(rhs.queue_mtx_))
#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
        , reader_mtx_(std::move(rhs.reader_mtx_))
#endif
    {
    }
    message_queue& operator=(message_queue&& rhs) noexcept
    {
        if (this != &rhs) {
            close_();
            eventfd_ = std::exchange(rhs.eventfd_, -1);
            mq_ = std::move(rhs.mq_);
            queue_mtx_ = std::move(rhs.queue_mtx_);
#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
            reader_mtx_ = std::move(rhs.reader_mtx_);
#endif
        }
        return *this;
    }

    ~message_queue() noexcept
    {
        close_();
    }

    int poll_handle() const noexcept
    {
        return eventfd_;
    }

    template <typename U, std::enable_if_t<std::is_constructible_v<T, U>, bool> = true>
    void push(U&& msg)
    {
        std::lock_guard lk(*queue_mtx_);
        mq_.push(std::forward<U>(msg));
        (void)::eventfd_write(eventfd_, 1);
    }

    T pop()
    {
#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
        std::lock_guard lk(*reader_mtx_);
#endif

        return pop_();
    }

    std::optional<T> timed_pop(int wait_ms)
    {
        using namespace std::chrono;

#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
        auto deadline = steady_clock::now() + milliseconds(wait_ms);
        std::unique_lock lk(*reader_mtx_, std::defer_lock);
        if (!lk.try_lock_until(deadline)) {
            return std::nullopt;
        }
        auto remaining = deadline - steady_clock::now();
        wait_ms = remaining < steady_clock::duration::zero()
                      ? 0
                      : (int)ceil<milliseconds>(remaining).count();
#endif

        struct pollfd fds = {};
        fds.fd = eventfd_;
        fds.events = POLLIN | POLLPRI | POLLRDHUP;
        fds.revents = 0;
        int nfds = ::poll(&fds, 1, wait_ms);
        if (nfds < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "message_queue::timed_pop: poll");
        }

        if (nfds > 0) {
            return pop_();
        } else {
            return std::nullopt;
        }
    }

  private:
    int eventfd_ = -1;
    std::queue<T> mq_;
    std::unique_ptr<std::mutex> queue_mtx_;
    using qmtx_type = typename std::decay<decltype(*queue_mtx_)>::type;
#ifdef MESSAGE_QUEUE_MULTIPLE_READERS
    std::unique_ptr<std::timed_mutex> reader_mtx_;
    using rmtx_type = typename std::decay<decltype(*reader_mtx_)>::type;
#endif

    T pop_()
    {
        eventfd_t value;
        if (::eventfd_read(eventfd_, &value) < 0) {
            throw std::system_error(errno, std::generic_category(), "message_queue::pop: read");
        }

        std::lock_guard lk(*queue_mtx_);
        assert(!mq_.empty());
        T msg = std::move(mq_.front());
        mq_.pop();
        return msg;
    }

    void close_()
    {
        if (eventfd_ >= 0) {
            ::close(eventfd_);
            eventfd_ = -1;
        }
    }
};

}  // namespace tbd

#endif
