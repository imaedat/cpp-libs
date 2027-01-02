#ifndef LOGGER_HPP_
#define LOGGER_HPP_

#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iomanip>
#include <memory>
#include <mutex>
#include <ostream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>

namespace tbd {

/*
 * "YYYY-mm-dd HH:MM:SS.NNNNNN name[pid:tid] [level] msg..."
 */
class logger
{
  public:
    enum class level : uint8_t
    {
        quiet = 0,
        fatal,
        error,
        warn,
        info,
        debug,
        trace,
    };

    enum class policy : uint8_t
    {
        no_limit,
        head_drop,
        tail_drop,
        caller_block,
    };

  private:
    enum class req_type : uint8_t
    {
        log = 1,
        flush,
        flush_sync,
        reopen,
        rotate,
        close,
    };
    struct request
    {
        req_type type;
        struct timespec timestamp = {};
        pid_t tid = 0;
        logger::level level = level::info;
        std::string message;
        void* data = nullptr;

        request() noexcept = default;
        explicit request(req_type c) noexcept
            : type(c)
        {
        }
        request(const request&) = delete;
        request(request&&) noexcept = default;
    };
    struct flush_sync
    {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;
    };

    /************************************************************************
     * overflow policies
     */
    template <typename T>
    class policy_base
    {
      public:
        virtual ~policy_base() noexcept = default;
        virtual bool can_append(std::deque<T>&, std::unique_lock<std::mutex>&) = 0;
        virtual void notify() {}

      protected:
        size_t max_msgs_;

        explicit policy_base(size_t m)
            : max_msgs_(m)
        {
            assert(max_msgs_ > 0);
        }
    };

    template <typename T>
    class no_limit_policy : public policy_base<T>
    {
      public:
        explicit no_limit_policy(size_t m)
            : policy_base<T>(m)
        {
        }
        bool can_append(std::deque<T>&, std::unique_lock<std::mutex>&) override
        {
            return true;
        }
    };

    template <typename T>
    class head_drop_policy : public policy_base<T>
    {
      public:
        explicit head_drop_policy(size_t m)
            : policy_base<T>(m)
        {
        }
        bool can_append(std::deque<T>& q, std::unique_lock<std::mutex>&) override
        {
            if (q.size() >= policy_base<T>::max_msgs_) {
                q.pop_front();
            }
            return true;
        }
    };

    template <typename T>
    class tail_drop_policy : public policy_base<T>
    {
      public:
        explicit tail_drop_policy(size_t m)
            : policy_base<T>(m)
        {
        }
        bool can_append(std::deque<T>& q, std::unique_lock<std::mutex>&) override
        {
            return q.size() < policy_base<T>::max_msgs_;
        }
    };

    template <typename T>
    class caller_block_policy : public policy_base<T>
    {
      public:
        explicit caller_block_policy(size_t m)
            : policy_base<T>(m)
        {
        }
        bool can_append(std::deque<T>& q, std::unique_lock<std::mutex>& lk) override
        {
            cv_.wait(lk, [&] { return q.size() < policy_base<T>::max_msgs_; });
            return true;
        }
        void notify() override
        {
            cv_.notify_all();
        }

      private:
        std::condition_variable cv_;
    };

    static std::unique_ptr<policy_base<request>> make_policy(policy policy, size_t m)
    {
        switch (policy) {
        case policy::head_drop:
            return std::make_unique<head_drop_policy<request>>(m);
        case policy::tail_drop:
            return std::make_unique<tail_drop_policy<request>>(m);
        case policy::caller_block:
            return std::make_unique<caller_block_policy<request>>(m);
        default:
            return std::make_unique<no_limit_policy<request>>(m);
        }
    }

    /************************************************************************
     * sink
     */
    class sink
    {
      protected:
        static constexpr const char* const level_s[] = {"quiet", "fatal", "error", "warn",
                                                        "info",  "debug", "trace"};
        pid_t pid_;
        std::string name_;

        sink(std::string_view name)
            : pid_(getpid())
            , name_(name)
        {
        }

      public:
        virtual ~sink() noexcept = default;
        virtual void flush() noexcept {}
        virtual void close() noexcept {}
        virtual void reopen() {}
        virtual void rotate() {}
        virtual void log(const request&) = 0;
    };

    class stream_sink : public sink
    {
        std::unique_ptr<std::ostream> owned_ = nullptr;
        std::ostream* str_ = nullptr;

      public:
        // borrow
        stream_sink(std::string_view name, std::ostream& os)
            : sink(name)
            , str_(&os)
        {
        }

        // owned
        template <typename T, std::enable_if_t<std::is_base_of_v<std::ostream, std::decay_t<T>> &&
                                                   !std::is_lvalue_reference_v<T>,
                                               int> = 0>
        stream_sink(std::string_view name, T&& os)
            : sink(name)
            , owned_(std::make_unique<std::decay_t<T>>(std::forward<T>(os)))
            , str_(owned_.get())
        {
        }

        void flush() noexcept override
        {
            try {
                str_->flush();
            } catch (const std::exception& e) {
                ::fprintf(stderr, "stream_sink: flush failed: %s\n", e.what());
            }
        }

        void log(const request& req) override
        {
            struct tm tm = {};
            ::localtime_r(&req.timestamp.tv_sec, &tm);
            auto orig = str_->fill('0');
            (*str_) << tm.tm_year + 1900 << "-" << std::setw(2) << tm.tm_mon + 1 << "-"
                    << std::setw(2) << tm.tm_mday << " " << std::setw(2) << tm.tm_hour << ":"
                    << std::setw(2) << tm.tm_min << ":" << std::setw(2) << tm.tm_sec << "."
                    << std::setw(6) << req.timestamp.tv_nsec / 1000 << " " << name_ << "[" << pid_
                    << ":" << req.tid << "] [" << level_s[(uint8_t)req.level] << "] " << req.message
                    << "\n";
            str_->fill(orig);
        }
    };

    class file_sink : public sink
    {
        std::filesystem::path filepath_;
        std::unique_ptr<FILE, decltype(&std::fclose)> fp_{nullptr, &std::fclose};

      public:
        file_sink(std::string_view name, std::filesystem::path filepath)
            : sink(name)
            , filepath_(std::move(filepath))
        {
            const auto& dir = filepath_.parent_path();
            if (!dir.empty()) {
                std::filesystem::create_directories(dir);
            }
            fp_.reset(std::fopen(filepath_.c_str(), "a"));
            if (!fp_) {
                throw std::system_error(errno, std::generic_category(), "file_sink");
            }
        }

        ~file_sink() noexcept
        {
            close();
        }

        void flush() noexcept override
        {
            if (fp_) {
                std::fflush(fp_.get());
            }
        }

        void close() noexcept override
        {
            if (fp_) {
                std::fflush(fp_.get());
                fp_.reset();
            }
        }

        void reopen() override
        {
            decltype(fp_) newfp(std::fopen(filepath_.c_str(), "a"), &std::fclose);
            if (!newfp) {
                ::fprintf(stderr, "logger::file_sink: reopen failed: path=%s (%s)\n",
                          std::filesystem::canonical(filepath_).c_str(), ::strerror(errno));
                return;
            }

            flush();
            fp_ = std::move(newfp);
        }

        void rotate() override
        {
            auto now = ::time(nullptr);
            struct tm tm = {};
            ::localtime_r(&now, &tm);
            char suffix[16] = {0};
            ::strftime(suffix, 15, "-%Y%m%d", &tm);
            auto rotate_path = filepath_;
            rotate_path.concat(suffix);

            auto abs_old = std::filesystem::canonical(filepath_);
            auto abs_new = std::filesystem::weakly_canonical(rotate_path);
            auto rc = ::renameat2(-1, abs_old.c_str(), -1, abs_new.c_str(), RENAME_NOREPLACE);
            if (rc < 0) {
                ::fprintf(stderr, "logger::file_sink: rotate failed: path=%s (%s)\n",
                          abs_new.c_str(), ::strerror(errno));
                return;
            }

            reopen();
        }

        void log(const request& req) override
        {
            if (fp_) {
                struct tm tm = {};
                ::localtime_r(&req.timestamp.tv_sec, &tm);
                ::fprintf(fp_.get(), "%04d-%02d-%02d %02d:%02d:%02d.%06ld %s[%d:%d] [%s] %s\n",
                          tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
                          tm.tm_sec, req.timestamp.tv_nsec / 1000, name_.c_str(), pid_, req.tid,
                          level_s[(uint8_t)req.level], req.message.c_str());
            }
        }
    };

    template <typename T>
    inline static constexpr bool always_false_v = false;

    template <typename T>
    static std::unique_ptr<sink> make_sink(std::string_view name, T&& arg)
    {
        if constexpr (std::is_base_of_v<std::ostream, std::decay_t<T>>) {
            return std::make_unique<stream_sink>(name, std::forward<T>(arg));
        } else if constexpr (std::is_constructible_v<std::filesystem::path, T>) {
            return std::make_unique<file_sink>(name, std::forward<T>(arg));
        } else {
            static_assert(always_false_v<T>, "invalid sink argument");
        }
    }

    /************************************************************************
     * logger
     */
  public:
    template <typename T>
    logger(std::string_view name, T&& arg, policy policy = policy::no_limit, size_t max_msgs = 8192)
        : pid_(getpid())
        , sink_(make_sink(name, std::forward<T>(arg)))
        , policy_(make_policy(policy, max_msgs))
        , writer_(std::thread([this] { writer(); }))
    {
    }

    ~logger()
    {
        close();
        if (writer_.joinable()) {
            writer_.join();
        }
    }

    void set_level(level lv)
    {
        level_.store(lv, std::memory_order_relaxed);
    }

    void set_level(std::string_view lvs)
    {
        set_level(lvs == "fatal"   ? level::fatal
                  : lvs == "error" ? level::error
                  : lvs == "warn"  ? level::warn
                  : lvs == "info"  ? level::info
                  : lvs == "debug" ? level::debug
                  : lvs == "trace" ? level::trace
                                   : level::info);
    }

    template <typename... Args>
    void fatal(Args&&... args)
    {
        log(level::fatal, std::forward<Args>(args)...);
    }

    template <typename... Args>
    void error(Args&&... args)
    {
        log(level::error, std::forward<Args>(args)...);
    }

    template <typename... Args>
    void warn(Args&&... args)
    {
        log(level::warn, std::forward<Args>(args)...);
    }

    template <typename... Args>
    void info(Args&&... args)
    {
        log(level::info, std::forward<Args>(args)...);
    }

    template <typename... Args>
    void debug(Args&&... args)
    {
        log(level::debug, std::forward<Args>(args)...);
    }

    template <typename... Args>
    void trace(Args&&... args)
    {
        log(level::trace, std::forward<Args>(args)...);
    }

    void flush(bool wait = false)
    {
        if (!wait) {
            ctl(req_type::flush);
            return;
        }

        request req(req_type::flush_sync);
        flush_sync sync;
        req.data = &sync;
        {
            std::lock_guard lk(mtx_);
            if (closed_) {
                return;
            }
            msgq_.emplace_back(std::move(req));
        }
        cv_.notify_one();

        std::unique_lock lk(sync.mtx);
        sync.cv.wait(lk, [&] { return sync.done; });
    }

    void reopen()
    {
        ctl(req_type::reopen);
    }

    void rotate()
    {
        ctl(req_type::rotate);
    }

    void close()
    {
        ctl(req_type::close);
    }

    void force_close()
    {
        ctl(req_type::close, true);
    }

  private:
    pid_t pid_;
    std::atomic<enum level> level_{level::info};
    std::unique_ptr<sink> sink_;
    std::unique_ptr<policy_base<request>> policy_;
    std::mutex mtx_;
    std::condition_variable cv_;
    std::deque<request> msgq_;
    std::thread writer_;
    bool closed_ = false;

    template <typename... Args, std::enable_if_t<(sizeof...(Args) > 0), int> = 0>
    void log(level lv, std::string_view fmt, Args&&... args)
    {
        thread_local auto tid = ::syscall(SYS_gettid);

        if (lv <= level_.load(std::memory_order_relaxed)) {
            request req(req_type::log);
            ::clock_gettime(CLOCK_REALTIME, &req.timestamp);
            req.tid = tid;
            req.level = lv;
            req.message = format(pass(fmt), pass(args)...);
            if (req.message.empty()) {
                std::fprintf(stderr, "logger: format error message by %d:%d\n", pid_, req.tid);
                return;
            }

            std::unique_lock lk(mtx_);
            if (!closed_ && policy_->can_append(msgq_, lk)) {
                msgq_.emplace_back(std::move(req));
                lk.unlock();
                cv_.notify_one();
            }
        }
    }

    template <typename S,
              std::enable_if_t<std::is_convertible_v<std::decay_t<S>, std::string_view>, int> = 0>
    void log(level lv, S s)
    {
        log(lv, "%s", std::string_view(s).data());
    }

    template <typename T>
    auto pass(T&& value) const noexcept
    {
        if constexpr (std::is_same_v<std::decay_t<T>, std::string>) {
            return std::forward<T>(value).c_str();
        } else if constexpr (std::is_same_v<std::decay_t<T>, std::string_view>) {
            return std::forward<T>(value).data();
        } else {
            return std::forward<T>(value);
        }
    }

    template <typename... Args>
    std::string format(Args&&... args) const
    {
        static constexpr int INITSZ = 256;
        thread_local char buf[INITSZ] = {0};
        auto result = std::snprintf(buf, INITSZ, args...);
        if (result < 0) {
            return "";
        }
        if (result < INITSZ) {
            return {buf, (size_t)result};
        }

        std::string s(result + 1, 0);
        std::snprintf(s.data(), result + 1, args...);
        s.resize(result);
        return s;
    }

    void ctl(req_type type, bool force = false)
    {
        std::lock_guard lk(mtx_);
        if (!closed_) {
            if (type == req_type::close) {
                closed_ = true;
            }
            if (force) {
                msgq_.emplace_front(request(type));
            } else {
                msgq_.emplace_back(request(type));
            }
            cv_.notify_one();
        }
    }

    /************************************************************************
     * writer thread
     */
    void writer()
    {
        try {
            std::unique_lock lk(mtx_);
            while (true) {
                cv_.wait(lk, [this] { return !msgq_.empty(); });

                auto req = std::move(msgq_.front());
                msgq_.pop_front();
                lk.unlock();
                policy_->notify();

                switch (req.type) {
                case req_type::log:
#ifndef LOGGER_SKIP_WRITER_LVCHECK
                    if (req.level <= level_.load(std::memory_order_relaxed)) {
#endif
                        sink_->log(req);
#ifndef LOGGER_SKIP_WRITER_LVCHECK
                    }
#endif
                    break;

                case req_type::flush:
                case req_type::flush_sync:
                    sink_->flush();
                    notify_sync(req);
                    break;

                case req_type::reopen:
                    sink_->reopen();
                    break;

                case req_type::rotate:
                    sink_->rotate();
                    break;

                case req_type::close:
                    goto close;

                default:
                    break;
                }

                lk.lock();
            }

        } catch (const std::exception& e) {
            std::fprintf(stderr, "logger: unexpected exception: %s\n", e.what());
        }

    close:
        sink_->close();
        {
            std::lock_guard lk(mtx_);
            closed_ = true;
            std::for_each(msgq_.begin(), msgq_.end(), [this](const auto& m) { notify_sync(m); });
            msgq_.clear();
        }
        policy_->notify();
    }

    static void notify_sync(const request& req)
    {
        if (req.type == req_type::flush_sync && req.data) {
            auto* sync = (flush_sync*)req.data;
            {
                std::lock_guard lk(sync->mtx);
                sync->done = true;
            }
            sync->cv.notify_one();
        }
    }
};

}  // namespace tbd

#endif
