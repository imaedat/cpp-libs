#ifndef COROUTINE_HPP_
#define COROUTINE_HPP_

#ifdef COROUTINE_USE_SETJMP
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 0
#include <pthread.h>
#include <setjmp.h>
#else
#include <ucontext.h>
#endif

#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>
#ifdef COROUTINE_USE_SETJMP
#include <csignal>
#include <mutex>
#endif

#ifndef COROUTINE_STACK_SIZE
#define COROUTINE_STACK_SIZE (64 * 1024)
#endif

namespace tbd {

namespace detail {
struct coroutine_unwind
{};

struct co_null_type
{};

template <typename T>
inline constexpr bool always_false_v = false;
}  // namespace detail

template <typename G = detail::co_null_type, typename A = detail::co_null_type>
class coroutine
{
    using co_gen_type = std::optional<G>;
    using co_arg_type = std::optional<A>;

    enum state
    {
        ST_CREATED = 0,
        ST_READY,
        ST_RUNNING,
        ST_SUSPEND,
        ST_FINISHED,
        ST_UNWINDING,
    };

    struct context;
    class control
    {
      public:
        co_arg_type yield(co_gen_type&& g = {}) const
        {
            [[maybe_unused]] auto expected = assert_context();
            ctx_->result_ = std::forward<co_gen_type>(g);
#ifdef COROUTINE_USE_SETJMP
            if (::setjmp(ctx_->uctx_) == 0) {
                ::longjmp(ctx_->pctx_, 1);
            }
#else
            if (::swapcontext(&ctx_->uctx_, &ctx_->pctx_) < 0) {
                ctx_->flag_ = expected;
                throw std::system_error(errno, std::generic_category(), "control: swapcontext");
            }
#endif
            if (ctx_->flag_ == ST_UNWINDING) {
                throw detail::coroutine_unwind{};
            }
            return std::move(ctx_->arg_);
        }

        co_arg_type operator()(co_gen_type&& g = {}) const
        {
            return yield(std::forward<co_gen_type>(g));
        }

        [[noreturn]] void exit(co_gen_type&& g = {}) const
        {
            assert_context();
            ctx_->result_ = std::forward<co_gen_type>(g);
            throw detail::coroutine_unwind{};
        }

      private:
        context* ctx_ = nullptr;

        explicit control(context* ctx) noexcept
            : ctx_(ctx)
        {
        }

        int assert_context() const
        {
            if (!ctx_) {
                throw std::logic_error("control: invalid context");
            }
            auto expected = ctx_->flag_.load();
            if (expected != ST_RUNNING) {
                throw std::logic_error("control: invalid state");
            }
            if (!ctx_->flag_.compare_exchange_strong(expected, ST_SUSPEND)) {
                throw std::system_error(EALREADY, std::generic_category(), "control::yield");
            }
            return expected;
        }

        friend class context;
    };  // control

    class stack
    {
      public:
        explicit stack(size_t sz)
            : pagesz_(::sysconf(_SC_PAGE_SIZE))
            , size_((sz + pagesz_ - 1) & ~(pagesz_ - 1))  // align
        {
            base_ = (char*)::mmap(nullptr, pagesz_ + size_, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if ((void*)base_ == MAP_FAILED) {
                throw std::system_error(errno, std::generic_category(), "stack: mmap");
            }
            if (::mprotect(base_, pagesz_, PROT_NONE) < 0) {  // guard page
                auto err = errno;
                free_();
                throw std::system_error(err, std::generic_category(), "stack: mprotect");
            }
        }

        stack(const stack&) = delete;
        stack& operator=(const stack&) = delete;
        stack(stack&& rhs) noexcept
            : pagesz_(std::exchange(rhs.pagesz_, 0))
            , base_(std::exchange(rhs.base_, nullptr))
            , size_(std::exchange(rhs.size_, 0))
        {
        }
        stack& operator=(stack&& rhs) noexcept
        {
            if (this != &rhs) {
                free_();
                pagesz_ = std::exchange(rhs.pagesz_, 0);
                base_ = std::exchange(rhs.base_, nullptr);
                size_ = std::exchange(rhs.size_, 0);
            }
            return *this;
        }
        ~stack() noexcept
        {
            free_();
        }

        void* data() const noexcept
        {
            return base_ ? base_ + pagesz_ : nullptr;
        }

        size_t size() const noexcept
        {
            return size_;
        }

      private:
        size_t pagesz_ = 0;
        size_t size_ = 0;
        char* base_ = nullptr;

        void free_() noexcept
        {
            if (base_) {
                ::munmap(base_, pagesz_ + size_);
                base_ = nullptr;
            }
        }
    };  // stack

    using coro_without_init = std::function<void(const control&)>;
    using coro_with_init = std::function<void(const control&, co_arg_type&&)>;
    using coro_fn = std::variant<coro_without_init, coro_with_init>;

    struct context
    {
        coro_fn fn_;
        std::atomic<int> flag_;
        stack stack_;
#ifdef COROUTINE_USE_SETJMP
        stack_t ss_;
        jmp_buf uctx_;
        jmp_buf pctx_;
#else
        ucontext_t uctx_;
        ucontext_t pctx_;
#endif
        co_arg_type arg_;
        co_gen_type result_;
        std::exception_ptr exception_;

        context(size_t sz)
            : flag_(ST_CREATED)
            , stack_(sz)
        {
#ifdef COROUTINE_USE_SETJMP
            ss_.ss_sp = stack_.data();
            ss_.ss_size = stack_.size();
            ss_.ss_flags = 0;
#else
            if (::getcontext(&uctx_) < 0) {
                throw std::system_error(errno, std::generic_category(), "context: getcontext");
            }

            uctx_.uc_stack.ss_sp = stack_.data();
            uctx_.uc_stack.ss_size = stack_.size();
            uctx_.uc_link = &pctx_;
            auto ptr = (uintptr_t)this;
            ::makecontext(&uctx_, (void (*)()) & entry, 2, (unsigned)(ptr >> 32),
                          (unsigned)(ptr & 0xffffffffU));
            flag_ = ST_READY;
#endif
        }

        context(const context&) = delete;
        context& operator=(const context&) = delete;
        context(context&&) = delete;
        context& operator=(context&&) = delete;

        static void entry(unsigned hi, unsigned lo) noexcept
        {
            auto* ctx = (coroutine<G, A>::context*)(((uintptr_t)hi << 32) | lo);
            try {
                if (auto fn = std::get_if<coro_without_init>(&ctx->fn_)) {
                    (*fn)(control(ctx));
                } else if (auto fn = std::get_if<coro_with_init>(&ctx->fn_)) {
                    (*fn)(control(ctx), std::move(ctx->arg_));
                }
            } catch (const detail::coroutine_unwind&) {
                // nop
            } catch (...) {
                ctx->exception_ = std::current_exception();
            }
            ctx->flag_ = ST_FINISHED;
        }
    };  // context

#ifdef COROUTINE_USE_SETJMP
    inline static std::mutex mtx_;

    struct trampoline
    {
        std::lock_guard<std::mutex> lk_;
        sigset_t oldset_;
        stack_t oss_ = {};
        struct sigaction oldact_ = {};
        bool sigmask_ = false;
        bool altstack_ = false;
        bool action_ = false;

        explicit trampoline(context* ctx)
            : lk_(coroutine::mtx_)
        {
            sigset_t pending;
            if (::sigpending(&pending) < 0) {
                throw std::system_error(errno, std::generic_category(), "trampoline: sigpending");
            }
            if (auto rv = ::sigismember(&pending, SIGURG); rv > 0 || rv < 0) {
                throw std::system_error((rv > 0 ? EBUSY : errno), std::generic_category(),
                                        "trampoline: sigismember");
            }

            sigset_t set;
            ::sigemptyset(&set);
            ::sigaddset(&set, SIGURG);
            if (auto err = ::pthread_sigmask(SIG_BLOCK, &set, &oldset_); err > 0) {
                restore(err, "pthread_sigmask");
            }
            sigmask_ = true;

            if (::sigaltstack(&ctx->ss_, &oss_) < 0) {
                restore(errno, "sigaltstack");
            }
            altstack_ = true;

            struct sigaction act = {};
            ::sigemptyset(&act.sa_mask);
            act.sa_sigaction = save_context;
            act.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND | SA_RESTART;
            if (::sigaction(SIGURG, &act, &oldact_) < 0) {
                restore(errno, "sigaction");
            }
            action_ = true;

            union sigval sv;
            sv.sival_ptr = ctx;
            if (auto err = ::pthread_sigqueue(::pthread_self(), SIGURG, sv); err > 0) {
                restore(err, "pthread_sigqueue");
            }
            sigset_t mask = oldset_;
            ::sigdelset(&mask, SIGURG);
            while (ctx->flag_ == ST_CREATED) {
                ::sigsuspend(&mask);
            }
        }
        ~trampoline() noexcept
        {
            restore();
        }
        void restore(int err = 0, const char* fn = "")
        {
            restore_(altstack_, err,
                     [this] { return ::sigaltstack(&oss_, nullptr) == 0 ? 0 : errno; });
            restore_(action_, err,
                     [this] { return ::sigaction(SIGURG, &oldact_, nullptr) == 0 ? 0 : errno; });
            restore_(sigmask_, err,
                     [this] { return ::pthread_sigmask(SIG_SETMASK, &oldset_, nullptr); });
            if (err > 0 && *fn != '\0') {
                throw std::system_error(err, std::generic_category(), fn);
            }
        }
        template <typename F>
        void restore_(bool& flag, int& err, F&& fn)
        {
            if (flag) {
                if (auto e = fn(); e == 0) {
                    flag = false;
                } else if (err == 0) {
                    err = e;
                }
            }
        }
    };  // trampoline

    static void save_context(int signum, siginfo_t* si, void*)
    {
        assert(signum == SIGURG);

        auto* ctx = (coroutine<G, A>::context*)si->si_value.sival_ptr;
        if (::setjmp(ctx->uctx_) == 0) {
            ctx->flag_ = ST_READY;
            return;
        }

        auto ptr = (uintptr_t)ctx;
        context::entry((unsigned)(ptr >> 32), (unsigned)(ptr & 0xffffffffU));
        ::longjmp(ctx->pctx_, 1);
    }
#endif

  public:
    template <typename F>
    coroutine(F&& fn, size_t sz = COROUTINE_STACK_SIZE)
        : ctx_(std::make_unique<context>(sz))
    {
        if constexpr (std::is_invocable_v<F, const control&>) {
            ctx_->fn_ = coro_without_init(std::forward<F>(fn));
        } else if constexpr (std::is_invocable_v<F, const control&, co_arg_type&&>) {
            ctx_->fn_ = coro_with_init(std::forward<F>(fn));
        } else {
            static_assert(detail::always_false_v<F>, "invalid coroutine signature");
        }

#ifdef COROUTINE_USE_SETJMP
        [[maybe_unused]] trampoline _(ctx_.get());
#endif
    }

    coroutine() = default;
    coroutine(coroutine&&) noexcept = default;
    coroutine& operator=(coroutine&& rhs) noexcept
    {
        if (this != &rhs) {
            unwind();
            ctx_ = std::move(rhs.ctx_);
        }
        return *this;
    }
    ~coroutine() noexcept
    {
        unwind();
    }

    explicit operator bool() const noexcept
    {
        return ctx_ && ctx_->flag_ != ST_FINISHED;
    }

    co_gen_type resume(co_arg_type&& a = {})
    {
        if (!ctx_) {
            throw std::logic_error("coroutine: invalid context");
        }
        auto expected = ctx_->flag_.load();
        if (expected == ST_FINISHED) {
            throw std::logic_error("coroutine: already finished");
            // return std::nullopt;
        }
        if (expected == ST_RUNNING) {
            throw std::logic_error("coroutine: invalid state");
        }

        ctx_->arg_ = std::forward<co_arg_type>(a);
        if (expected != ST_UNWINDING &&
            !ctx_->flag_.compare_exchange_strong(expected, ST_RUNNING)) {
            throw std::system_error(EALREADY, std::generic_category(), "coroutine::resume");
        }

#ifdef COROUTINE_USE_SETJMP
        if (::setjmp(ctx_->pctx_) == 0) {
            ::longjmp(ctx_->uctx_, 1);
        }
#else
        if (::swapcontext(&ctx_->pctx_, &ctx_->uctx_) < 0) {
            ctx_->flag_ = expected;
            throw std::system_error(errno, std::generic_category(), "coroutine: swapcontext");
        }
#endif

        if (ctx_->exception_) {
            auto ep = std::move(ctx_->exception_);
            ctx_->exception_ = nullptr;
            std::rethrow_exception(ep);
        }

        if (ctx_->result_) {
            // on yield w/ value
            auto val = std::move(*ctx_->result_);
            ctx_->result_ = std::nullopt;
            return val;
        } else {
            // on yield w/o value, or on return
            return std::nullopt;
        }
    }

  private:
    std::unique_ptr<context> ctx_ = nullptr;

    void unwind() noexcept
    {
        if (ctx_) {
            auto expected = ctx_->flag_.load();
            assert(expected != ST_RUNNING);
            if (expected == ST_SUSPEND) {
                if (ctx_->flag_.compare_exchange_strong(expected, ST_UNWINDING)) {
                    try {
                        resume();
                    } catch (...) {
                        //
                    }
                }
            }
        }
    }
};

}  // namespace tbd

#endif
