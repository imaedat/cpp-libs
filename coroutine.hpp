#ifndef COROUTINE_HPP_
#define COROUTINE_HPP_

#ifdef COROUTINE_USE_SETJMP
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 0
#include <csignal>
#include <setjmp.h>
#else
#include <ucontext.h>
#endif

#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#ifdef COROUTINE_USE_SETJMP
#include <mutex>
#endif
#include <optional>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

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

#ifdef COROUTINE_USE_SETJMP
inline std::mutex mtx_;
#endif
}  // namespace detail

template <typename G = detail::co_null_type, typename A = detail::co_null_type>
class coroutine_env
{
    using co_gen_type = std::optional<G>;
    using co_arg_type = std::optional<A>;
    inline static constexpr unsigned char MAGIC[] = {0x7f, 'C', 'O', 'E'};

    struct state;
    class context
    {
      public:
        co_arg_type yield(co_gen_type&& g = {}) const
        {
            assert_state();
            state_->result_ = std::forward<co_gen_type>(g);
#ifdef COROUTINE_USE_SETJMP
            if (::setjmp(state_->uctx_) == 0) {
                ::longjmp(*state_->env_->uctx_, 1);
            }
#else
            if (::swapcontext(&state_->uctx_, state_->env_->uctx_) < 0) {
                throw std::system_error(errno, std::generic_category(), "context: swapcontext");
            }
#endif
            if (state_->need_unwind_) {
                throw detail::coroutine_unwind{};
            }
            return std::move(state_->arg_);
        }

        co_arg_type operator()(co_gen_type&& g = {}) const
        {
            return yield(std::forward<co_gen_type>(g));
        }

        [[noreturn]] void exit(co_gen_type&& g = {}) const
        {
            assert_state();
            state_->result_ = std::forward<co_gen_type>(g);
            throw detail::coroutine_unwind{};
        }

      private:
        state* state_ = nullptr;

        explicit context(state* state) noexcept
            : state_(state)
        {
        }

        void assert_state() const
        {
            if (!state_) {
                throw std::logic_error("context: invalid state");
            }
            if (!state_->env_ || std::memcmp(state_->env_, MAGIC, sizeof(MAGIC)) != 0) {
                throw std::logic_error("context: env expired");
            }
        }

        friend class state;
    };  // context

    using coro_without_init = std::function<void(const context&)>;
    using coro_with_init = std::function<void(const context&, co_arg_type&&)>;
    using coro_fn = std::variant<coro_without_init, coro_with_init>;

    class stack
    {
      public:
        explicit stack(size_t sz)
            : pagesz_(::sysconf(_SC_PAGE_SIZE))
            , size_((sz + pagesz_ - 1) & ~(pagesz_ - 1))  // align
        {
            auto* p = ::mmap(nullptr, pagesz_ + size_, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) {
                throw std::system_error(errno, std::generic_category(), "stack: mmap");
            }
            base_ = (char*)p;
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
    };

    struct state
    {
        coro_fn fn_;
        stack stack_;
        coroutine_env<G, A>* env_ = nullptr;
        bool need_unwind_ = false;
#ifdef COROUTINE_USE_SETJMP
        stack_t ss_;
        jmp_buf uctx_;
        volatile sig_atomic_t finished_ = 1;
#else
        ucontext_t uctx_;
        int finished_ = 0;
#endif
        co_arg_type arg_;
        co_gen_type result_;
        std::exception_ptr exception_;

        state(coro_fn&& fn, size_t ss, coroutine_env<G, A>* env)
            : fn_(std::forward<coro_fn>(fn))
            , stack_(ss)
            , env_(env)
            , need_unwind_(false)
        {
#ifdef COROUTINE_USE_SETJMP
            ss_.ss_sp = stack_.data();
            ss_.ss_size = stack_.size();
            ss_.ss_flags = 0;
#else
            if (::getcontext(&uctx_) < 0) {
                throw std::system_error(errno, std::generic_category(), "state: getcontext");
            }

            uctx_.uc_stack.ss_sp = stack_.data();
            uctx_.uc_stack.ss_size = stack_.size();
            uctx_.uc_link = env_->uctx_;
            auto ptr = (uintptr_t)this;
            ::makecontext(&uctx_, (void (*)()) & entry, 2, (unsigned)(ptr >> 32),
                          (unsigned)(ptr & 0xffffffffU));
#endif
        }

        state(const state&) = delete;
        state& operator=(const state&) = delete;
        state(state&&) = delete;
        state& operator=(state&&) = delete;

        static void entry(unsigned hi, unsigned lo) noexcept
        {
            auto* state = (coroutine_env<G, A>::state*)(((uintptr_t)hi << 32) | lo);
            try {
                if (auto fn = std::get_if<coro_without_init>(&state->fn_)) {
                    (*fn)(context(state));
                } else if (auto fn = std::get_if<coro_with_init>(&state->fn_)) {
                    (*fn)(context(state), std::move(state->arg_));
                }
            } catch (const detail::coroutine_unwind&) {
                // nop
            } catch (...) {
                state->exception_ = std::current_exception();
            }
            state->finished_ = 1;
        }
    };  // state

  public:
    class coroutine
    {
      public:
        coroutine() = default;
        coroutine(coroutine&&) noexcept = default;
        coroutine& operator=(coroutine&& rhs) noexcept
        {
            if (this != &rhs) {
                unwind_();
                state_ = std::move(rhs.state_);
            }
            return *this;
        }
        ~coroutine() noexcept
        {
            unwind_();
        }

        explicit operator bool() const noexcept
        {
            return state_ && !state_->finished_;
        }

        co_gen_type resume(co_arg_type&& a = {})
        {
            if (!state_) {
                throw std::logic_error("coroutine: invalid state");
            }
            if (!state_->env_ || std::memcmp(state_->env_, MAGIC, sizeof(MAGIC)) != 0) {
                throw std::logic_error("coroutine: env expired");
            }

            if (state_->finished_) {
                assert(!state_->finished_);
                return std::nullopt;
            }

            state_->arg_ = std::forward<co_arg_type>(a);
#ifdef COROUTINE_USE_SETJMP
            if (::setjmp(*state_->env_->uctx_) == 0) {
                ::longjmp(state_->uctx_, 1);
            }
#else
            if (::swapcontext(state_->env_->uctx_, &state_->uctx_) < 0) {
                throw std::system_error(errno, std::generic_category(), "coroutine: swapcontext");
            }
#endif

            if (state_->exception_) {
                auto ep = std::move(state_->exception_);
                state_->exception_ = nullptr;
                std::rethrow_exception(ep);
            }

            if (state_->result_) {
                // on yield w/ value
                auto val = std::move(*state_->result_);
                state_->result_ = std::nullopt;
                return val;
            } else {
                // on yield w/o value, or on return
                return std::nullopt;
            }
        }

      private:
        std::unique_ptr<state> state_ = nullptr;

        coroutine(coro_fn&& fn, size_t ss, coroutine_env<G, A>* env)
            : state_(std::make_unique<state>(std::forward<coro_fn>(fn), ss, env))
        {
        }

        void unwind_() noexcept
        {
            if (*this) {
                state_->need_unwind_ = true;
                try {
                    resume();
                } catch (...) {
                    //
                }
            }
        }

        friend class coroutine_env<G, A>;
    };  // coroutine

    /************************************************************************
     * coroutine_env
     */
  private:
    unsigned char magic_[4];
#ifdef COROUTINE_USE_SETJMP
    jmp_buf* uctx_ = nullptr;  // move safety
#else
    ucontext_t* uctx_ = nullptr;  // move safety
#endif

  public:
    coroutine_env()
#ifdef COROUTINE_USE_SETJMP
        : uctx_((jmp_buf*)std::malloc(sizeof(*uctx_)))
#else
        : uctx_((ucontext_t*)std::malloc(sizeof(ucontext_t)))
#endif
    {
        if (!uctx_) {
            throw std::system_error(errno, std::generic_category(), "coroutine_env: malloc");
        }
        std::memcpy(magic_, MAGIC, sizeof(magic_));
    }

    coroutine_env(const coroutine_env&) = delete;
    coroutine_env& operator=(const coroutine_env&) = delete;
    coroutine_env(coroutine_env&& rhs) noexcept
        : uctx_(std::exchange(rhs.uctx_, nullptr))
    {
        std::memcpy(&magic_, &rhs.magic_, sizeof(magic_));
        ::explicit_bzero(&rhs.magic_, sizeof(rhs.magic_));
    }
    coroutine_env& operator=(coroutine_env&& rhs) noexcept
    {
        if (this != &rhs) {
            if (uctx_) {
                std::free(uctx_);
            }
            std::memcpy(&magic_, &rhs.magic_, sizeof(magic_));
            ::explicit_bzero(&rhs.magic_, sizeof(rhs.magic_));
            uctx_ = std::exchange(rhs.uctx_, nullptr);
        }
        return *this;
    }

    ~coroutine_env() noexcept
    {
        if (uctx_) {
            std::free(uctx_);
            uctx_ = nullptr;
        }
        ::explicit_bzero(magic_, sizeof(magic_));
    }

    template <typename F>
    coroutine spawn(F&& fn, size_t ss = COROUTINE_STACK_SIZE) &
    {
        coroutine co;
        if constexpr (std::is_invocable_v<F, const context&>) {
            co = coroutine(coro_without_init(std::forward<F>(fn)), ss, this);
        } else if constexpr (std::is_invocable_v<F, const context&, co_arg_type&&>) {
            co = coroutine(coro_with_init(std::forward<F>(fn)), ss, this);
        } else {
            static_assert(detail::always_false_v<F>, "invalid coroutine signature");
        }

#ifdef COROUTINE_USE_SETJMP
        [[maybe_unused]] trampoline _(co);
#endif
        return co;
    }

    template <typename F>
    coroutine spawn(F&& fn, size_t ss = COROUTINE_STACK_SIZE) && = delete;

#ifdef COROUTINE_USE_SETJMP
  private:
    struct trampoline
    {
        std::lock_guard<std::mutex> lk_;
        sigset_t oldset_;
        stack_t oss_ = {};
        struct sigaction oldact_ = {};
        bool sigmask_ = false;
        bool altstack_ = false;
        bool action_ = false;

        explicit trampoline(const coroutine& co)
            : lk_(detail::mtx_)
        {
            sigset_t set;
            ::sigemptyset(&set);
            ::sigaddset(&set, SIGURG);
            if (auto err = ::pthread_sigmask(SIG_BLOCK, &set, &oldset_); err > 0) {
                restore(err, "pthread_sigmask");
            }
            sigmask_ = true;

            if (::sigaltstack(&co.state_->ss_, &oss_) < 0) {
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
            sv.sival_ptr = co.state_.get();
            if (auto err = ::pthread_sigqueue(::pthread_self(), SIGURG, sv); err > 0) {
                restore(err, "pthread_sigqueue");
            }
            sigset_t mask = oldset_;
            ::sigdelset(&mask, SIGURG);
            while (co.state_->finished_) {
                ::sigsuspend(&mask);
            }
        }
        ~trampoline() noexcept
        {
            restore();
        }
        void restore(int err = 0, const char* fn = "")
        {
            if (altstack_) {
                if (::sigaltstack(&oss_, nullptr) == 0) {
                    altstack_ = false;
                } else if (err == 0) {
                    err = errno;
                }
            }
            if (action_) {
                if (::sigaction(SIGURG, &oldact_, nullptr) == 0) {
                    action_ = false;
                } else if (err == 0) {
                    err = errno;
                }
            }
            if (sigmask_) {
                if (auto e = ::pthread_sigmask(SIG_SETMASK, &oldset_, nullptr); e == 0) {
                    sigmask_ = false;
                } else if (err == 0) {
                    err = e;
                }
            }
            if (err > 0 && *fn != '\0') {
                throw std::system_error(err, std::generic_category(), fn);
            }
        }
    };

    static void save_context(int signum, siginfo_t* si, void*)
    {
        assert(signum == SIGURG);

        auto* state = (coroutine_env<G, A>::state*)si->si_value.sival_ptr;
        if (::setjmp(state->uctx_) == 0) {
            state->finished_ = 0;
            return;
        }

        auto ptr = (uintptr_t)state;
        state::entry((unsigned)(ptr >> 32), (unsigned)(ptr & 0xffffffffU));
        if (!state->env_ || std::memcmp(state->env_, MAGIC, sizeof(MAGIC)) != 0) {
            throw std::logic_error("coroutine_env: env expired");
        }

        ::longjmp(*state->env_->uctx_, 1);
    }
#endif
};

using coro_env = coroutine_env<detail::co_null_type, detail::co_null_type>;
using coroutine = coro_env::coroutine;

}  // namespace tbd

#endif
