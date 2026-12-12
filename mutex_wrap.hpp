#ifndef MUTEX_WRAP_HPP_
#define MUTEX_WRAP_HPP_

#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace tbd {

template <typename T, typename M = std::mutex>
class mutex_wrap
{
  protected:
    /************************************************************************
     * pin
     */
    struct pin
    {
        T data_;
        M mtx_;

        template <typename... Args>
        explicit pin(Args&&... args)
            : data_(std::forward<Args>(args)...)
        {
        }
    };

    /************************************************************************
     * guard
     */
    template <bool LockShared = false>
    class [[nodiscard]] guard
    {
        pin* pin_ = nullptr;
        std::conditional_t<LockShared, std::shared_lock<M>, std::unique_lock<M>> lock_;

        explicit guard(std::unique_ptr<pin>& p)
            : pin_(p.get())
            , lock_(p->mtx_)
        {
        }

        void assert_mutex_alive() const
        {
            if (!pin_) {
                throw std::logic_error("mutex_wrap: already moved away");
            }
        }

      public:
        guard(const guard&) = delete;
        guard& operator=(const guard&) = delete;
        guard(guard&& rhs) noexcept
            : pin_(std::exchange(rhs.pin_, nullptr))
            , lock_(std::move(rhs.lock_))
        {
        }
        guard& operator=(guard&& rhs) noexcept = delete;

        auto get() const
        {
            assert_mutex_alive();
            if constexpr (LockShared) {
                return std::addressof(std::as_const(pin_->data_));
            } else {
                return std::addressof(pin_->data_);
            }
        }

        auto operator->() const
        {
            return get();
        }

        auto& operator*() const
        {
            return *get();
        }

        friend class mutex_wrap<T, M>;
    };

    template <bool LockShared = false>
    static guard<LockShared> make_guard(std::unique_ptr<pin>& p)
    {
        return guard<LockShared>(p);
    }

    /************************************************************************
     * mutex_wrap
     */
    std::unique_ptr<pin> pin_ = nullptr;

    void assert_mutex_alive() const
    {
        if (!pin_) {
            throw std::logic_error("mutex_wrap: already moved away");
        }
    }

  public:
    template <typename... Args,
              std::enable_if_t<(... && !std::is_same_v<std::decay_t<Args>, mutex_wrap<T, M>>),
                               bool> = true>
    explicit mutex_wrap(Args&&... args)
        : pin_(std::make_unique<pin>(std::forward<Args>(args)...))
    {
    }

    explicit mutex_wrap(T&& data)
        : pin_(std::make_unique<pin>(std::forward<T>(data)))
    {
    }

    mutex_wrap(const mutex_wrap&) = delete;
    mutex_wrap& operator=(const mutex_wrap&) = delete;
    mutex_wrap(mutex_wrap&&) noexcept = default;
    mutex_wrap& operator=(mutex_wrap&&) noexcept = delete;

    virtual ~mutex_wrap() noexcept = default;

    [[nodiscard]] guard<> lock() &
    {
        assert_mutex_alive();
        return guard<>(pin_);
    }

    guard<> lock() && = delete;

    template <typename F, std::enable_if_t<std::is_invocable_v<F&&, T&>, bool> = true,
              typename R = std::invoke_result_t<std::decay_t<F&&>, T&>>
    R lock(F&& fn) &
    {
        static_assert(!std::is_reference_v<R>, "mutex_wrap::lock: reference return not allowed");
        assert_mutex_alive();
        std::lock_guard lk(pin_->mtx_);
        return std::invoke(std::forward<F>(fn), pin_->data_);
    }

    template <typename F>
    void lock(F&&) && = delete;

    [[nodiscard]] M& native_mutex() &
    {
        assert_mutex_alive();
        return pin_->mtx_;
    }

    M& native_mutex() && = delete;
};

template <typename T>
class rwlock_wrap : public mutex_wrap<T, std::shared_mutex>
{
    using M = std::shared_mutex;
    using shared_guard = typename mutex_wrap<T, M>::template guard<true>;

  public:
    template <
        typename... Args,
        std::enable_if_t<(... && !std::is_same_v<std::decay_t<Args>, rwlock_wrap<T>>), bool> = true>
    explicit rwlock_wrap(Args&&... args)
        : mutex_wrap<T, M>(std::forward<Args>(args)...)
    {
    }

    explicit rwlock_wrap(T&& data)
        : mutex_wrap<T, M>(std::forward<T>(data))
    {
    }

    [[nodiscard]] shared_guard lock_shared() &
    {
        this->assert_mutex_alive();
        return this->template make_guard<true>(this->pin_);
    }

    shared_guard lock_shared() && = delete;

    template <typename F, std::enable_if_t<std::is_invocable_v<F&&, const T&>, bool> = true,
              typename R = std::invoke_result_t<std::decay_t<F&&>, const T&>>
    R lock_shared(F&& fn) &
    {
        this->assert_mutex_alive();
        std::shared_lock<M> lk(this->pin_->mtx_);
        return std::invoke(std::forward<F>(fn), std::as_const(this->pin_->data_));
    }

    template <typename F>
    void lock_shared(F&&) && = delete;
};

}  // namespace tbd

#endif
