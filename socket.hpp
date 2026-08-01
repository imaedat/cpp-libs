/*
 * This code uses OpenSSL, which is licensed under the Apache License 2.0.
 * See https://openssl-library.org/source/license/index.html for details.
 */
#ifndef SOCKET_HPP_
#define SOCKET_HPP_

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef SOCKET_USE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#ifdef SOCKET_VERBOSE
#include <stdio.h>
#include <sys/syscall.h>
#endif

#include <algorithm>
#include <cassert>
#include <chrono>
#include <memory>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace tbd {

#define THROW_SYSERR(e, f) throw std::system_error((e), std::generic_category(), (f))

#define TBD_SYSCALL(func, ...)                                                                     \
    ({                                                                                             \
        int ret = func(__VA_ARGS__);                                                               \
        if (ret < 0) {                                                                             \
            THROW_SYSERR(errno, #func);                                                            \
        }                                                                                          \
        ret;                                                                                       \
    })

#define THROW_SSLERR(f)                                                                            \
    throw std::runtime_error(std::string(f) + " " + ::ERR_error_string(::ERR_get_error(), nullptr));

/****************************************************************************
 * Resolver
 */
#define SOCKET_USE_GETADDRINFO
class resolver
{
  public:
    static resolver& get_instance() noexcept
    {
        static resolver instance_;
        return instance_;
    }

    /**
     * DNS forward lookup
     */
    int64_t lookup(std::string_view host) const noexcept
    {
        struct in_addr addr = {};
        if (::inet_pton(AF_INET, host.data(), &addr) > 0) {
            return addr.s_addr;
        }

        auto it = host_addrs_.find(std::string(host));
        if (it != host_addrs_.cend()) {
            return ::inet_addr(it->second.c_str());
        }

        // 本当は名前引きの処理がブロックするので良くない
#ifdef SOCKET_USE_GETADDRINFO
        struct addrinfo hints = {}, *result = nullptr;
        hints.ai_family = AF_INET;
        auto err = ::getaddrinfo(host.data(), nullptr, &hints, &result);
        if (err == 0 && result) {
            uint32_t ipaddr = ((struct sockaddr_in*)result->ai_addr)->sin_addr.s_addr;
            ::freeaddrinfo(result);
            return ipaddr;
        }
#else
        struct hostent ret, *result = nullptr;
        char buf[1024] = {0};
        [[maybe_unused]] int h_errnop;
        int err = ::gethostbyname_r(host.data(), &ret, buf, sizeof(buf), &result, &h_errnop);
        if (err == 0 && result) {
            return *(uint32_t*)result->h_addr_list[0];
        }
#endif

        return -ENOENT;
    }

    /**
     * DNS reverse lookup
     */
    std::string reverse_lookup(std::string_view ipaddr) const noexcept
    {
        auto it = std::find_if(host_addrs_.cbegin(), host_addrs_.cend(),
                               [&ipaddr](const auto& kv) { return kv.second == ipaddr; });
        if (it != host_addrs_.cend()) {
            return it->first;
        }

        struct sockaddr_in addr = {};
        char host[NI_MAXHOST] = {0};
        if (::inet_pton(AF_INET, ipaddr.data(), &addr.sin_addr) != 1) {
            return "";
        }
        addr.sin_family = AF_INET;
        if (::getnameinfo((struct sockaddr*)&addr, sizeof(addr), host, sizeof(host), nullptr, 0,
                          0) != 0) {
            return "";
        }

        return host;
    }

    void clear_entries() noexcept
    {
        host_addrs_.clear();
    }

    void add_entry(std::string_view host, std::string_view addr)
    {
        host_addrs_.emplace(host, addr);
    }

  private:
    // { hostname => ipaddr }
    std::unordered_map<std::string, std::string> host_addrs_;

    resolver() noexcept = default;
};

class endpoint
{
    std::string addr_{};
    uint16_t port_ = 0;

  public:
    endpoint(const std::string& a, uint16_t p)
        : addr_(a)
        , port_(p)
    {
    }

    std::string address() const noexcept
    {
        return addr_;
    }

    uint16_t port() const noexcept
    {
        return port_;
    }

    std::string to_string() const
    {
        return addr_ + ":" + std::to_string(port_);
    }
};

class io_result
{
    std::error_code ec_{};
    size_t nbytes_ = 0;

  public:
    explicit io_result(int err = 0, size_t n = 0)
        : ec_(err, std::generic_category())
        , nbytes_(n)
    {
    }

    explicit operator bool() const noexcept
    {
        return !bool(ec_);
    }

    int code() const noexcept
    {
        return ec_.value();
    }

    std::string message() const
    {
        return ec_.message();
    }

    size_t nbytes() const noexcept
    {
        return nbytes_;
    }

    bool would_block() const noexcept
    {
        return ec_.value() == EAGAIN || ec_.value() == EWOULDBLOCK || ec_.value() == ENOBUFS;
    }
};

class tcp_server;

namespace detail {

/****************************************************************************
 * base class
 */
class socket_base
{
  public:
    socket_base(const socket_base&) = delete;
    socket_base& operator=(const socket_base&) = delete;
    socket_base(socket_base&& rhs) noexcept
        : raw_fd_(std::exchange(rhs.raw_fd_, -1))
    {
    }
    socket_base& operator=(socket_base&& rhs) noexcept
    {
        if (this != &rhs) {
            close();
            raw_fd_ = std::exchange(rhs.raw_fd_, -1);
        }
        return *this;
    }

    virtual ~socket_base() noexcept
    {
        close();
    }

    virtual void close() noexcept
    {
        if (raw_fd_ >= 0) {
            ::shutdown(raw_fd_, SHUT_RDWR);
            ::close(raw_fd_);
            raw_fd_ = -1;
        }
    }

    int release() noexcept
    {
        return std::exchange(raw_fd_, -1);
    }

    virtual int handle() const noexcept
    {
        return raw_fd_;
    }

    int operator*() const noexcept
    {
        return handle();
    }

    explicit operator bool() const noexcept
    {
        return handle() >= 0;
    }

    int set_nonblock(bool set = true) const
    {
        int old_flags = TBD_SYSCALL(::fcntl, handle(), F_GETFL);
        if ((set && !(old_flags & O_NONBLOCK)) || (!set && (old_flags & O_NONBLOCK))) {
            TBD_SYSCALL(::fcntl, handle(), F_SETFL,
                        (set ? (old_flags | O_NONBLOCK) : (old_flags & ~O_NONBLOCK)));
        }
        return old_flags;
    }

    void bind(std::string_view ipaddr, uint16_t port = 0) const
    {
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        if (ipaddr.empty()) {
            addr.sin_addr.s_addr = INADDR_ANY;
        } else if (::inet_pton(AF_INET, ipaddr.data(), &addr.sin_addr) < 0) {
            THROW_SYSERR(errno, "inet_pton");
        }
        addr.sin_port = ::htons(port);
        TBD_SYSCALL(::bind, handle(), (const struct sockaddr*)&addr, sizeof(addr));
    }

    void setsockopt(int so_optname, int val) const
    {
        setsockopt_(SOL_SOCKET, so_optname, val);
    }

    void settcpopt(int tcp_optname, int val) const
    {
        setsockopt_(IPPROTO_TCP, tcp_optname, val);
    }

    endpoint local_endpoint() const
    {
        struct sockaddr_in addr;
        socklen_t addrlen = sizeof(addr);
        TBD_SYSCALL(::getsockname, handle(), (struct sockaddr*)&addr, &addrlen);
        char addr_s[INET_ADDRSTRLEN] = {0};
        if (!::inet_ntop(AF_INET, &addr.sin_addr, addr_s, sizeof(addr_s))) {
            THROW_SYSERR(errno, "inet_ntop");
        }
        return {addr_s, ::ntohs(addr.sin_port)};
    }

  protected:
    int raw_fd_ = -1;

    socket_base() noexcept = default;

    bool is_readable() const
    {
        return poll_(POLLIN | POLLRDHUP);
    }

    bool wait_readable(int timeout_ms = -1) const
    {
        return poll_(POLLIN | POLLRDHUP, timeout_ms);
    }

    bool is_writable() const
    {
        return poll_(POLLOUT);
    }

    bool wait_writable(int timeout_ms = -1) const
    {
        return poll_(POLLOUT, timeout_ms);
    }

  private:
    void setsockopt_(int level, int optname, int val) const
    {
        TBD_SYSCALL(::setsockopt, handle(), level, optname, &val, (socklen_t)sizeof(val));
    }

    bool poll_(int events, int timeout_ms = 0) const
    {
        struct pollfd fds = {};
        fds.fd = handle();
        fds.events = events;
        fds.revents = 0;
        int nfds = TBD_SYSCALL(::poll, &fds, 1, timeout_ms);
        if (fds.revents & POLLNVAL) {
            THROW_SYSERR(EINVAL, "poll");
        }
        return nfds >= 1;
    }
};

/****************************************************************************
 * read/write interface
 */
class io_socket_concept : virtual public socket_base
{
  public:
    io_socket_concept(io_socket_concept&& rhs) noexcept
        : socket_base(std::move(rhs))
    {
    }
    io_socket_concept& operator=(io_socket_concept&& rhs) noexcept
    {
        if (this != &rhs) {
            socket_base::operator=(std::move(rhs));
        }
        return *this;
    }

    virtual endpoint remote_endpoint() const = 0;
    virtual io_result recv_nb(void* buf, size_t size) const noexcept = 0;
    virtual io_result recv_some(void* buf, size_t size, int timeout_ms = -1) const = 0;
    virtual io_result recv(void* buf, size_t size, int timeout_ms = -1) const = 0;
    virtual io_result send_nb(const void* buf, size_t size) const noexcept = 0;
    virtual io_result send_nb(std::string_view msg) const noexcept = 0;
    virtual io_result send(const void* buf, size_t size) const = 0;
    virtual io_result send(std::string_view msg) const = 0;

  protected:
    io_socket_concept() noexcept = default;
};

/****************************************************************************
 * issue IO with Handle
 */
template <typename Handle>
class io_socket_model : virtual public io_socket_concept
{
  public:
    io_socket_model(io_socket_model&& rhs) noexcept
        : socket_base(std::move(rhs))
        , read_fn_(std::exchange(rhs.read_fn_, nullptr))
        , write_fn_(std::exchange(rhs.write_fn_, nullptr))
    {
    }
    io_socket_model& operator=(io_socket_model&& rhs) noexcept
    {
        if (this != &rhs) {
            io_socket_concept::operator=(std::move(rhs));
            read_fn_ = std::exchange(rhs.read_fn_, nullptr);
            write_fn_ = std::exchange(rhs.write_fn_, nullptr);
        }
        return *this;
    }

    endpoint remote_endpoint() const override
    {
        struct sockaddr_in addr;
        socklen_t addrlen = sizeof(addr);
        TBD_SYSCALL(::getpeername, handle(), (struct sockaddr*)&addr, &addrlen);
        char addr_s[INET_ADDRSTRLEN] = {0};
        if (!::inet_ntop(AF_INET, &addr.sin_addr, addr_s, sizeof(addr_s))) {
            THROW_SYSERR(errno, "inet_ntop");
        }
        return {addr_s, ntohs(addr.sin_port)};
    }

    io_result recv_nb(void* buf, size_t size) const noexcept override
    {
        return handle_error(read_fn_(io_handle(), buf, size));
    }

  private:
    io_result recv_(void* buf, size_t size, int timeout_ms = -1, bool some = false) const
    {
        using namespace std::chrono;
        ssize_t wants = size;
        int remains = timeout_ms;
        char* p = (char*)buf;
        while (wants > 0) {
            auto start = steady_clock::now();
            if (!wait_readable(remains)) {
                return io_result(ETIMEDOUT);
            }
            auto ret = recv_nb(p, wants);
            if ((!ret && !ret.would_block()) || (some && ret && ret.nbytes() > 0)) {
                return ret;
            }
            assert((size_t)wants >= ret.nbytes());
            wants -= ret.nbytes();
            p += ret.nbytes();
            auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start).count();
            remains = (timeout_ms < 0) ? -1 : (int)std::max(remains - elapsed, 0L);
        }

        errno = 0;
        return handle_error(p - (char*)buf);
    }

  public:
    io_result recv_some(void* buf, size_t size, int timeout_ms = -1) const override
    {
        return recv_(buf, size, timeout_ms, true);
    }

    io_result recv(void* buf, size_t size, int timeout_ms = -1) const override
    {
        return recv_(buf, size, timeout_ms, false);
    }

    io_result send_nb(const void* buf, size_t size) const noexcept override
    {
        auto n = write_fn_(io_handle(), buf, size);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            errno = ENOBUFS;
        }
        return handle_error(n);
    }

    io_result send_nb(std::string_view msg) const noexcept override
    {
        return send_nb(msg.data(), msg.size());
    }

    io_result send(const void* buf, size_t size) const override
    {
        auto* p = (const char*)buf;
        long remains = size;
        while (remains > 0) {
            auto ret = send_nb(p, remains);
            if (!ret && !ret.would_block()) {
                return ret;
            }
            if (ret) {
                p += ret.nbytes();
                remains -= ret.nbytes();
            } else {
                wait_writable();
            }
        }
        return io_result(0, size);
    }

    io_result send(std::string_view msg) const override
    {
        return send(msg.data(), msg.size());
    }

  protected:
    ssize_t (*read_fn_)(Handle, void*, size_t) = nullptr;
    ssize_t (*write_fn_)(Handle, const void*, size_t) = nullptr;

    io_socket_model(ssize_t (*rfn)(Handle, void*, size_t),
                    ssize_t (*wfn)(Handle, const void*, size_t)) noexcept
        : read_fn_(rfn)
        , write_fn_(wfn)
    {
    }

    virtual Handle io_handle() const noexcept = 0;

    virtual io_result handle_error(ssize_t nbytes) const noexcept
    {
        if (nbytes > 0) {
            return io_result(0, nbytes);
        }
        if (nbytes == 0) {
            return io_result(ENOENT);
        }
        return io_result(errno);
    }
};

/****************************************************************************
 * TCP socket, issue IO with Handle = int (read, write)
 */
class tcp_socket : public io_socket_model<int>
{
  public:
    tcp_socket(tcp_socket&& rhs) noexcept
        : socket_base(std::move(rhs))
        , io_socket_model<int>(std::move(rhs))
    {
    }
    tcp_socket& operator=(tcp_socket&& rhs) noexcept
    {
        if (this != &rhs) {
            socket_base::operator=(std::move(rhs));
            io_socket_model<int>::operator=(std::move(rhs));
        }
        return *this;
    }

  protected:
    tcp_socket() noexcept
        : io_socket_model<int>(::read, ::write)
    {
    }

    explicit tcp_socket(int fd) noexcept
        : tcp_socket()
    {
        raw_fd_ = fd;
    }

    int io_handle() const noexcept override
    {
        return handle();
    }

    friend class tbd::tcp_server;
};
}  // namespace detail

/****************************************************************************
 * type erasure
 */
class io_socket
{
  public:
    io_socket() = default;

    template <typename Handle>
    explicit io_socket(std::unique_ptr<detail::io_socket_model<Handle>>& new_sock)
        : impl_(std::move(new_sock))
    {
    }

    io_result recv_nb(void* buf, size_t size) const noexcept
    {
        return impl_->recv_nb(buf, size);
    }
    io_result recv_some(void* buf, size_t size, int timeout_ms = -1) const
    {
        return impl_->recv_some(buf, size, timeout_ms);
    }
    io_result recv(void* buf, size_t size, int timeout_ms = -1) const
    {
        return impl_->recv(buf, size, timeout_ms);
    }
    io_result send_nb(const void* buf, size_t size) const noexcept
    {
        return impl_->send_nb(buf, size);
    }
    io_result send_nb(std::string_view msg) const noexcept
    {
        return impl_->send_nb(msg);
    }
    io_result send(const void* buf, size_t size) const
    {
        return impl_->send(buf, size);
    }
    io_result send(std::string_view msg) const
    {
        return impl_->send(msg);
    }

    void close() noexcept
    {
        impl_->close();
    }
    int release() noexcept
    {
        return impl_->release();
    }
    int handle() const noexcept
    {
        return impl_->handle();
    }
    int operator*() const noexcept
    {
        return impl_->handle();
    }
    explicit operator bool() const noexcept
    {
        return impl_ && impl_->operator bool();
    }
    int set_nonblock(bool set = true) const
    {
        return impl_->set_nonblock(set);
    }
    void bind(std::string_view ipaddr, uint16_t port = 0) const
    {
        impl_->bind(ipaddr, port);
    }
    void setsockopt(int so_optname, int val) const
    {
        impl_->setsockopt(so_optname, val);
    }
    void settcpopt(int tcp_optname, int val) const
    {
        impl_->settcpopt(tcp_optname, val);
    }
    endpoint local_endpoint() const
    {
        return impl_->local_endpoint();
    }
    endpoint remote_endpoint() const
    {
        return impl_->remote_endpoint();
    }

  private:
    std::unique_ptr<detail::io_socket_concept> impl_ = nullptr;
};

/****************************************************************************
 * connect interface
 */
class connector : virtual public detail::io_socket_concept
{
  public:
    connector(connector&& rhs) noexcept
        : detail::io_socket_concept(std::move(rhs))
    {
    }
    connector& operator=(connector&& rhs) noexcept
    {
        if (this != &rhs) {
            detail::io_socket_concept::operator=(std::move(rhs));
        }
        return *this;
    }

    virtual void connect(int timeout_ms = -1) = 0;
    virtual io_result connect_nb() = 0;

  protected:
    connector() noexcept = default;
};

/****************************************************************************
 * accept interface
 */
class acceptor : virtual public detail::socket_base
{
  public:
    acceptor(acceptor&& rhs) noexcept
        : detail::socket_base(std::move(rhs))
    {
    }
    acceptor& operator=(acceptor&& rhs) noexcept
    {
        if (this != &rhs) {
            detail::socket_base::operator=(std::move(rhs));
        }
        return *this;
    }

    virtual io_socket accept(int timeout_ms = -1) = 0;
    virtual io_socket accept_nb() = 0;

  protected:
    acceptor() noexcept = default;
};

// tcp_client --------------------------------------------------------------
class tcp_client
    : public detail::tcp_socket
    , public connector
{
  public:
    tcp_client(std::string_view peer, uint16_t port)
        : peer_(peer)
        , port_(port)
    {
        reset();
    }

    int reset()
    {
        close();
        conn_state_ = state::unresolved;
        return (raw_fd_ = TBD_SYSCALL(::socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0));
    }

    // blocking connect
    void connect(int timeout_ms = -1) override
    {
        if (!connect_nb()) {
            if (!wait_writable(timeout_ms)) {
                THROW_SYSERR(ETIMEDOUT, "connect");
            }
            check_last_error();
            conn_state_ = state::connected;
        }
    }

    // non-blocking connect
    io_result connect_nb() override
    {
        switch (conn_state_) {
        case state::unresolved: {
            if (int err = connect_(); (err != 0 && err != EINPROGRESS)) {
                THROW_SYSERR(err, "connect");
            }
            conn_state_ = state::connecting;
            [[fallthrough]];
        }
        case state::connecting: {
            try {
                if (!is_writable()) {
                    return io_result(ENOBUFS);
                }
                check_last_error();
                conn_state_ = state::connected;
            } catch (...) {
                reset();
                throw;
            }
            [[fallthrough]];
        }
        default:
            return io_result();
        }
    }

  private:
    std::string peer_;
    uint16_t port_;
    enum class state
    {
        unresolved = 0,
        unconnected,
        connecting,
        connected,
    } conn_state_{state::unresolved};

    int connect_() const noexcept
    {
        auto ipaddr = resolver::get_instance().lookup(peer_);
        if (ipaddr < 0) {
            return -(ipaddr);
        }

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port_);
        addr.sin_addr.s_addr = (uint32_t)ipaddr;

        int rv = ::connect(handle(), (const struct sockaddr*)&addr, sizeof(addr));
        return (rv == 0) ? 0 : errno;
    }

    void check_last_error()
    {
        int err;
        socklen_t len = sizeof(err);
        TBD_SYSCALL(::getsockopt, handle(), SOL_SOCKET, SO_ERROR, &err, &len);
        if (err > 0) {
            conn_state_ = state::unresolved;
            THROW_SYSERR(err, "connect");
        }
    }
};

// tcp_server --------------------------------------------------------------
class tcp_server : public acceptor
{
  public:
    tcp_server(std::string_view addr, uint16_t port, int backlog = 1024)
    {
        try {
            raw_fd_ = TBD_SYSCALL(::socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            setsockopt(SO_REUSEADDR, 1);
            bind(addr, port);
            TBD_SYSCALL(::listen, handle(), backlog);
        } catch (...) {
            close();
            throw;
        }
    }

    explicit tcp_server(uint16_t port, int backlog = 1024)
        : tcp_server("", port, backlog)
    {
    }

    // blocking accept
    io_socket accept(int timeout_ms = -1) override
    {
        if (!wait_readable(timeout_ms)) {
            THROW_SYSERR(ETIMEDOUT, "accept");
        }
        int new_fd = accept_();
        if (new_fd < 0) {
            THROW_SYSERR(-new_fd, "accept");
        }

        std::unique_ptr<detail::io_socket_model<int>> new_tcp =
            std::make_unique<detail::tcp_socket>(detail::tcp_socket(new_fd));
        return io_socket(new_tcp);
    }

    // non-blocking accept
    io_socket accept_nb() override
    {
        int new_fd = accept_();
        if (new_fd < 0) {
            int err = -new_fd;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                return io_socket();
            }
            THROW_SYSERR(err, "accept");
        }

        std::unique_ptr<detail::io_socket_model<int>> new_tcp =
            std::make_unique<detail::tcp_socket>(detail::tcp_socket(new_fd));
        return io_socket(new_tcp);
    }

  private:
    int accept_() const
    {
        struct sockaddr_in peer;
        socklen_t addrlen = sizeof(peer);
        int new_fd = ::accept4(handle(), (struct sockaddr*)&peer, &addrlen, SOCK_NONBLOCK);
        return (new_fd >= 0) ? new_fd : -errno;
    }
};

#ifdef SOCKET_USE_OPENSSL
/****************************************************************************
 * SSL/TLS objects
 */
class ssl;

/**
 * shareable SSL_CTX
 */
class ssl_ctx
{
  public:
    explicit ssl_ctx(bool is_server = false)
    {
        if (!(ctx_ = ::SSL_CTX_new(is_server ? ::TLS_server_method() : ::TLS_client_method()))) {
            THROW_SSLERR("SSL_CTX_new");
        }

        ::SSL_CTX_set_default_verify_paths(ctx_);
        ::SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
        ::SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
    }

    // copyable
    ssl_ctx(const ssl_ctx& rhs) noexcept
        : ctx_(rhs.ctx_)
    {
        if (ctx_) {
            ::SSL_CTX_up_ref(ctx_);
        }
    }
    ssl_ctx& operator=(const ssl_ctx& rhs) noexcept
    {
        if (this != &rhs) {
            free_ctx();
            ctx_ = rhs.ctx_;
            if (ctx_) {
                ::SSL_CTX_up_ref(ctx_);
            }
        }
        return *this;
    }
    // movable
    ssl_ctx(ssl_ctx&& rhs) noexcept
        : ctx_(std::exchange(rhs.ctx_, nullptr))
    {
    }
    ssl_ctx& operator=(ssl_ctx&& rhs) noexcept
    {
        if (this != &rhs) {
            free_ctx();
            ctx_ = std::exchange(rhs.ctx_, nullptr);
        }
        return *this;
    }

    ~ssl_ctx() noexcept
    {
        free_ctx();
    }

    SSL_CTX* get() const noexcept
    {
        return ctx_;
    }
    SSL_CTX* operator->() const noexcept
    {
        return get();
    }
    SSL_CTX& operator*() const noexcept
    {
        return *get();
    }

    void load_certificate(std::string_view certfile, std::string_view keyfile) const
    {
        if (!certfile.empty() && !keyfile.empty()) {
            if (::SSL_CTX_use_certificate_file(ctx_, certfile.data(), SSL_FILETYPE_PEM) != 1 ||
                ::SSL_CTX_use_PrivateKey_file(ctx_, keyfile.data(), SSL_FILETYPE_PEM) != 1) {
                THROW_SSLERR("SSL_CTX_use_certificate_file");
            }
        }
    }

    static int verify_callback(int preverified, X509_STORE_CTX* ctx)
    {
        (void)ctx;
        return preverified;
    }

    void load_ca_file(std::string_view cafile) const
    {
        if (!cafile.empty()) {
            if (!::SSL_CTX_load_verify_locations(ctx_, cafile.data(), nullptr)) {
                THROW_SSLERR("SSL_CTX_load_verify_locations");
            }
            // ::SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, verify_callback);
        }
    }

    ssl new_ssl(io_socket&) const;

  private:
    SSL_CTX* ctx_ = nullptr;

    void free_ctx() noexcept
    {
        if (ctx_) {
            ::SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
    }
};

/**
 * per-session SSL
 */
class ssl
{
  public:
    explicit ssl(const ssl_ctx& ctx)
        : ctx_(ctx)
    {
        if (!(ssl_ = ::SSL_new(ctx_.get()))) {
            THROW_SSLERR("SSL_new");
        }
    }

    ssl(const ssl_ctx& ctx, io_socket& sock)
        : ssl(ctx)
    {
        set_fd(sock.release());
    }

    // not copyable
    ssl(const ssl&) = delete;
    ssl& operator=(const ssl&) = delete;
    // movable
    ssl(ssl&& rhs) noexcept
        : ctx_(std::move(rhs.ctx_))
        , ssl_(std::exchange(rhs.ssl_, nullptr))
    {
    }
    ssl& operator=(ssl&& rhs) noexcept
    {
        if (this != &rhs) {
            ctx_ = std::move(rhs.ctx_);
            ssl_ = std::exchange(rhs.ssl_, nullptr);
        }
        return *this;
    }

    ~ssl() noexcept
    {
        if (ssl_) {
            ::SSL_shutdown(ssl_);
            ::SSL_free(ssl_);
            ssl_ = nullptr;
        }
    }

    void set_fd(int fd)
    {
        if (!::SSL_set_fd(ssl_, fd)) {
            THROW_SSLERR("SSL_set_fd");
        }
    }

    int get_fd() const noexcept
    {
        return ::SSL_get_fd(ssl_);
    }

    SSL* get() const noexcept
    {
        return ssl_;
    }
    SSL* operator->() const noexcept
    {
        return get();
    }
    SSL& operator*() const noexcept
    {
        return *get();
    }

    const ssl_ctx& get_ctx() noexcept
    {
        return ctx_;
    }

    void set_verify_hostname(std::string_view peer) const
    {
        if (!::SSL_set_tlsext_host_name(ssl_, peer.data()) || !::SSL_set1_host(ssl_, peer.data())) {
            THROW_SSLERR("SSL_set_tlsext_host_name");
        }
    }

  private:
    ssl_ctx ctx_;
    SSL* ssl_ = nullptr;
};

ssl ssl_ctx::new_ssl(io_socket& sock) const
{
    return ssl(*this, sock);
}

class tls_server;

namespace detail {
/****************************************************************************
 * secure socket w/ SSL/TLS
 */
class secure_socket_base : virtual public socket_base
{
  public:
    secure_socket_base(const secure_socket_base&) = delete;
    secure_socket_base& operator=(const secure_socket_base&) = delete;
    secure_socket_base(secure_socket_base&& rhs) noexcept
        : socket_base(std::move(rhs))
        , ctx_(std::move(rhs.ctx_))
        , ssl_(std::move(rhs.ssl_))
    {
    }
    secure_socket_base& operator=(secure_socket_base&& rhs) noexcept
    {
        if (this != &rhs) {
            socket_base::operator=(std::move(rhs));
            ctx_ = std::move(rhs.ctx_);
            ssl_ = std::move(rhs.ssl_);
        }
        return *this;
    }

  protected:
    ssl_ctx ctx_;
    ssl ssl_;

    explicit secure_socket_base(const ssl_ctx& ctx)
        : ctx_(ctx)
        , ssl_(ctx_)
    {
    }

    explicit secure_socket_base(ssl& ssl)
        : ctx_(ssl.get_ctx())
        , ssl_(std::move(ssl))
    {
    }

    secure_socket_base(ssl_ctx&& ctx, ssl&& ssl) noexcept
        : ctx_(std::move(ctx))
        , ssl_(std::move(ssl))
    {
    }
};

/****************************************************************************
 * TLS socket, issue IO with Handle = SSL* (SSL_read, SSL_write)
 */
class tls_socket
    : public io_socket_model<SSL*>
    , public secure_socket_base
{
    // adapter functions to match signatures of read() and write()
    static ssize_t ssl_read(SSL* s, void* buf, size_t size) noexcept
    {
        size_t nbytes = 0;
        ssize_t ret = ::SSL_read_ex(s, buf, size, &nbytes);
        return (ret > 0) ? (ssize_t)nbytes : ret;
    }

    static ssize_t ssl_write(SSL* s, const void* buf, size_t size) noexcept
    {
        size_t nbytes = 0;
        ssize_t ret = ::SSL_write_ex(s, buf, size, &nbytes);
        return (ret > 0) ? (ssize_t)nbytes : ret;
    }

  public:
    tls_socket(tls_socket&& rhs) noexcept
        : socket_base(std::move(rhs))
        , io_socket_model<SSL*>(std::move(rhs))
        , secure_socket_base(std::move(rhs.ctx_), std::move(rhs.ssl_))
        , is_server_(::SSL_CTX_get_ssl_method(ctx_.get()) == ::TLS_server_method())
        , handshake_fn_(is_server_ ? ::SSL_accept : ::SSL_connect)
    {
    }
    tls_socket& operator=(tls_socket&& rhs) noexcept
    {
        if (this != &rhs) {
            socket_base::operator=(std::move(rhs));
            io_socket_model<SSL*>::operator=(std::move(rhs));
            secure_socket_base::operator=(std::move(rhs));
            is_server_ = rhs.is_server_;
            handshake_fn_ = std::exchange(rhs.handshake_fn_, nullptr);
        }
        return *this;
    }

  protected:
    explicit tls_socket(const ssl_ctx& ctx)
        : io_socket_model<SSL*>(ssl_read, ssl_write)
        , secure_socket_base(ctx)
        , is_server_(::SSL_CTX_get_ssl_method(ctx_.get()) == ::TLS_server_method())
        , handshake_fn_(is_server_ ? ::SSL_accept : ::SSL_connect)
    {
    }

    explicit tls_socket(ssl&& ssl)
        : io_socket_model<SSL*>(ssl_read, ssl_write)
        , secure_socket_base(ssl)
        , is_server_(::SSL_CTX_get_ssl_method(ctx_.get()) == ::TLS_server_method())
        , handshake_fn_(is_server_ ? ::SSL_accept : ::SSL_connect)
    {
        raw_fd_ = ssl_.get_fd();
    }

    SSL* io_handle() const noexcept override
    {
        return ssl_.get();
    }

    io_result handle_error(ssize_t nbytes) const noexcept override
    {
        return (nbytes > 0) ? io_result(0, nbytes) : io_result(ssl_error_code(nbytes));
    }

    // blocking handshake
    void handshake_(int timeout_ms = -1) const
    {
        using namespace std::chrono;
        int remains = timeout_ms;
        while (remains != 0) {
            auto start = steady_clock::now();
            auto err = handshake_nb_();
            if (err == 0) {
                return;
            } else if (err == EAGAIN && !socket_base::wait_readable(remains)) {
                break;
            } else if (err == ENOBUFS && !socket_base::wait_writable(remains)) {
                break;
            }
            auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start).count();
            remains = (timeout_ms < 0) ? -1 : (int)std::max(timeout_ms - elapsed, 0L);
        }

        THROW_SYSERR(ETIMEDOUT, (is_server_ ? "SSL_accept" : "SSL_connect"));
    }

    // non-blocking handshake
    int handshake_nb_() const
    {
        auto ret = handshake_fn_(ssl_.get());
        if (ret >= 1) {
            print_cipher();
            return 0;
        }

        int err = ssl_error_code(ret);
        assert(err != 0);
        if (err == EAGAIN || err == ENOBUFS) {
            return err;
        }

        const auto* fname = is_server_ ? "SSL_accept" : "SSL_connect";
        if (err == EPROTO) {
            THROW_SSLERR(fname);
        } else {
            THROW_SYSERR(err, fname);
        }
    }

  private:
    bool is_server_ = false;
    int (*handshake_fn_)(SSL*) = nullptr;

    int ssl_error_code(int ret) const noexcept
    {
        switch (::SSL_get_error(ssl_.get(), ret)) {
        case SSL_ERROR_NONE:
            return 0;
        case SSL_ERROR_WANT_READ:
            return EAGAIN;
        case SSL_ERROR_WANT_WRITE:
            return ENOBUFS;
        case SSL_ERROR_ZERO_RETURN:
            return ENOENT;
        case SSL_ERROR_SSL:
            return (::ERR_GET_REASON(::ERR_get_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
                       ? ENOENT
                       : EPROTO;
        default:
            return errno;
        }
    }

    void print_cipher() const noexcept
    {
#ifdef SOCKET_VERBOSE
        const char* version = ::SSL_get_version(ssl_.get());
        const char* cipher = ::SSL_CIPHER_get_name(::SSL_get_current_cipher(ssl_.get()));
        printf(" *** [%04ld] %s Handshake: %s, %s ***\n", ::syscall(SYS_gettid),
               (is_server_ ? "Server" : "Client"), version, cipher);
#endif
    }

    friend class tbd::tls_server;
};
}  // namespace detail

// tls_client --------------------------------------------------------------
class tls_client
    : public detail::tls_socket
    , public connector
{
  public:
    tls_client(const ssl_ctx& ctx, std::string_view peer, uint16_t port)
        : tls_socket(ctx)
        , tcp_(peer, port)
    {
        assert(::SSL_CTX_get_ssl_method(ctx_.get()) == ::TLS_client_method());
        ssl_.set_fd(tcp_.handle());
    }

    void close() noexcept override
    {
        tcp_.close();
    }

    int handle() const noexcept override
    {
        return tcp_.handle();
    }

    void connect(int timeout_ms = -1) override
    {
        using namespace std::chrono;
        auto start = steady_clock::now();
        tcp_.connect(timeout_ms);
        conn_state_ = state::connected;
        auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start).count();
        int remains = (timeout_ms < 0) ? -1 : (int)std::max(timeout_ms - elapsed, 0L);
        try {
            handshake_(remains);
            conn_state_ = state::handshaked;
        } catch (...) {
            ssl_.set_fd(tcp_.reset());
            conn_state_ = state::unconnected;
            throw;
        }
    }

    io_result connect_nb() override
    {
        switch (conn_state_) {
        case state::unconnected: {
            if (auto ret = tcp_.connect_nb(); !ret) {
                return ret;
            }
            conn_state_ = state::connected;
            [[fallthrough]];
        }
        case state::connected: {
            try {
                if (auto err = handshake_nb_(); err != 0) {
                    return io_result(err);
                }
                conn_state_ = state::handshaked;
            } catch (...) {
                ssl_.set_fd(tcp_.reset());
                conn_state_ = state::unconnected;
                throw;
            }
            [[fallthrough]];
        }
        default:
            return io_result();
        }
    }

  private:
    tcp_client tcp_;
    enum class state
    {
        unconnected = 0,
        connected,
        handshaked,
    } conn_state_{state::unconnected};
};

// tls_server --------------------------------------------------------------
class tls_server
    : public detail::secure_socket_base
    , public acceptor
{
  public:
    tls_server(const ssl_ctx& ctx, std::string_view addr, uint16_t port, int backlog = 1024)
        : secure_socket_base(ctx)
        , tcp_(addr, port, backlog)
    {
        assert(::SSL_CTX_get_ssl_method(ctx_.get()) == ::TLS_server_method());
    }

    tls_server(const ssl_ctx& ctx, uint16_t port, int backlog = 1024)
        : tls_server(ctx, "", port, backlog)
    {
    }

    void close() noexcept override
    {
        tcp_.close();
    }

    int handle() const noexcept override
    {
        return tcp_.handle();
    }

    io_socket accept(int timeout_ms = -1) override
    {
        using namespace std::chrono;
        auto start = steady_clock::now();
        auto new_tcp = tcp_.accept(timeout_ms);
        auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start).count();
        int remains = (timeout_ms < 0) ? -1 : (int)std::max(timeout_ms - elapsed, 0L);
        auto new_ssl = ctx_.new_ssl(new_tcp);
        auto new_tls = std::make_unique<detail::tls_socket>(detail::tls_socket(std::move(new_ssl)));
        new_tls->handshake_(remains);
        std::unique_ptr<detail::io_socket_model<SSL*>> new_tls_cast = std::move(new_tls);
        return io_socket(new_tls_cast);
    }

    io_socket accept_nb() override
    {
        switch (accept_state_) {
        case state::waiting: {
            auto new_tcp = tcp_.accept_nb();
            if (!new_tcp) {
                return io_socket();
            }
            new_tls_ =
                std::make_unique<detail::tls_socket>(detail::tls_socket(ctx_.new_ssl(new_tcp)));
            accept_state_ = state::accepting;
            [[fallthrough]];
        }
        case state::accepting: {
            try {
                if (new_tls_->handshake_nb_() > 0) {
                    return io_socket();
                }
                accept_state_ = state::waiting;
                std::unique_ptr<detail::io_socket_model<SSL*>> new_tls_cast = std::move(new_tls_);
                return io_socket(new_tls_cast);
            } catch (...) {
                new_tls_ = nullptr;
                accept_state_ = state::waiting;
                throw;
            }
        }
        default:
            break;
        }

        return io_socket();
    }

  private:
    tcp_server tcp_;
    std::unique_ptr<detail::tls_socket> new_tls_ = nullptr;
    enum class state
    {
        waiting = 0,
        accepting,
    } accept_state_{state::waiting};
};
#endif  // SOCKET_USE_OPENSSL

#undef THROW_SSLERR
#undef TBD_SYSCALL
#undef THROW_SYSERR

}  // namespace tbd

#endif
