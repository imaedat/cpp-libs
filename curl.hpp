#ifndef CURL_HPP_
#define CURL_HPP_

#include <curl/curl.h>

#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tbd {

class curl
{
  public:
    /************************************************************************
     * Client configuration
     */
    struct config
    {
        // TLS
        long ssl_version = CURL_SSLVERSION_TLSv1_3;
        bool verify_peer = true;
        bool verify_host = true;

        // CA
        std::string ca_file;
        std::string ca_path;

        // mTLS client certificate
        std::string client_cert;
        std::string client_key;
        std::string passphrase;

        std::string cert_type = "PEM";
        std::string key_type = "PEM";

        // Timeout (milliseconds)
        long connect_timeout_ms = 5000;
        long timeout_ms = 30000;

        // curl --resolve equivalent
        // e.g. {"api.example.com", 443, "192.0.2.10"}
        std::vector<std::tuple<std::string, uint16_t, std::string>> resolve;

        bool follow_redirects = true;
        long max_redirects = 5;
    };

    /************************************************************************
     * Request / Response
     */
    using request_headers = std::vector<std::pair<std::string, std::string>>;
    struct request
    {
        std::string method = "GET";
        std::string url;
        std::string body;
        request_headers headers;
    };

    using response_headers = std::unordered_map<std::string, std::vector<std::string>>;
    struct response
    {
        long status = 0;
        std::string body;
        response_headers headers;
    };

    /************************************************************************
     * Client
     */
    explicit curl(const config& config)
        : handle_(curl_easy_init())
    {
        if (!handle_) {
            throw std::runtime_error("curl_easy_init failed");
        }

        if (config.timeout_ms <= 0 || config.connect_timeout_ms <= 0) {
            throw std::invalid_argument("Timeout must be positive");
        }

        setopt(CURLOPT_ERRORBUFFER, error_buffer_.data());
        setopt(CURLOPT_NOSIGNAL, 1L);

        // TLS
        setopt(CURLOPT_SSLVERSION, config.ssl_version);
        setopt(CURLOPT_SSL_VERIFYPEER, config.verify_peer ? 1L : 0L);
        setopt(CURLOPT_SSL_VERIFYHOST, config.verify_host ? 2L : 0L);

        // CA certificate
        if (!config.ca_file.empty()) {
            setopt(CURLOPT_CAINFO, config.ca_file.c_str());
        }
        if (!config.ca_path.empty()) {
            setopt(CURLOPT_CAPATH, config.ca_path.c_str());
        }

        // mTLS
        if (!config.client_cert.empty()) {
            setopt(CURLOPT_SSLCERT, config.client_cert.c_str());
        }
        if (!config.client_key.empty()) {
            setopt(CURLOPT_SSLKEY, config.client_key.c_str());
        }
        setopt(CURLOPT_SSLCERTTYPE, config.cert_type.c_str());
        setopt(CURLOPT_SSLKEYTYPE, config.key_type.c_str());
        if (!config.passphrase.empty()) {
            setopt(CURLOPT_KEYPASSWD, config.passphrase.c_str());
        }

        // Timeout
        if (config.connect_timeout_ms > 0) {
            setopt(CURLOPT_CONNECTTIMEOUT_MS, config.connect_timeout_ms);
        }
        if (config.timeout_ms > 0) {
            setopt(CURLOPT_TIMEOUT_MS, config.timeout_ms);
        }

        // Redirects
        if (config.follow_redirects) {
            setopt(CURLOPT_FOLLOWLOCATION, 1L);
            setopt(CURLOPT_MAXREDIRS, config.max_redirects);
            // setopt(CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
        } else {
            setopt(CURLOPT_FOLLOWLOCATION, 0L);
        }

        // DNS resolve override
        for (const auto& [h, port, a] : config.resolve) {
            auto host = trim(h);
            auto addr = trim(a);
            if (host.empty() || addr.empty()) {
                throw std::invalid_argument("Invalid resolve entry");
            }
            append(resolve_list_, host + ":" + std::to_string(port) + ":" + addr);
        }
        if (resolve_list_) {
            setopt(CURLOPT_RESOLVE, resolve_list_.get());
        }
    }

    curl(const curl&) = delete;
    curl& operator=(const curl&) = delete;
    curl(curl&&) noexcept = default;
    curl& operator=(curl&&) noexcept = default;

    CURL* native_handle() const noexcept
    {
        return handle_.get();
    }

    response get(std::string url, request_headers headers = {})
    {
        request req;
        req.method = "GET";
        req.url = std::move(url);
        req.headers = std::move(headers);
        return perform(req);
    }

    response post(std::string url, request_headers headers = {}, std::string body = "")
    {
        request req;
        req.method = "POST";
        req.url = std::move(url);
        req.headers = std::move(headers);
        req.body = std::move(body);
        return perform(req);
    }

    response post(std::string url, std::string body)
    {
        return post(std::move(url), {}, std::move(body));
    }

    response put(std::string url, request_headers headers = {}, std::string body = "")
    {
        request req;
        req.method = "PUT";
        req.url = std::move(url);
        req.headers = std::move(headers);
        req.body = std::move(body);
        return perform(req);
    }

    response put(std::string url, std::string body)
    {
        return put(std::move(url), {}, std::move(body));
    }

    response del(std::string url, request_headers headers = {}, std::string body = "")
    {
        request req;
        req.method = "DELETE";
        req.url = std::move(url);
        req.headers = std::move(headers);
        req.body = std::move(body);
        return perform(req);
    }

    response del(std::string url, std::string body)
    {
        return del(std::move(url), {}, std::move(body));
    }

    response perform(const request& req)
    {
        if (req.url.empty()) {
            throw std::invalid_argument("Request URL is empty");
        }

        resetopt();

        setopt(CURLOPT_CUSTOMREQUEST, req.method.c_str());
        setopt(CURLOPT_URL, req.url.c_str());
        setopt(CURLOPT_ERRORBUFFER, error_buffer_.data());

        // Request headers
        slist_handle header_list;
        for (const auto& [n, v] : req.headers) {
            auto name = trim(n);
            auto value = trim(v);
            if (name.empty()) {
                throw std::invalid_argument("Empty HTTP header name");
            }
            if (name.find_first_of("\r\n") != std::string::npos ||
                value.find_first_of("\r\n") != std::string::npos) {
                throw std::invalid_argument("Invalid HTTP header");
            }
            append(header_list, name + ": " + value);
        }
        if (header_list) {
            setopt(CURLOPT_HTTPHEADER, header_list.get());
        }

        // Request body
        if (req.method == "HEAD") {
            setopt(CURLOPT_NOBODY, 1L);
        } else if (req.method != "GET") {
            setopt(CURLOPT_POSTFIELDS, req.body.data());
            setopt(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(req.body.size()));
        }

        // Response callbacks
        response res;
        setopt(CURLOPT_HEADERFUNCTION, &write_header);
        setopt(CURLOPT_HEADERDATA, &res.headers);
        setopt(CURLOPT_WRITEFUNCTION, &write_body);
        setopt(CURLOPT_WRITEDATA, &res.body);

        // Perform
        error_buffer_[0] = '\0';
        if (auto rc = curl_easy_perform(handle_.get()); rc != CURLE_OK) {
            res.status = rc;
            if (error_buffer_[0] != '\0') {
                res.body = error_buffer_.data();
            } else {
                res.body = curl_easy_strerror(rc);
            }
        } else {
            setinfo(CURLINFO_RESPONSE_CODE, &res.status);
        }

        return res;
    }

  private:
    /************************************************************************
     * Helpers
     */
    struct environ
    {
        environ()
        {
            if (auto rc = curl_global_init(CURL_GLOBAL_DEFAULT); rc != CURLE_OK) {
                throw std::runtime_error(std::string("curl_global_init: ") +
                                         curl_easy_strerror(rc));
            }
        }
        ~environ()
        {
            curl_global_cleanup();
        }
        environ(const environ&) = delete;
        environ& operator=(const environ&) = delete;
    };

    struct easy_deleter
    {
        void operator()(CURL* p) const noexcept
        {
            if (p) {
                curl_easy_cleanup(p);
            }
        }
    };

    struct slist_deleter
    {
        void operator()(curl_slist* p) const noexcept
        {
            if (p) {
                curl_slist_free_all(p);
            }
        }
    };
    using slist_handle = std::unique_ptr<curl_slist, slist_deleter>;

    /************************************************************************
     * Members
     */
    inline static environ env_{};
    std::unique_ptr<CURL, easy_deleter> handle_;
    std::array<char, CURL_ERROR_SIZE> error_buffer_;
    slist_handle resolve_list_;

    void resetopt()
    {
        setopt(CURLOPT_CUSTOMREQUEST, nullptr);
        setopt(CURLOPT_HTTPHEADER, nullptr);
        setopt(CURLOPT_HTTPGET, 1L);
        setopt(CURLOPT_POST, 0L);
        setopt(CURLOPT_UPLOAD, 0L);
        setopt(CURLOPT_NOBODY, 0L);
        setopt(CURLOPT_POSTFIELDS, nullptr);
        setopt(CURLOPT_POSTFIELDSIZE_LARGE, curl_off_t{0});
        setopt(CURLOPT_HEADERDATA, nullptr);
        setopt(CURLOPT_WRITEDATA, nullptr);
    }

    template <typename T>
    void setopt(CURLoption option, T value)
    {
        if (auto rc = curl_easy_setopt(handle_.get(), option, value); rc != CURLE_OK) {
            throw std::runtime_error(std::string("curl_easy_setopt: ") + curl_easy_strerror(rc));
        }
    }

    void setinfo(CURLINFO info, long* value) const
    {
        if (auto rc = curl_easy_getinfo(handle_.get(), info, value); rc != CURLE_OK) {
            throw std::runtime_error(std::string("curl_easy_getinfo: ") + curl_easy_strerror(rc));
        }
    }

    static void append(slist_handle& list, const std::string& value)
    {
        curl_slist* p = curl_slist_append(list.get(), value.c_str());
        if (!p) {
            throw std::bad_alloc();
        }
        list.release();
        list.reset(p);
    }

    static size_t write_body(char* data, size_t size, size_t count, void* userdata) noexcept
    {
        auto* body = static_cast<std::string*>(userdata);
        const size_t bytes = size * count;
        try {
            body->append(data, bytes);
            return bytes;
        } catch (...) {
            return 0;
        }
    }

    static size_t write_header(char* data, size_t size, size_t count, void* userdata) noexcept
    {
        auto* headers = static_cast<response_headers*>(userdata);
        const size_t bytes = size * count;
        try {
            std::string line(data, bytes);
            if (auto pos = line.find(':'); pos != std::string::npos) {
                auto name = line.substr(0, pos);
                auto value = line.substr(pos + 1);
                (*headers)[name].emplace_back(trim(value));
            }
            return bytes;
        } catch (...) {
            return 0;
        }
    }

    static std::string trim(const std::string& s)
    {
        static constexpr const char whitespace[] = " \t\r\n";
        if (auto begin = s.find_first_not_of(whitespace); begin != std::string::npos) {
            return s.substr(begin, s.find_last_not_of(whitespace) - begin + 1);
        } else {
            return {};
        }
    }
};

}  // namespace tbd

#endif
