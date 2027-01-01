#ifndef UUID_HPP_
#define UUID_HPP_

#include <endian.h>
#include <stdexcept>
#include <sys/random.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <ostream>
#include <string>
#include <string_view>
#include <tuple>

namespace tbd {

class uuid
{
    inline static constexpr size_t UUID_LENGTH = 16;
    inline static constexpr unsigned NS_PER_MS = 1000 * 1000;

    std::array<uint8_t, UUID_LENGTH> bytes_{};

  public:
    // static helper
    class util
    {
        static constexpr std::tuple<bool, bool, uint8_t> validate(size_t i, char c)
        {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                return {c == '-', true, 0};
            }
            if ('0' <= c && c <= '9') {
                return {true, false, c - '0'};
            }
            if ('a' <= c && c <= 'f') {
                return {true, false, c - 'a' + 10};
            }
            if ('A' <= c && c <= 'F') {
                return {true, false, c - 'A' + 10};
            }
            return {false, false, 0};
        }

      public:
        static void generate_v4(void* buf) noexcept
        {
            [[maybe_unused]] auto _ = ::getrandom(buf, UUID_LENGTH, 0);
            auto* b = (uint8_t*)buf;
            b[6] = (b[6] & 0x0fU) | 0x40U;
            b[8] = (b[8] & 0x3fU) | 0x80U;
        }

        static void generate_v7(void* buf, std::chrono::system_clock::time_point tp =
                                               std::chrono::system_clock::now()) noexcept
        {
            using namespace std::chrono;

            auto now = duration_cast<nanoseconds>(tp.time_since_epoch());
            uint64_t ts_rand = ((now.count() / NS_PER_MS) << 16) | (7U << 12);
            uint16_t ns = (((now.count() % NS_PER_MS) << 12) + (NS_PER_MS / 2)) / NS_PER_MS;
            ts_rand = ::htobe64(ts_rand | std::min(ns, (uint16_t)0x0fffU));
            std::memcpy(buf, &ts_rand, 8);
            auto* b = (uint8_t*)buf;
            [[maybe_unused]] auto _ = ::getrandom(b + 8, 8, 0);
            b[8] = (b[8] & 0x3fU) | 0x80U;
        }

        static void parse(std::string_view s, void* buf)
        {
            if (s.size() < 36 || (s.size() > 36 && s[36] != '\0')) {
                throw std::invalid_argument("not uuid format");
            }

            auto* b = (uint8_t*)buf;
            const char* p = s.data();
            for (size_t i = 0; i < 36;) {
                auto [hi_ok, hyphen, hi] = validate(i++, *p++);
                if (!hi_ok) {
                    throw std::invalid_argument("not uuid format");
                }
                if (hyphen) {
                    continue;
                }
                auto [lo_ok, _, lo] = validate(i++, *p++);
                if (!lo_ok) {
                    throw std::invalid_argument("not uuid format");
                }
                *b++ = (hi << 4) | lo;
            }
        }

        static std::string to_string(const void* buf)
        {
            static constexpr const char hex[] = "0123456789abcdef";

            auto* bytes = (const uint8_t*)buf;
            std::string s(36, '\0');
            auto* p = s.data();
            for (size_t i = 0; i < UUID_LENGTH; ++i) {
                *p++ = hex[bytes[i] >> 4];
                *p++ = hex[bytes[i] & 0x0fU];
                if (i == 3 || i == 5 || i == 7 || i == 9) {
                    *p++ = '-';
                }
            }
            return s;
        }
    };

    // ctor & factory
    uuid() noexcept = default;

    static uuid v4() noexcept
    {
        uuid newid;
        util::generate_v4(newid.bytes_.data());
        return newid;
    }

    static uuid v7(
        std::chrono::system_clock::time_point tp = std::chrono::system_clock::now()) noexcept
    {
        uuid newid;
        util::generate_v7(newid.bytes_.data(), tp);
        return newid;
    }

    static uuid from_bytes(const void* buf) noexcept
    {
        uuid newid;
        std::memcpy(newid.bytes_.data(), buf, newid.bytes_.size());
        return newid;
    }

    static uuid from_string(std::string_view s)
    {
        uuid newid;
        util::parse(s, newid.bytes_.data());
        return newid;
    }

    std::string to_string() const
    {
        return util::to_string(bytes_.data());
    }

    const uint8_t* data() const noexcept
    {
        return bytes_.data();
    }

    constexpr size_t size() const noexcept
    {
        return bytes_.size();
    }

    void write_to(void* buf) const noexcept
    {
        std::memcpy(buf, data(), size());
    }

    std::chrono::system_clock::time_point time_point() const noexcept
    {
        uint64_t ns;
        std::memcpy(&ns, data(), 8);
        ns = ::be64toh(ns);
        ns = ((ns >> 16) * NS_PER_MS) + ((((ns & 0x0fffU) * NS_PER_MS) + 2048) >> 12);
        return std::chrono::system_clock::time_point(std::chrono::nanoseconds(ns));
    }

    int version() const noexcept
    {
        return data()[6] >> 4;
    }

    bool nil() const noexcept
    {
        return std::all_of(bytes_.begin(), bytes_.end(), [](uint8_t b) { return b == 0; });
    }

    bool operator==(const uuid& rhs) const noexcept
    {
        return bytes_ == rhs.bytes_;
    }

    bool operator!=(const uuid& rhs) const noexcept
    {
        return bytes_ != rhs.bytes_;
    }

    bool operator<(const uuid& rhs) const noexcept
    {
        return bytes_ < rhs.bytes_;
    }

    bool operator<=(const uuid& rhs) const noexcept
    {
        return bytes_ <= rhs.bytes_;
    }

    bool operator>(const uuid& rhs) const noexcept
    {
        return bytes_ > rhs.bytes_;
    }

    bool operator>=(const uuid& rhs) const noexcept
    {
        return bytes_ >= rhs.bytes_;
    }
};

}  // namespace tbd

inline std::ostream& operator<<(std::ostream& os, const tbd::uuid& u)
{
    return (os << u.to_string());
}

template <>
struct std::hash<tbd::uuid>
{
    size_t operator()(const tbd::uuid& u) const noexcept
    {
        return std::hash<std::string_view>{}(std::string_view((const char*)u.data(), u.size()));
    }
};

#endif
