#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

namespace smc_codec
{

template <typename T>
struct is_smc_pod
{
    static constexpr bool value =
        std::is_trivially_copyable<T>::value &&
        std::is_trivially_default_constructible<T>::value &&
        !std::is_pointer<T>::value;
};

class byte_writer
{
public:
    byte_writer(unsigned char* data, uint32_t capacity)
        : data_(data), capacity_(capacity) {}

    bool write_bytes(const void* src, uint32_t size)
    {
        if (!ok_ || size > capacity_ - size_)
        {
            ok_ = false;
            return false;
        }
        if (size > 0)
            std::memcpy(data_ + size_, src, size);
        size_ += size;
        return true;
    }

    bool write_u32(uint32_t value)
    {
        return write_bytes(&value, sizeof(value));
    }

    uint32_t size() const { return size_; }
    bool ok() const { return ok_; }

private:
    unsigned char* data_ = nullptr;
    uint32_t capacity_ = 0;
    uint32_t size_ = 0;
    bool ok_ = true;
};

class byte_reader
{
public:
    byte_reader(const unsigned char* data, uint32_t size)
        : data_(data), size_(size) {}

    bool read_bytes(void* dst, uint32_t size)
    {
        if (!ok_ || size > size_ - offset_)
        {
            ok_ = false;
            return false;
        }
        if (size > 0)
            std::memcpy(dst, data_ + offset_, size);
        offset_ += size;
        return true;
    }

    bool read_u32(uint32_t& value)
    {
        return read_bytes(&value, sizeof(value));
    }

    bool finished() const { return ok_ && offset_ == size_; }
    bool ok() const { return ok_; }

private:
    const unsigned char* data_ = nullptr;
    uint32_t size_ = 0;
    uint32_t offset_ = 0;
    bool ok_ = true;
};

template <typename T, typename Enable = void>
struct codec
{
    static constexpr bool enabled = false;
};

template <>
struct codec<std::string>
{
    static constexpr bool enabled = true;

    static const char* schema() { return "smc.string.v1"; }

    static bool encode(const std::string& value, byte_writer& out)
    {
        if (value.size() > 0xffffffffu)
            return false;
        const uint32_t size = static_cast<uint32_t>(value.size());
        return out.write_u32(size) && out.write_bytes(value.data(), size);
    }

    static bool decode(byte_reader& in, std::string& value)
    {
        uint32_t size = 0;
        if (!in.read_u32(size))
            return false;
        value.assign(size, '\0');
        if (size > 0 && !in.read_bytes(&value[0], size))
            return false;
        return in.finished();
    }
};

template <typename T>
struct codec<std::vector<T>, typename std::enable_if<
    std::is_trivially_copyable<T>::value && !std::is_pointer<T>::value>::type>
{
    static constexpr bool enabled = true;

    static const char* schema() { return "smc.vector.pod.v1"; }

    static bool encode(const std::vector<T>& value, byte_writer& out)
    {
        if (value.size() > 0xffffffffu)
            return false;
        const uint32_t count = static_cast<uint32_t>(value.size());
        if (!out.write_u32(count))
            return false;
        if (count == 0)
            return true;
        const uint64_t bytes = static_cast<uint64_t>(count) * sizeof(T);
        if (bytes > 0xffffffffu)
            return false;
        return out.write_bytes(value.data(), static_cast<uint32_t>(bytes));
    }

    static bool decode(byte_reader& in, std::vector<T>& value)
    {
        uint32_t count = 0;
        if (!in.read_u32(count))
            return false;
        const uint64_t bytes = static_cast<uint64_t>(count) * sizeof(T);
        if (bytes > 0xffffffffu)
            return false;
        value.resize(count);
        if (count > 0 && !in.read_bytes(value.data(), static_cast<uint32_t>(bytes)))
            return false;
        return in.finished();
    }
};

template <>
struct codec<std::vector<std::string>>
{
    static constexpr bool enabled = true;

    static const char* schema() { return "smc.vector.string.v1"; }

    static bool encode(const std::vector<std::string>& value, byte_writer& out)
    {
        if (value.size() > 0xffffffffu)
            return false;
        const uint32_t count = static_cast<uint32_t>(value.size());
        if (!out.write_u32(count))
            return false;
        for (const auto& item : value)
        {
            if (!codec<std::string>::encode(item, out))
                return false;
        }
        return true;
    }

    static bool decode(byte_reader& in, std::vector<std::string>& value)
    {
        uint32_t count = 0;
        if (!in.read_u32(count))
            return false;
        value.clear();
        value.resize(count);
        for (uint32_t i = 0; i < count; ++i)
        {
            // Для вложенной строки finished() проверять нельзя: дальше ещё элементы.
            uint32_t size = 0;
            if (!in.read_u32(size))
                return false;
            value[i].assign(size, '\0');
            if (size > 0 && !in.read_bytes(&value[i][0], size))
                return false;
        }
        return in.finished();
    }
};

} // namespace smc_codec
