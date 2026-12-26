#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace smc_registry
{

constexpr uint32_t kMagic = 0x534D4352u; // 'SMCR'
constexpr uint32_t kVersion = 2;
constexpr uint32_t kMaxEntries = 256;
constexpr uint32_t kNameBytes = 64;
constexpr const char* kReservedTopic = "smc_registry";

enum class Role : uint32_t
{
    Publisher = 1,
    Subscriber = 2
};

struct Participant
{
    std::string topic;
    std::string node;
    Role role = Role::Publisher;
    uint32_t pid = 0;
    uint64_t start_id = 0;
    uint64_t type_hash = 0;
};

// Раскладка служебного сегмента. Поля с atomic живут в разделяемой памяти
// так же, как заголовок обычного топика: сегмент создаётся нулями.
struct Entry
{
    std::atomic<uint32_t> state{0}; // 0 = свободно, 1 = занято
    uint32_t role = 0;
    uint32_t pid = 0;
    uint32_t refs = 0;
    uint64_t start_id = 0;
    uint64_t type_hash = 0;
    char topic[kNameBytes]{};
    char node[kNameBytes]{};
};

struct Header
{
    std::atomic<uint32_t> magic{0};
    std::atomic<uint32_t> version{0};
    std::atomic<uint32_t> lock{0};
    std::atomic<uint32_t> lock_pid{0};
    std::atomic<uint64_t> lock_start_id{0};
    std::atomic<uint64_t> lock_started_ns{0};
    std::atomic<uint32_t> capacity{0};
    std::atomic<uint32_t> reserved{0};
    Entry entries[kMaxEntries];
};

inline bool is_reserved_topic(const std::string& topic)
{
    return topic == kReservedTopic;
}

bool region_name(const std::string& domain, std::string& out);
bool valid_node_name(const std::string& name);
std::string process_node_name();
bool set_process_node_name(const std::string& name);

class Registry
{
public:
    Registry() = default;
    explicit Registry(std::string domain);
    ~Registry();

    Registry(const Registry&) = delete;
    Registry& operator=(const Registry&) = delete;
    Registry(Registry&&) = delete;
    Registry& operator=(Registry&&) = delete;

    bool set_domain(const std::string& domain);
    const std::string& domain() const { return domain_; }

    bool announce(Role role, const std::string& topic, uint64_t type_hash);
    bool retract(Role role, const std::string& topic);
    bool refresh_node_name();
    std::vector<Participant> list(Role role, const std::string& topic = {}) const;
    std::vector<std::string> topics() const;
    bool unlink();
    bool mapped() const { return ptr_ != nullptr; }

private:
    bool ensure_mapped(bool create_if_missing) const;
    bool lock_registry(Header* header) const;
    void unlock_registry(Header* header) const;
    void gc_dead_locked(Header* header) const;
    void unmap() const;

    std::string domain_;
    mutable void* ptr_ = nullptr;
    mutable std::size_t mapped_size_ = 0;
#ifdef _WIN32
    mutable void* handle_ = nullptr;
#else
    mutable int fd_ = -1;
#endif
};

} // namespace smc_registry
