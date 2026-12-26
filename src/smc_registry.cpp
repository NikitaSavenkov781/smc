#include "smc_registry.hpp"

#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>

#ifdef _WIN32
    #ifndef _WIN32_WINNT
        #define _WIN32_WINNT 0x0602
    #endif
    #include <windows.h>
#else
    #include <sys/mman.h>
    #include <sys/stat.h>
    #include <fcntl.h>
    #include <unistd.h>
    #include <signal.h>
    #include <cerrno>
    #include <cstdio>
    #include <cstdlib>
    #include <cstring>
#endif

namespace smc_registry
{
namespace
{

constexpr uint32_t kMagicInit = 1;
constexpr uint64_t kLockTimeoutNs = 500000000ULL;

uint32_t current_pid()
{
#ifdef _WIN32
    return static_cast<uint32_t>(::GetCurrentProcessId());
#else
    return static_cast<uint32_t>(::getpid());
#endif
}

#ifndef _WIN32
uint64_t process_start_id_of(uint32_t pid)
{
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%u/stat", pid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr)
        return 0;

    char buf[1024];
    if (std::fgets(buf, sizeof(buf), file) == nullptr)
    {
        std::fclose(file);
        return 0;
    }
    std::fclose(file);

    char* cursor = std::strrchr(buf, ')');
    if (cursor == nullptr)
        return 0;
    cursor++;

    int token_index = 0;
    while (*cursor != '\0')
    {
        while (*cursor == ' ')
            cursor++;
        if (*cursor == '\0')
            break;

        token_index++;
        char* token = cursor;
        while (*cursor != '\0' && *cursor != ' ')
            cursor++;

        if (token_index == 20)
        {
            char saved = *cursor;
            *cursor = '\0';
            uint64_t start_id = static_cast<uint64_t>(std::strtoull(token, nullptr, 10));
            *cursor = saved;
            return start_id;
        }
    }
    return 0;
}
#endif

uint64_t current_start_id()
{
#ifdef _WIN32
    FILETIME create_time{}, exit_time{}, kernel_time{}, user_time{};
    if (!::GetProcessTimes(::GetCurrentProcess(), &create_time, &exit_time, &kernel_time, &user_time))
        return 0;
    ULARGE_INTEGER value;
    value.LowPart = create_time.dwLowDateTime;
    value.HighPart = create_time.dwHighDateTime;
    return static_cast<uint64_t>(value.QuadPart);
#else
    return process_start_id_of(current_pid());
#endif
}

bool process_alive(uint32_t pid, uint64_t start_id)
{
    if (pid == 0)
        return false;

#ifdef _WIN32
    HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return ::GetLastError() == ERROR_ACCESS_DENIED;

    DWORD exit_code = 0;
    bool alive = true;
    if (::GetExitCodeProcess(process, &exit_code))
        alive = (exit_code == STILL_ACTIVE);

    if (alive && start_id != 0)
    {
        FILETIME create_time{}, exit_time{}, kernel_time{}, user_time{};
        if (::GetProcessTimes(process, &create_time, &exit_time, &kernel_time, &user_time))
        {
            ULARGE_INTEGER value;
            value.LowPart = create_time.dwLowDateTime;
            value.HighPart = create_time.dwHighDateTime;
            if (static_cast<uint64_t>(value.QuadPart) != start_id)
                alive = false;
        }
    }

    ::CloseHandle(process);
    return alive;
#else
    int rc = ::kill(static_cast<int>(pid), 0);
    if (rc != 0 && errno == ESRCH)
        return false;
    if (rc != 0 && errno != EPERM)
        return false;
    if (start_id == 0)
        return true;
    uint64_t current_start = process_start_id_of(pid);
    return current_start != 0 && current_start == start_id;
#endif
}

uint64_t monotonic_ns()
{
#ifdef _WIN32
    LARGE_INTEGER freq{};
    LARGE_INTEGER now{};
    if (!::QueryPerformanceFrequency(&freq) || !::QueryPerformanceCounter(&now) || freq.QuadPart == 0)
        return 0;
    return static_cast<uint64_t>((now.QuadPart * 1000000000ULL) / static_cast<uint64_t>(freq.QuadPart));
#else
    timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
#endif
}

bool init_header(Header* header)
{
    uint32_t expected = 0;
    if (header->magic.compare_exchange_strong(expected, kMagicInit, std::memory_order_acq_rel))
    {
        header->version.store(kVersion, std::memory_order_relaxed);
        header->capacity.store(kMaxEntries, std::memory_order_relaxed);
        header->lock.store(0, std::memory_order_relaxed);
        header->magic.store(kMagic, std::memory_order_release);
        return true;
    }

    for (int i = 0; i < 1000; ++i)
    {
        uint32_t magic = header->magic.load(std::memory_order_acquire);
        if (magic == kMagic)
            return header->version.load(std::memory_order_acquire) == kVersion;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}

} // namespace

bool valid_ident_name(const std::string& name)
{
    if (name.empty() || name.size() >= kNameBytes)
        return false;
    for (char c : name)
    {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return false;
    }
    return true;
}

bool valid_topic_name(const std::string& topic)
{
    return valid_ident_name(topic) && !is_reserved_topic(topic);
}

void copy_name(char* dst, const std::string& name)
{
    std::memset(dst, 0, kNameBytes);
    if (!name.empty())
        std::memcpy(dst, name.data(), name.size());
}

std::string read_name(const char* src)
{
    size_t n = 0;
    while (n < kNameBytes && src[n] != '\0')
        ++n;
    return std::string(src, n);
}

std::mutex g_node_mutex;
std::string g_node_name;
bool g_node_name_set = false;

std::string default_node_name()
{
    std::string path;
#ifdef _WIN32
    char buffer[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameA(nullptr, buffer, MAX_PATH);
    if (n > 0 && n < MAX_PATH)
        path.assign(buffer, n);
#else
    char buffer[4096]{};
    const ssize_t n = ::readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (n > 0)
        path.assign(buffer, static_cast<size_t>(n));
#endif

    const auto slash = path.find_last_of("/\\");
    std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
    if (base.size() > 4)
    {
        const std::string tail = base.substr(base.size() - 4);
        if (tail == ".exe" || tail == ".EXE")
            base.resize(base.size() - 4);
    }

    std::string cleaned;
    cleaned.reserve(base.size());
    for (char c : base)
    {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-')
            cleaned.push_back(c);
        else if (!cleaned.empty() && cleaned.back() != '_')
            cleaned.push_back('_');
        if (cleaned.size() + 1 >= kNameBytes)
            break;
    }
    while (!cleaned.empty() && cleaned.back() == '_')
        cleaned.pop_back();
    return cleaned.empty() ? "node" : cleaned;
}

bool valid_node_name(const std::string& name)
{
    return valid_ident_name(name);
}

std::string process_node_name()
{
    std::lock_guard<std::mutex> lock(g_node_mutex);
    if (!g_node_name_set)
    {
        g_node_name = default_node_name();
        g_node_name_set = true;
    }
    return g_node_name;
}

bool set_process_node_name(const std::string& name)
{
    if (!valid_node_name(name))
        return false;
    std::lock_guard<std::mutex> lock(g_node_mutex);
    g_node_name = name;
    g_node_name_set = true;
    return true;
}

bool region_name(const std::string& domain, std::string& out)
{
    out.clear();
    if (domain.empty())
    {
        out = kReservedTopic;
        return true;
    }

    if (domain.size() + 1 + std::char_traits<char>::length(kReservedTopic) > 64)
        return false;

    out = domain + "." + kReservedTopic;
    return true;
}

Registry::Registry(std::string domain)
    : domain_(std::move(domain))
{
}

Registry::~Registry()
{
    unmap();
}

bool Registry::set_domain(const std::string& domain)
{
    if (ptr_ != nullptr)
        return false;
    domain_ = domain;
    return true;
}

bool Registry::announce(Role role, const std::string& topic, uint64_t type_hash)
{
    if (!valid_topic_name(topic))
        return false;
    if (!ensure_mapped(true))
        return false;

    auto* header = static_cast<Header*>(ptr_);
    if (!lock_registry(header))
        return false;

    gc_dead_locked(header);

    const uint32_t self_pid = current_pid();
    const uint64_t self_start = current_start_id();
    const uint32_t role_value = static_cast<uint32_t>(role);
    Entry* free_slot = nullptr;

    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
        {
            if (free_slot == nullptr)
                free_slot = &entry;
            continue;
        }

        if (entry.role == role_value &&
            entry.pid == self_pid &&
            entry.start_id == self_start &&
            std::strncmp(entry.topic, topic.c_str(), kNameBytes) == 0)
        {
            entry.refs += 1;
            entry.type_hash = type_hash;
            copy_name(entry.node, process_node_name());
            unlock_registry(header);
            return true;
        }
    }

    if (free_slot == nullptr)
    {
        unlock_registry(header);
        return false;
    }

    free_slot->role = role_value;
    free_slot->pid = self_pid;
    free_slot->start_id = self_start;
    free_slot->type_hash = type_hash;
    free_slot->refs = 1;
    copy_name(free_slot->topic, topic);
    copy_name(free_slot->node, process_node_name());
    free_slot->state.store(1, std::memory_order_release);
    unlock_registry(header);
    return true;
}

bool Registry::retract(Role role, const std::string& topic)
{
    if (!valid_topic_name(topic))
        return false;
    if (!ensure_mapped(false))
        return false;

    auto* header = static_cast<Header*>(ptr_);
    if (!lock_registry(header))
        return false;

    const uint32_t self_pid = current_pid();
    const uint64_t self_start = current_start_id();
    const uint32_t role_value = static_cast<uint32_t>(role);

    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
            continue;
        if (entry.role != role_value ||
            entry.pid != self_pid ||
            entry.start_id != self_start ||
            std::strncmp(entry.topic, topic.c_str(), kNameBytes) != 0)
            continue;

        if (entry.refs > 1)
        {
            entry.refs -= 1;
        }
        else
        {
            entry.state.store(0, std::memory_order_release);
            entry.role = 0;
            entry.pid = 0;
            entry.start_id = 0;
            entry.type_hash = 0;
            entry.refs = 0;
            std::memset(entry.topic, 0, kNameBytes);
            std::memset(entry.node, 0, kNameBytes);
        }
        unlock_registry(header);
        return true;
    }

    unlock_registry(header);
    return false;
}

bool Registry::refresh_node_name()
{
    if (!ensure_mapped(false))
        return true;

    auto* header = static_cast<Header*>(ptr_);
    if (!lock_registry(header))
        return false;

    const uint32_t self_pid = current_pid();
    const uint64_t self_start = current_start_id();
    const std::string name = process_node_name();

    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
            continue;
        if (entry.pid != self_pid || entry.start_id != self_start)
            continue;
        copy_name(entry.node, name);
    }

    unlock_registry(header);
    return true;
}

std::vector<Participant> Registry::list(Role role, const std::string& topic) const
{
    std::vector<Participant> result;
    if (!topic.empty() && !valid_topic_name(topic))
        return result;
    if (!ensure_mapped(false))
        return result;

    auto* header = static_cast<Header*>(ptr_);
    if (!lock_registry(header))
        return result;

    gc_dead_locked(header);

    const uint32_t role_value = static_cast<uint32_t>(role);
    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        const Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
            continue;
        if (entry.role != role_value)
            continue;
        if (!topic.empty() && std::strncmp(entry.topic, topic.c_str(), kNameBytes) != 0)
            continue;

        Participant participant;
        participant.topic = read_name(entry.topic);
        participant.node = read_name(entry.node);
        participant.role = role;
        participant.pid = entry.pid;
        participant.start_id = entry.start_id;
        participant.type_hash = entry.type_hash;
        result.push_back(std::move(participant));
    }

    unlock_registry(header);
    return result;
}

std::vector<std::string> Registry::topics() const
{
    std::vector<std::string> result;
    if (!ensure_mapped(false))
        return result;

    auto* header = static_cast<Header*>(ptr_);
    if (!lock_registry(header))
        return result;

    gc_dead_locked(header);

    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        const Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
            continue;

        bool seen = false;
        for (const auto& topic : result)
        {
            if (topic == entry.topic)
            {
                seen = true;
                break;
            }
        }
        if (!seen)
            result.emplace_back(read_name(entry.topic));
    }

    unlock_registry(header);
    return result;
}

bool Registry::unlink()
{
    std::string name;
    if (!region_name(domain_, name))
        return false;

    unmap();

#ifdef _WIN32
    return true;
#else
    std::string posix_name = "/" + name;
    return ::shm_unlink(posix_name.c_str()) == 0 || errno == ENOENT;
#endif
}

bool Registry::ensure_mapped(bool create_if_missing) const
{
    if (ptr_ != nullptr)
        return mapped_size_ >= sizeof(Header);

    std::string name;
    if (!region_name(domain_, name))
        return false;

    const std::size_t size = sizeof(Header);

#ifdef _WIN32
    HANDLE hMapFile = nullptr;
    if (create_if_missing)
    {
        hMapFile = CreateFileMappingA(
            INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
            static_cast<DWORD>(size), name.c_str());
    }
    else
    {
        hMapFile = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name.c_str());
    }
    if (hMapFile == nullptr)
        return false;

    void* ptr = MapViewOfFile(hMapFile, FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (ptr == nullptr)
    {
        CloseHandle(hMapFile);
        return false;
    }

    handle_ = hMapFile;
    ptr_ = ptr;
    mapped_size_ = size;
#else
    std::string posix_name = "/" + name;
    int flags = create_if_missing ? (O_CREAT | O_RDWR) : O_RDWR;
    int fd = shm_open(posix_name.c_str(), flags, 0600);
    if (fd == -1)
        return false;

    struct stat st;
    if (fstat(fd, &st) == -1)
    {
        close(fd);
        return false;
    }

    if (create_if_missing && st.st_size == 0)
    {
        if (ftruncate(fd, static_cast<off_t>(size)) == -1)
        {
            close(fd);
            return false;
        }
        st.st_size = static_cast<off_t>(size);
    }

    if (static_cast<std::size_t>(st.st_size) < size)
    {
        close(fd);
        return false;
    }

    void* ptr = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED)
    {
        close(fd);
        return false;
    }

    fd_ = fd;
    ptr_ = ptr;
    mapped_size_ = size;
#endif

    auto* header = static_cast<Header*>(ptr_);
    if (!init_header(header))
    {
        unmap();
        return false;
    }
    return true;
}

bool Registry::lock_registry(Header* header) const
{
    const uint32_t self_pid = current_pid();
    const uint64_t self_start = current_start_id();

    for (int spin = 0; spin < 1000; ++spin)
    {
        uint32_t expected = 0;
        if (header->lock.compare_exchange_weak(expected, 1, std::memory_order_acq_rel))
        {
            header->lock_started_ns.store(monotonic_ns(), std::memory_order_release);
            header->lock_pid.store(self_pid, std::memory_order_relaxed);
            header->lock_start_id.store(self_start, std::memory_order_release);
            return true;
        }

        const uint32_t pid = header->lock_pid.load(std::memory_order_acquire);
        const uint64_t start_id = header->lock_start_id.load(std::memory_order_acquire);
        const uint64_t started = header->lock_started_ns.load(std::memory_order_acquire);
        const uint64_t now = monotonic_ns();
        const bool unpublished = (pid == 0) || (started == 0);
        const bool timed_out = (started != 0) && (now >= started) && ((now - started) > kLockTimeoutNs);
        const bool owner_dead = (pid != 0) && !process_alive(pid, start_id);
        if (timed_out || (!unpublished && owner_dead))
        {
            uint32_t held = 1;
            header->lock.compare_exchange_strong(held, 0, std::memory_order_acq_rel);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}

void Registry::unlock_registry(Header* header) const
{
    header->lock_pid.store(0, std::memory_order_relaxed);
    header->lock_start_id.store(0, std::memory_order_relaxed);
    header->lock_started_ns.store(0, std::memory_order_relaxed);
    header->lock.store(0, std::memory_order_release);
}

void Registry::gc_dead_locked(Header* header) const
{
    for (uint32_t i = 0; i < kMaxEntries; ++i)
    {
        Entry& entry = header->entries[i];
        if (entry.state.load(std::memory_order_acquire) == 0)
            continue;
        if (process_alive(entry.pid, entry.start_id))
            continue;

        entry.state.store(0, std::memory_order_release);
        entry.role = 0;
        entry.pid = 0;
        entry.start_id = 0;
        entry.type_hash = 0;
        entry.refs = 0;
        std::memset(entry.topic, 0, kNameBytes);
        std::memset(entry.node, 0, kNameBytes);
    }
}

void Registry::unmap() const
{
#ifdef _WIN32
    if (ptr_ != nullptr)
        UnmapViewOfFile(ptr_);
    if (handle_ != nullptr)
        CloseHandle(static_cast<HANDLE>(handle_));
    handle_ = nullptr;
#else
    if (ptr_ != nullptr)
        munmap(ptr_, mapped_size_ == 0 ? sizeof(Header) : mapped_size_);
    if (fd_ != -1)
        close(fd_);
    fd_ = -1;
#endif
    ptr_ = nullptr;
    mapped_size_ = 0;
}

} // namespace smc_registry
