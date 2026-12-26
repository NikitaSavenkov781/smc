#include "smc.hpp"

#ifdef _WIN32
    #ifndef _WIN32_WINNT
        #define _WIN32_WINNT 0x0602
    #endif
    #include <windows.h>
    #include <synchapi.h>
    #ifdef _MSC_VER
        #pragma comment(lib, "synchronization.lib")
    #endif
#else
    #include <sys/mman.h>
    #include <sys/stat.h>
    #include <fcntl.h>
    #include <unistd.h>
    #include <signal.h>
    #include <linux/futex.h>
    #include <sys/syscall.h>
    #include <cerrno>
    #include <climits>
    #include <cstdio>
    #include <cstdlib>
    #include <cstring>
    #include <ctime>
#endif

#ifndef _WIN32

namespace
{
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

    // comm может содержать пробелы и ')', поэтому поля считаем после последней ')'.
    char* cursor = std::strrchr(buf, ')');
    if (cursor == nullptr)
        return 0;
    cursor++;

    // После ')' идёт state (поле 3). starttime — поле 22, то есть 20-й токен после ')'.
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
}
#endif

smc::smc(std::string domain)
{
    if (!set_domain(domain))
        domain_invalid_ = true;
}

bool smc::set_domain(const std::string& domain)
{
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (!regions_cache_.empty() || registry_.mapped())
        return false;

    if (domain.empty())
    {
        domain_.clear();
        domain_invalid_ = false;
        registry_.set_domain(domain_);
        return true;
    }

    if (!validate_region_name(domain))
    {
        domain_invalid_ = true;
        domain_.clear();
        return false;
    }

    domain_ = domain;
    domain_invalid_ = false;
    registry_.set_domain(domain_);
    return true;
}

std::string smc::domain() const
{
    std::lock_guard<std::mutex> lock(cache_mutex_);
    return domain_;
}

bool smc::qualified_region_name(const std::string& topic_name, std::string& out) const
{
    return resolve_region_name(topic_name, out);
}

bool smc::set_node_name(const std::string& name)
{
    if (!smc_registry::set_process_node_name(name))
        return false;
    sync_registry_domain();
    registry_.refresh_node_name();
    return true;
}

std::string smc::node_name() const
{
    return smc_registry::process_node_name();
}

smc::~smc()
{
    // Деструктор не берёт mutex — предполагается, что на момент разрушения
    // объекта других обращений к нему нет (стандартное соглашение C++).
    retract_announcements();

    for (auto& pair : regions_cache_)
    {
        RegionInfo& info = pair.second;
#ifdef _WIN32
        if (info.ptr)
            UnmapViewOfFile(info.ptr);

        if (info.handle)
            CloseHandle(info.handle);
#else
        if (info.ptr)
            munmap(info.ptr, info.size);
        if (info.fd != -1)
            close(info.fd);
#endif
    }
    regions_cache_.clear();
}

uint32_t smc::current_process_id()
{
#ifdef _WIN32
    return static_cast<uint32_t>(::GetCurrentProcessId());
#else
    return static_cast<uint32_t>(::getpid());
#endif
}

uint64_t smc::current_process_start_id()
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
    return process_start_id_of(current_process_id());
#endif
}

void smc::wait_u32(std::atomic<uint32_t>* word, uint32_t expected, int timeout_ms)
{
#ifdef _WIN32
    DWORD wait_ms = timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms);
    WaitOnAddress(word, &expected, sizeof(expected), wait_ms);
#else
    timespec ts{};
    timespec* timeout_ptr = nullptr;
    if (timeout_ms >= 0)
    {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1000000L;
        timeout_ptr = &ts;
    }

    // FUTEX_WAIT без PRIVATE: слово лежит в MAP_SHARED и должно будить другой процесс.
    syscall(SYS_futex,
            reinterpret_cast<uint32_t*>(word),
            FUTEX_WAIT,
            expected,
            timeout_ptr,
            nullptr,
            0);
#endif
}

void smc::wake_u32(std::atomic<uint32_t>* word)
{
#ifdef _WIN32
    WakeByAddressAll(word);
#else
    syscall(SYS_futex,
            reinterpret_cast<uint32_t*>(word),
            FUTEX_WAKE,
            INT_MAX,
            nullptr,
            nullptr,
            0);
#endif
}

bool smc::writer_still_alive(uint32_t pid, uint64_t start_id)
{
#ifdef _WIN32
    HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
    {
        DWORD err = ::GetLastError();
        return err == ERROR_ACCESS_DENIED;
    }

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
    if (rc != 0)
    {
        if (errno == ESRCH)
            return false;
        if (errno != EPERM)
            return false;
    }

    if (start_id == 0)
        return true;

    uint64_t current_start = process_start_id_of(pid);
    if (current_start == 0)
        return false;
    return current_start == start_id;
#endif
}

uint64_t smc::monotonic_time_ns()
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

bool smc::unlink_region(const std::string& topic_name)
{
    std::string memory_region_name;
    if (!resolve_region_name(topic_name, memory_region_name))
        return false;

    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = regions_cache_.find(memory_region_name);
        if (it != regions_cache_.end())
        {
            RegionInfo& info = it->second;
#ifdef _WIN32
            if (info.ptr)
                UnmapViewOfFile(info.ptr);
            if (info.handle)
                CloseHandle(info.handle);
#else
            if (info.ptr)
                munmap(info.ptr, info.size);
            if (info.fd != -1)
                close(info.fd);
#endif
            regions_cache_.erase(it);
        }
        last_read_seq_.erase(memory_region_name);
        region_types_.erase(memory_region_name);
    }

#ifdef _WIN32
    return true;
#else
    std::string posix_name = "/" + memory_region_name;
    return ::shm_unlink(posix_name.c_str()) == 0 || errno == ENOENT;
#endif
}

bool smc::unlink_registry()
{
    sync_registry_domain();
    return registry_.unlink();
}

std::vector<smc_registry::Participant> smc::list_publishers(const std::string& topic) const
{
    sync_registry_domain();
    return registry_.list(smc_registry::Role::Publisher, topic);
}

std::vector<smc_registry::Participant> smc::list_subscribers(const std::string& topic) const
{
    sync_registry_domain();
    return registry_.list(smc_registry::Role::Subscriber, topic);
}

std::vector<std::string> smc::list_topics() const
{
    sync_registry_domain();
    return registry_.topics();
}

void* smc::map_existing_region(const std::string& name, size_t& mapped_size)
{
    mapped_size = 0;
    if (!validate_qualified_name(name))
        return nullptr;

    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = regions_cache_.find(name);
        if (it != regions_cache_.end())
        {
            mapped_size = it->second.size;
            return it->second.ptr;
        }
    }

    RegionInfo info;
#ifdef _WIN32
    HANDLE hMapFile = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name.c_str());
    if (hMapFile == nullptr)
        return nullptr;

    void* ptr = MapViewOfFile(hMapFile, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (ptr == nullptr)
    {
        CloseHandle(hMapFile);
        return nullptr;
    }

    MEMORY_BASIC_INFORMATION mbi{};
    if (::VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0 || mbi.RegionSize == 0)
    {
        UnmapViewOfFile(ptr);
        CloseHandle(hMapFile);
        return nullptr;
    }

    info.handle = hMapFile;
    info.ptr = ptr;
    info.size = static_cast<size_t>(mbi.RegionSize);
#else
    std::string posix_name = "/" + name;
    int fd = shm_open(posix_name.c_str(), O_RDWR, 0600);
    if (fd == -1)
        return nullptr;

    struct stat st;
    if (fstat(fd, &st) == -1 || st.st_size <= 0)
    {
        close(fd);
        return nullptr;
    }

    void* ptr = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED)
    {
        close(fd);
        return nullptr;
    }

    info.fd = fd;
    info.ptr = ptr;
    info.size = static_cast<size_t>(st.st_size);
#endif

    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = regions_cache_.find(name);
        if (it != regions_cache_.end())
        {
#ifdef _WIN32
            if (info.ptr)
                UnmapViewOfFile(info.ptr);
            if (info.handle)
                CloseHandle(info.handle);
#else
            if (info.ptr)
                munmap(info.ptr, info.size);
            if (info.fd != -1)
                close(info.fd);
#endif
            mapped_size = it->second.size;
            return it->second.ptr;
        }
        regions_cache_[name] = info;
    }

    mapped_size = info.size;
    return info.ptr;
}

void* smc::get_memory_pointer(const std::string& name, size_t size, bool create_if_missing)
{
    if (!validate_qualified_name(name))
        return nullptr;

    // 1. Проверяем кэш: если память уже открыта, отдаём указатель за наносекунду
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = regions_cache_.find(name);
        if (it != regions_cache_.end())
        {
            if (it->second.size < size)
                return nullptr;
            return it->second.ptr;
        }
    }

    RegionInfo info;
    info.size = size;

#ifdef _WIN32
    // --- РЕАЛИЗАЦИЯ ДЛЯ WINDOWS ---
    // MapViewOfFile с размером больше, чем создано, вернёт nullptr — это безопасно
    // (в отличие от Linux, SIGBUS не будет).
    HANDLE hMapFile = nullptr;
    if (create_if_missing)
    {
        // Создаём или открываем существующий сегмент
        hMapFile = CreateFileMappingA(
            INVALID_HANDLE_VALUE,    // Использовать файл подкачки (ОЗУ)
            NULL,                    // Права доступа по умолчанию
            PAGE_READWRITE,          // Чтение и запись
            0,                       // Старшие 32 бита размера
            static_cast<DWORD>(size),// Младшие 32 бита размера
            name.c_str()             // Имя сегмента
        );
    }
    else         // Только открываем уже существующий (для чтения)
        hMapFile = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name.c_str());

    if (hMapFile == nullptr)
        return nullptr;

    // Привязываем память к процессу и получаем void*
    void* ptr = MapViewOfFile(hMapFile, FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (ptr == nullptr)
    {
        CloseHandle(hMapFile);
        return nullptr;
    }

    info.handle = hMapFile;
    info.ptr = ptr;

#else
    // --- РЕАЛИЗАЦИЯ ДЛЯ LINUX (POSIX) ---
    // В Linux имя сегмента обязано начинаться со слэша '/'
    std::string posix_name = "/" + name;
    int flags = create_if_missing ? (O_CREAT | O_RDWR) : O_RDWR;

    int fd = shm_open(posix_name.c_str(), flags, 0600);
    if (fd == -1)
        return nullptr;

    // Получаем фактический размер сегмента ДО ftruncate/mmap.
    // Раньше здесь был безусловный ftruncate(fd, size) при create_if_missing —
    // это могло УМЕНЬШИТЬ существующий сегмент (если он был создан под больший тип),
    // что приводило к SIGBUS у других процессов. Теперь мы так не делаем.
    struct stat st;
    if (fstat(fd, &st) == -1)
    {
        close(fd);
        return nullptr;
    }

    // Если сегмент только что создан (пустой) — задаём нужный размер.
    // Расширение существующего сегмента безопасно: старые данные остаются в начале,
    // новые байты читаются как нули.
    if (create_if_missing && st.st_size == 0)
    {
        if (ftruncate(fd, static_cast<off_t>(size)) == -1)
        {
            close(fd);
            return nullptr;
        }
        st.st_size = size;
    }

    // Проверяем, что сегмент достаточного размера.
    // Раньше эта проверка отсутствовала: если файл меньше запрошенного, mmap
    // проходил успешно, но чтение за концом файла давало SIGBUS при первом же
    // обращении к data_size / type_hash. Теперь отказываем сразу.
    if (static_cast<size_t>(st.st_size) < size)
    {
        close(fd);
        return nullptr;
    }

    // Отображаем в память процесса и получаем void*
    void* ptr = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED)
    {
        close(fd);
        return nullptr;
    }

    info.fd = fd;
    info.ptr = ptr;
#endif

    // 2. Повторная проверка кэша: другой поток мог успеть вставить запись,
    // пока мы делали mmap (гонка "check-then-act"). Если так — освобождаем
    // свои ресурсы и возвращаем указатель победителя.
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = regions_cache_.find(name);
        if (it != regions_cache_.end())
        {
#ifdef _WIN32
            if (info.ptr)
                UnmapViewOfFile(info.ptr);
            if (info.handle)
                CloseHandle(info.handle);
#else
            if (info.ptr)
                munmap(info.ptr, info.size);
            if (info.fd != -1)
                close(info.fd);
#endif
            if (it->second.size < size)
                return nullptr;
            return it->second.ptr;
        }
        regions_cache_[name] = info;
    }
    return info.ptr;
}
