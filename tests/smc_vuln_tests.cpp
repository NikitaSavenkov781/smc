#include "smc.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <ctime>
#endif

namespace
{

int g_passed = 0;
int g_failed = 0;
int g_vuln = 0;

enum class Outcome
{
    Pass,
    Fail,
    Vuln
};

void report(Outcome outcome, const char* name, const std::string& detail)
{
    const char* tag = "PASS";
    if (outcome == Outcome::Fail)
    {
        tag = "FAIL";
        ++g_failed;
    }
    else if (outcome == Outcome::Vuln)
    {
        tag = "VULN";
        ++g_vuln;
    }
    else
    {
        ++g_passed;
    }

    std::cout << "[" << tag << "] " << name;
    if (!detail.empty())
        std::cout << " — " << detail;
    std::cout << "\n";
}

std::string make_topic(const char* suffix)
{
    return std::string("vuln_") + suffix + "_" + std::to_string(
#ifdef _WIN32
        static_cast<unsigned>(::GetCurrentProcessId())
#else
        static_cast<unsigned>(::getpid())
#endif
    );
}

void unlink_topic(const std::string& name)
{
#ifndef _WIN32
    std::string posix = "/" + name;
    ::shm_unlink(posix.c_str());
#else
    (void)name;
#endif
}

// Повтор раскладки SharedPacket<int>.
// Нужен, чтобы тесты могли смотреть и портить поля сегмента напрямую.
struct PacketInt
{
    std::atomic<uint64_t> sequence{0};
    std::atomic<uint32_t> data_size{0};
    std::atomic<uint64_t> type_hash{0};
#ifdef SMC_ENABLE_TIMESYNC
    std::atomic<uint64_t> timestamp{0};
#endif
    std::atomic<uint32_t> writer_pid{0};
    std::atomic<uint64_t> writer_start_id{0};
    std::atomic<uint64_t> writer_lock_seq{0};
    std::atomic<uint64_t> lock_started_ns{0};
    std::atomic<uint32_t> owner_pid{0};
    std::atomic<uint64_t> owner_start_id{0};
    std::atomic<uint64_t> payload_checksum{0};
    std::atomic<uint32_t> frame_valid{0};
    std::atomic<uint32_t> published_slot{0};
    std::atomic<uint32_t> waiters{0};
    std::atomic<uint32_t> notify_seq{0};
    int payload[3]{};
};

uint64_t monotonic_now_ns()
{
#ifdef _WIN32
    LARGE_INTEGER freq{};
    LARGE_INTEGER now{};
    if (!::QueryPerformanceFrequency(&freq) || !::QueryPerformanceCounter(&now) || freq.QuadPart == 0)
        return 0;
    return static_cast<uint64_t>((now.QuadPart * 1000000000ULL) / static_cast<uint64_t>(freq.QuadPart));
#else
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
#endif
}

int* published_payload(PacketInt* packet)
{
    uint32_t slot = packet->published_slot.load(std::memory_order_acquire);
    if (slot > 2)
        slot = 0;
    return &packet->payload[slot];
}

struct MappedRegion
{
#ifdef _WIN32
    void* handle = nullptr;
#else
    int fd = -1;
#endif
    void* ptr = nullptr;
    size_t size = 0;
};

MappedRegion map_topic(const std::string& name, size_t size)
{
    MappedRegion region;
    region.size = size;
#ifdef _WIN32
    HANDLE mapping = ::OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name.c_str());
    if (mapping == nullptr)
        return region;
    region.ptr = ::MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, size);
    if (region.ptr == nullptr)
    {
        ::CloseHandle(mapping);
        return region;
    }
    region.handle = mapping;
#else
    std::string posix = "/" + name;
    region.fd = ::shm_open(posix.c_str(), O_RDWR, 0600);
    if (region.fd == -1)
        return region;

    region.ptr = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, region.fd, 0);
    if (region.ptr == MAP_FAILED)
    {
        ::close(region.fd);
        region.fd = -1;
        region.ptr = nullptr;
    }
#endif
    return region;
}

void unmap_topic(MappedRegion& region)
{
#ifdef _WIN32
    if (region.ptr)
        ::UnmapViewOfFile(region.ptr);
    if (region.handle)
        ::CloseHandle(static_cast<HANDLE>(region.handle));
    region.handle = nullptr;
#else
    if (region.ptr)
        ::munmap(region.ptr, region.size);
    if (region.fd != -1)
        ::close(region.fd);
    region.fd = -1;
#endif
    region.ptr = nullptr;
}

uint64_t start_id_of(uint32_t pid)
{
#ifdef _WIN32
    HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return 0;
    FILETIME create_time{}, exit_time{}, kernel_time{}, user_time{};
    uint64_t start_id = 0;
    if (::GetProcessTimes(process, &create_time, &exit_time, &kernel_time, &user_time))
    {
        ULARGE_INTEGER value;
        value.LowPart = create_time.dwLowDateTime;
        value.HighPart = create_time.dwHighDateTime;
        start_id = static_cast<uint64_t>(value.QuadPart);
    }
    ::CloseHandle(process);
    return start_id;
#else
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
    ++cursor;

    int token_index = 0;
    while (*cursor != '\0')
    {
        while (*cursor == ' ')
            ++cursor;
        if (*cursor == '\0')
            break;
        ++token_index;
        char* token = cursor;
        while (*cursor != '\0' && *cursor != ' ')
            ++cursor;
        if (token_index == 20)
        {
            char saved = *cursor;
            *cursor = '\0';
            uint64_t value = static_cast<uint64_t>(std::strtoull(token, nullptr, 10));
            *cursor = saved;
            return value;
        }
    }
    return 0;
#endif
}

#ifdef _WIN32
std::string self_exe_path()
{
    char path[MAX_PATH];
    const DWORD n = ::GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return {};
    return std::string(path, path + n);
}

std::string hold_event_name(const std::string& topic)
{
    return std::string("Local\\smc_vuln_") + topic;
}

bool spawn_self(const std::string& args, PROCESS_INFORMATION& pi)
{
    const std::string exe = self_exe_path();
    if (exe.empty())
        return false;

    std::string cmd = "\"" + exe + "\" " + args;
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    pi = PROCESS_INFORMATION{};
    return ::CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0,
                            nullptr, nullptr, &si, &pi) != 0;
}

bool wait_process(PROCESS_INFORMATION& pi, DWORD& exit_code, DWORD timeout_ms = 10000)
{
    const DWORD wait = ::WaitForSingleObject(pi.hProcess, timeout_ms);
    exit_code = 1;
    if (wait == WAIT_OBJECT_0)
        ::GetExitCodeProcess(pi.hProcess, &exit_code);
    else
        ::TerminateProcess(pi.hProcess, 1);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    pi = PROCESS_INFORMATION{};
    return wait == WAIT_OBJECT_0;
}

int run_child_and_wait(const std::string& args)
{
    PROCESS_INFORMATION pi{};
    if (!spawn_self(args, pi))
        return -1;
    DWORD exit_code = 1;
    if (!wait_process(pi, exit_code))
        return -1;
    return static_cast<int>(exit_code);
}

uint32_t spawn_and_reap_dead_pid()
{
    PROCESS_INFORMATION pi{};
    if (!spawn_self("--child exit", pi))
        return 0;
    const uint32_t pid = pi.dwProcessId;
    DWORD exit_code = 1;
    wait_process(pi, exit_code);
    return pid;
}

int run_windows_child(int argc, char** argv)
{
    if (argc < 3 || std::string(argv[1]) != "--child")
        return -1;

    const std::string mode = argv[2];
    if (mode == "exit")
        return 0;

    if (argc < 4)
        return 2;

    const std::string topic = argv[3];
    if (mode == "tamper")
    {
        MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
        if (mapped.ptr == nullptr)
            return 1;
        *published_payload(static_cast<PacketInt*>(mapped.ptr)) = 99;
        unmap_topic(mapped);
        return 0;
    }
    if (mode == "hold_write")
    {
        const int value = (argc >= 5) ? std::atoi(argv[4]) : 123;
        smc writer;
        if (!writer.write_smc_data<int>(topic, value))
            return 1;
        HANDLE event = ::CreateEventA(nullptr, TRUE, FALSE, hold_event_name(topic).c_str());
        if (event == nullptr)
            return 1;
        ::WaitForSingleObject(event, 10000);
        ::CloseHandle(event);
        return 0;
    }
    if (mode == "read_reject")
    {
        smc lib;
        int out = 0;
        return lib.read_smc_data<int>(topic, out) ? 2 : 0;
    }
    if (mode == "second_writer")
    {
        smc second;
        return second.write_smc_data<int>(topic, 2) ? 2 : 0;
    }
    if (mode == "wait_block")
    {
        smc lib;
        smc::Subscriber<int> sub(lib, topic);
        int value = 0;
        sub.read(value);
        sub.wait_for_data(std::chrono::milliseconds(15000));
        return 0;
    }
    return 2;
}
#else
uint32_t spawn_and_reap_dead_pid()
{
    pid_t pid = ::fork();
    if (pid == 0)
        _exit(0);
    if (pid < 0)
        return 0;
    int status = 0;
    ::waitpid(pid, &status, 0);
    return static_cast<uint32_t>(pid);
}

bool child_died_from_signal(int status)
{
    return WIFSIGNALED(status);
}
#endif

void test_region_name_validation()
{
    smc lib;
    const int payload = 7;

    const char* bad_names[] = {
        "",
        "bad name",
        "topic/name",
        "../escape",
        "slash\\name",
        "dot.name",
        "имя",
    };

    bool all_rejected = true;
    for (const char* name : bad_names)
    {
        if (lib.write_smc_data<int>(name, payload))
            all_rejected = false;
        int out = 0;
        if (lib.read_smc_data<int>(name, out))
            all_rejected = false;
    }

    std::string too_long(65, 'a');
    if (lib.write_smc_data<int>(too_long, payload))
        all_rejected = false;

    std::string max_ok(64, 'b');
    unlink_topic(max_ok);
    bool max_accepted = lib.write_smc_data<int>(max_ok, payload);
    unlink_topic(max_ok);

    if (all_rejected && max_accepted)
        report(Outcome::Pass, "region_name_validation",
               "опасные и слишком длинные имена отвергаются, 64 символа принимаются");
    else
        report(Outcome::Fail, "region_name_validation",
               "проверка имени региона работает не так, как заявлено");
}

void test_type_mismatch()
{
    const std::string topic = make_topic("type");
    unlink_topic(topic);

    smc writer;
    smc reader;
    bool wrote = writer.write_smc_data<int>(topic, 42);

    double as_double = 0.0;
    bool read_wrong = reader.read_smc_data<double>(topic, as_double);

    struct OtherInt
    {
        int value;
    };
    OtherInt other{};
    bool read_other = reader.read_smc_data<OtherInt>(topic, other);

    int as_int = 0;
    bool read_ok = reader.read_smc_data<int>(topic, as_int);

    unlink_topic(topic);

    if (wrote && !read_wrong && !read_other && read_ok && as_int == 42)
        report(Outcome::Pass, "type_mismatch",
               "чтение чужим типом отвергается, исходный тип читается");
    else
        report(Outcome::Fail, "type_mismatch",
               "несовпадение типа не остановило чтение или запись");
}

void test_undersized_region_no_sigbus()
{
    const std::string topic = make_topic("short");
    unlink_topic(topic);

#ifdef _WIN32
    HANDLE mapping = ::CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                          0, 16, topic.c_str());
    if (mapping == nullptr)
    {
        report(Outcome::Fail, "undersized_region_no_sigbus", "не удалось создать короткий сегмент");
        return;
    }

    const int exit_code = run_child_and_wait("--child read_reject " + topic);
    ::CloseHandle(mapping);

    if (exit_code == 0)
        report(Outcome::Pass, "undersized_region_no_sigbus",
               "короткий сегмент отвергнут без падения процесса");
    else
        report(Outcome::Fail, "undersized_region_no_sigbus",
               "короткий сегмент неожиданно прочитался или дочерний процесс упал");
#else
    std::string posix = "/" + topic;
    int fd = ::shm_open(posix.c_str(), O_CREAT | O_RDWR, 0600);
    if (fd == -1 || ::ftruncate(fd, 16) == -1)
    {
        if (fd != -1)
            ::close(fd);
        unlink_topic(topic);
        report(Outcome::Fail, "undersized_region_no_sigbus", "не удалось создать короткий сегмент");
        return;
    }
    ::close(fd);

    pid_t pid = ::fork();
    if (pid == 0)
    {
        smc lib;
        int out = 0;
        bool ok = lib.read_smc_data<int>(topic, out);
        _exit(ok ? 2 : 0);
    }

    int status = 0;
    ::waitpid(pid, &status, 0);
    unlink_topic(topic);

    if (child_died_from_signal(status))
        report(Outcome::Fail, "undersized_region_no_sigbus",
               "чтение короткого сегмента убило процесс сигналом");
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        report(Outcome::Pass, "undersized_region_no_sigbus",
               "короткий сегмент отвергнут без SIGBUS");
    else
        report(Outcome::Fail, "undersized_region_no_sigbus",
               "короткий сегмент неожиданно прочитался");
#endif
}

void test_larger_type_on_smaller_region()
{
    const std::string topic = make_topic("small_then_big");
    unlink_topic(topic);

    smc lib;
    lib.write_smc_data<int>(topic, 1);

    struct Big
    {
        unsigned char bytes[4096];
    };
    Big big{};
    bool read_big = lib.read_smc_data<Big>(topic, big);
    unlink_topic(topic);

    if (!read_big)
        report(Outcome::Pass, "larger_type_on_smaller_region",
               "чтение большего типа из короткого сегмента отвергнуто");
    else
        report(Outcome::Fail, "larger_type_on_smaller_region",
               "больший тип прочитался из сегмента меньшего размера");
}

void test_shm_permissions()
{
#ifndef _WIN32
    const std::string topic = make_topic("mode");
    unlink_topic(topic);

    smc lib;
    lib.write_smc_data<int>(topic, 5);

    std::string path = "/dev/shm/" + topic;
    struct stat st {};
    bool stated = ::stat(path.c_str(), &st) == 0;
    unlink_topic(topic);

    if (stated && (st.st_mode & 0777) == 0600)
        report(Outcome::Pass, "shm_permissions", "сегмент создаётся с правами 0600");
    else
        report(Outcome::Fail, "shm_permissions", "права сегмента не 0600");
#else
    const std::string topic = make_topic("mode");
    smc lib;
    const bool wrote = lib.write_smc_data<int>(topic, 5);
    HANDLE mapping = ::OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, topic.c_str());
    const bool opened = mapping != nullptr;
    if (mapping)
        ::CloseHandle(mapping);
    lib.unlink_region(topic);

    if (wrote && opened)
        report(Outcome::Pass, "shm_permissions",
               "именованный mapping создаётся и открывается текущим процессом");
    else
        report(Outcome::Fail, "shm_permissions", "не удалось создать или открыть Windows mapping");
#endif
}

void test_dead_writer_recovery()
{
    const std::string topic = make_topic("dead");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 42);

    MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
    if (mapped.ptr == nullptr)
    {
        unlink_topic(topic);
        report(Outcome::Fail, "dead_writer_recovery", "не удалось открыть сегмент для порчи");
        return;
    }

    auto* packet = static_cast<PacketInt*>(mapped.ptr);
    uint32_t dead_pid = spawn_and_reap_dead_pid();
    packet->writer_pid.store(dead_pid, std::memory_order_relaxed);
    packet->writer_start_id.store(1, std::memory_order_relaxed);
    packet->writer_lock_seq.store(3, std::memory_order_release);
    packet->sequence.store(3, std::memory_order_release);
    unmap_topic(mapped);

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);

    MappedRegion after = map_topic(topic, sizeof(PacketInt));
    uint64_t seq = 0;
    if (after.ptr)
        seq = static_cast<PacketInt*>(after.ptr)->sequence.load(std::memory_order_acquire);
    unmap_topic(after);
    unlink_topic(topic);

    if (ok && out == 42 && seq % 2 == 0)
        report(Outcome::Pass, "dead_writer_recovery",
               "замок мёртвого писателя снят, последнее целое значение читается");
    else
        report(Outcome::Fail, "dead_writer_recovery",
               "после имитации краша чтение не восстановилось");
}

void test_live_writer_lock_not_stolen()
{
    const std::string topic = make_topic("live");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 11);

    MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
    if (mapped.ptr == nullptr)
    {
        unlink_topic(topic);
        report(Outcome::Fail, "live_writer_lock_not_stolen", "не удалось открыть сегмент");
        return;
    }

    auto* packet = static_cast<PacketInt*>(mapped.ptr);
#ifdef _WIN32
    uint32_t pid = static_cast<uint32_t>(::GetCurrentProcessId());
#else
    uint32_t pid = static_cast<uint32_t>(::getpid());
#endif
    packet->writer_pid.store(pid, std::memory_order_relaxed);
    packet->writer_start_id.store(start_id_of(pid), std::memory_order_relaxed);
    packet->lock_started_ns.store(monotonic_now_ns(), std::memory_order_release);
    packet->writer_lock_seq.store(3, std::memory_order_release);
    packet->sequence.store(3, std::memory_order_release);

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);
    uint64_t seq = packet->sequence.load(std::memory_order_acquire);

    packet->sequence.store(4, std::memory_order_release);
    unmap_topic(mapped);
    unlink_topic(topic);

    if (ok && out == 11 && seq == 3)
        report(Outcome::Pass, "live_writer_lock_not_stolen",
               "живой владелец сохранил замок, читатель взял последний целый кадр");
    else
        report(Outcome::Fail, "live_writer_lock_not_stolen",
               "замок живого процесса был снят или последний кадр не прочитался");
}

void test_unpublished_lock_not_recovered()
{
    const std::string topic = make_topic("window");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 8);

    MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
    if (mapped.ptr == nullptr)
    {
        unlink_topic(topic);
        report(Outcome::Fail, "unpublished_lock_not_recovered", "не удалось открыть сегмент");
        return;
    }

    auto* packet = static_cast<PacketInt*>(mapped.ptr);
    packet->writer_pid.store(spawn_and_reap_dead_pid(), std::memory_order_relaxed);
    packet->writer_start_id.store(1, std::memory_order_relaxed);
    packet->writer_lock_seq.store(0, std::memory_order_release);
    packet->lock_started_ns.store(0, std::memory_order_release);
    packet->sequence.store(3, std::memory_order_release);

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);
    uint64_t seq = packet->sequence.load(std::memory_order_acquire);

    unmap_topic(mapped);
    unlink_topic(topic);

    if (ok && out == 8 && seq % 2 == 0)
        report(Outcome::Pass, "unpublished_lock_not_recovered",
               "окно между CAS и публикацией владельца закрыто");
    else
        report(Outcome::Fail, "unpublished_lock_not_recovered",
               "замок после неопубликованного владельца не восстановился");
}

void test_torn_payload_after_recovery()
{
    const std::string topic = make_topic("torn");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 42);

    MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
    if (mapped.ptr == nullptr)
    {
        unlink_topic(topic);
        report(Outcome::Fail, "torn_payload_after_recovery", "не удалось открыть сегмент");
        return;
    }

    auto* packet = static_cast<PacketInt*>(mapped.ptr);
    *published_payload(packet) = 0x11111111;
    packet->writer_pid.store(spawn_and_reap_dead_pid(), std::memory_order_relaxed);
    packet->writer_start_id.store(1, std::memory_order_relaxed);
    packet->lock_started_ns.store(monotonic_now_ns(), std::memory_order_release);
    packet->writer_lock_seq.store(3, std::memory_order_release);
    packet->sequence.store(3, std::memory_order_release);
    unmap_topic(mapped);

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);
    unlink_topic(topic);

    if (ok && out == 0x11111111)
        report(Outcome::Fail, "torn_payload_after_recovery",
               "после снятия замка читатель принял недописанный payload");
    else if (!ok)
        report(Outcome::Pass, "torn_payload_after_recovery",
               "после порчи payload чтение отвергнуто");
    else
        report(Outcome::Fail, "torn_payload_after_recovery",
               "чтение вернуло неожиданное значение");
}

void test_reader_can_tamper_payload()
{
    const std::string topic = make_topic("tamper");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 42);

#ifdef _WIN32
    const int exit_code = run_child_and_wait("--child tamper " + topic);
    const bool child_ok = exit_code == 0;
#else
    pid_t pid = ::fork();
    if (pid == 0)
    {
        smc reader;
        int value = 0;
        reader.read_smc_data<int>(topic, value);

        MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
        if (mapped.ptr)
        {
            *published_payload(static_cast<PacketInt*>(mapped.ptr)) = 99;
            unmap_topic(mapped);
            _exit(0);
        }
        _exit(1);
    }

    int status = 0;
    ::waitpid(pid, &status, 0);
    const bool child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
#endif

    smc observer;
    int out = 0;
    bool ok = observer.read_smc_data<int>(topic, out);
    unlink_topic(topic);

    if (child_ok && ok && out == 99)
        report(Outcome::Fail, "reader_can_tamper_payload",
               "подмена payload прошла без обнаружения");
    else if (child_ok && !ok)
        report(Outcome::Pass, "reader_can_tamper_payload",
               "подмена payload обнаружена по контрольной сумме");
    else
        report(Outcome::Fail, "reader_can_tamper_payload",
               "дочерний процесс не смог изменить payload или чтение вернуло неожиданный результат");
}

void test_stale_region_after_exit()
{
    const std::string topic = make_topic("stale");
    unlink_topic(topic);

#ifdef _WIN32
    HANDLE event = ::CreateEventA(nullptr, TRUE, FALSE, hold_event_name(topic).c_str());
    if (event == nullptr)
    {
        report(Outcome::Fail, "stale_region_after_exit", "не удалось создать событие удержания писателя");
        return;
    }

    PROCESS_INFORMATION pi{};
    if (!spawn_self("--child hold_write " + topic + " 123", pi))
    {
        ::CloseHandle(event);
        report(Outcome::Fail, "stale_region_after_exit", "не удалось запустить писателя");
        return;
    }

    smc holder;
    int primed = 0;
    bool mapped = false;
    for (int i = 0; i < 100; ++i)
    {
        if (holder.read_smc_data<int>(topic, primed) && primed == 123)
        {
            mapped = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    ::SetEvent(event);
    DWORD exit_code = 1;
    wait_process(pi, exit_code);
    ::CloseHandle(event);

    int out = 0;
    const bool ok = holder.read_smc_data<int>(topic, out);
    const bool alive = holder.publisher_alive<int>(topic);
    holder.unlink_region(topic);

    if (mapped && exit_code == 0 && ok && out == 123 && !alive)
        report(Outcome::Pass, "stale_region_after_exit",
               "пока mapping удерживается, кадр доступен, но писатель уже мёртв");
    else if (ok && alive)
        report(Outcome::Fail, "stale_region_after_exit",
               "после выхода писателя publisher_alive всё ещё true");
    else
        report(Outcome::Fail, "stale_region_after_exit",
               "после выхода писателя кадр не прочитался");
#else
    pid_t pid = ::fork();
    if (pid == 0)
    {
        smc writer;
        writer.write_smc_data<int>(topic, 123);
        _exit(0);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);

    smc late;
    int out = 0;
    bool ok = late.read_smc_data<int>(topic, out);
    bool alive = late.publisher_alive<int>(topic);
    unlink_topic(topic);

    if (ok && out == 123 && !alive)
        report(Outcome::Pass, "stale_region_after_exit",
               "последний кадр доступен, но библиотека сообщает, что писатель уже мёртв");
    else if (ok && alive)
        report(Outcome::Fail, "stale_region_after_exit",
               "после выхода писателя publisher_alive всё ещё true");
    else
        report(Outcome::Fail, "stale_region_after_exit",
               "поздний читатель не смог прочитать последний кадр");
#endif
}

void test_odd_sequence_dos()
{
    const std::string topic = make_topic("dos");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 1);

    MappedRegion mapped = map_topic(topic, sizeof(PacketInt));
    if (mapped.ptr == nullptr)
    {
        unlink_topic(topic);
        report(Outcome::Fail, "odd_sequence_dos", "не удалось открыть сегмент");
        return;
    }

    auto* packet = static_cast<PacketInt*>(mapped.ptr);
#ifdef _WIN32
    uint32_t pid = static_cast<uint32_t>(::GetCurrentProcessId());
#else
    uint32_t pid = static_cast<uint32_t>(::getpid());
#endif
    packet->writer_pid.store(pid, std::memory_order_relaxed);
    packet->writer_start_id.store(start_id_of(pid), std::memory_order_relaxed);
    packet->lock_started_ns.store(monotonic_now_ns(), std::memory_order_release);
    packet->writer_lock_seq.store(5, std::memory_order_release);
    packet->sequence.store(5, std::memory_order_release);

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);

    packet->sequence.store(6, std::memory_order_release);
    unmap_topic(mapped);
    unlink_topic(topic);

    if (ok && out == 1)
        report(Outcome::Pass, "odd_sequence_dos",
               "залипший нечётный sequence больше не блокирует чтение последнего кадра");
    else
        report(Outcome::Fail, "odd_sequence_dos",
               "чтение не пережило залипший нечётный sequence");
}

void test_seqlock_starvation()
{
    const std::string topic = make_topic("flood");
    unlink_topic(topic);

    struct Big
    {
        unsigned char bytes[65536];
        int seq;
    };

    smc writer;
    Big first{};
    writer.write_smc_data<Big>(topic, first, false);

    std::atomic<bool> stop{false};
    std::thread flood([&] {
        smc local;
        Big value{};
        int seq = 1;
        while (!stop.load(std::memory_order_relaxed))
        {
            value.seq = seq++;
            local.write_smc_data<Big>(topic, value, false);
        }
    });

    smc reader;
    int failures = 0;
    int successes = 0;
    for (int i = 0; i < 200; ++i)
    {
        Big out{};
        if (reader.read_smc_data<Big>(topic, out))
            ++successes;
        else
            ++failures;
    }

    stop.store(true, std::memory_order_relaxed);
    flood.join();
    unlink_topic(topic);

    if (failures > 0)
        report(Outcome::Fail, "seqlock_starvation",
               "при плотной записи большого кадра читатель не всегда успевает снять снимок: fail=" +
                   std::to_string(failures) + " ok=" + std::to_string(successes));
    else
        report(Outcome::Pass, "seqlock_starvation",
               "200 чтений большого кадра прошли на фоне непрерывной записи");
}

void test_two_writers_overwrite()
{
    const std::string topic = make_topic("twowr");
    unlink_topic(topic);

    smc first;
    if (!first.write_smc_data<int>(topic, 1))
    {
        unlink_topic(topic);
        report(Outcome::Fail, "two_writers_overwrite", "первый писатель не смог записать");
        return;
    }

#ifdef _WIN32
    const int exit_code = run_child_and_wait("--child second_writer " + topic);
    const bool second_rejected = exit_code == 0;
#else
    pid_t pid = ::fork();
    if (pid == 0)
    {
        smc second;
        bool wrote = second.write_smc_data<int>(topic, 2);
        _exit(wrote ? 2 : 0);
    }

    int status = 0;
    ::waitpid(pid, &status, 0);
    const bool second_rejected = WIFEXITED(status) && WEXITSTATUS(status) == 0;
#endif

    smc reader;
    int out = 0;
    bool ok = reader.read_smc_data<int>(topic, out);
    unlink_topic(topic);

    if (second_rejected && ok && out == 1)
        report(Outcome::Pass, "two_writers_overwrite",
               "второй живой процесс не смог перехватить топик");
    else
        report(Outcome::Fail, "two_writers_overwrite",
               "второй писатель изменил ячейку или первый кадр пропал");
}

void test_wait_for_data_wakeup()
{
    const std::string topic = make_topic("wait");
    unlink_topic(topic);

    std::atomic<bool> ready{false};
    std::atomic<bool> got{false};
    std::thread reader([&] {
        smc lib;
        smc::Subscriber<int> sub(lib, topic);
        ready.store(true, std::memory_order_release);
        if (sub.wait_for_data(std::chrono::milliseconds(1000)))
        {
            int value = 0;
            if (sub.read(value) && value == 77)
                got.store(true, std::memory_order_release);
        }
    });

    while (!ready.load(std::memory_order_acquire))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    smc writer;
    writer.write_smc_data<int>(topic, 77);
    reader.join();
    unlink_topic(topic);

    if (got.load(std::memory_order_acquire))
        report(Outcome::Pass, "wait_for_data_wakeup",
               "читатель проснулся после публикации кадра");
    else
        report(Outcome::Fail, "wait_for_data_wakeup",
               "ожидание не увидело новый кадр");
}

void test_waiters_leak_after_killed_reader()
{
    const std::string topic = make_topic("waiters");
    unlink_topic(topic);

    smc writer;
    writer.write_smc_data<int>(topic, 1);

#ifdef _WIN32
    PROCESS_INFORMATION pi{};
    if (!spawn_self("--child wait_block " + topic, pi))
    {
        report(Outcome::Fail, "waiters_leak_after_killed_reader", "не удалось запустить читателя");
        return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    ::TerminateProcess(pi.hProcess, 1);
    DWORD exit_code = 1;
    wait_process(pi, exit_code);
#else
    pid_t pid = ::fork();
    if (pid == 0)
    {
        smc lib;
        smc::Subscriber<int> sub(lib, topic);
        int value = 0;
        sub.read(value);
        sub.wait_for_data(std::chrono::milliseconds(5000));
        _exit(0);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    ::kill(pid, SIGKILL);
    int status = 0;
    ::waitpid(pid, &status, 0);
#endif

    std::atomic<bool> ready{false};
    std::atomic<bool> got{false};
    std::thread waiter([&] {
        smc lib;
        smc::Subscriber<int> sub(lib, topic);
        int value = 0;
        sub.read(value);
        ready.store(true, std::memory_order_release);
        if (sub.wait_for_data(std::chrono::milliseconds(1000)))
        {
            if (sub.read(value) && value == 2)
                got.store(true, std::memory_order_release);
        }
    });

    while (!ready.load(std::memory_order_acquire))
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    writer.write_smc_data<int>(topic, 2);
    waiter.join();
    unlink_topic(topic);

    if (got.load(std::memory_order_acquire))
        report(Outcome::Pass, "waiters_leak_after_killed_reader",
               "после смерти читателя новый подписчик всё равно просыпается");
    else
        report(Outcome::Fail, "waiters_leak_after_killed_reader",
               "утечка waiters помешала пробуждению следующего читателя");
}

void test_domain_isolation()
{
    const std::string topic = make_topic("domain");
    unlink_topic(topic);
    unlink_topic(std::string("dom_a.") + topic);
    unlink_topic(std::string("dom_b.") + topic);

    smc writer_a("dom_a");
    smc writer_b("dom_b");
    smc reader_a("dom_a");
    smc plain;

    const bool wrote_a = writer_a.write_smc_data<int>(topic, 11);
    const bool wrote_b = writer_b.write_smc_data<int>(topic, 22);

    int from_a = 0;
    int from_b = 0;
    int from_plain = 0;
    const bool read_a = reader_a.read_smc_data<int>(topic, from_a);
    const bool read_b = writer_b.read_smc_data<int>(topic, from_b);
    const bool read_plain = plain.read_smc_data<int>(topic, from_plain);

    std::string qualified;
    const bool named = writer_a.qualified_region_name(topic, qualified) &&
                       qualified == ("dom_a." + topic);

    writer_a.unlink_region(topic);
    writer_b.unlink_region(topic);
    unlink_topic(topic);
    unlink_topic(std::string("dom_a.") + topic);
    unlink_topic(std::string("dom_b.") + topic);

    if (wrote_a && wrote_b && read_a && from_a == 11 && read_b && from_b == 22 &&
        !read_plain && named)
        report(Outcome::Pass, "domain_isolation",
               "одинаковый топик в разных доменах открывает разные регионы");
    else
        report(Outcome::Fail, "domain_isolation",
               "домены не изолировали топик или имя региона собрано неверно");
}

void test_domain_validation()
{
    const std::string topic = make_topic("domchk");
    unlink_topic(topic);
    unlink_topic(std::string("ok_domain.") + topic);

    smc bad("bad domain");
    const bool invalid_rejected = !bad.write_smc_data<int>(topic, 1);

    smc lib;
    const bool set_ok = lib.set_domain("ok_domain");
    const std::string long_topic(60, 't');
    const bool too_long_rejected = !lib.write_smc_data<int>(long_topic, 1);
    const bool dotted_topic_rejected = !lib.write_smc_data<int>("dot.name", 1);

    const bool wrote = lib.write_smc_data<int>(topic, 5);
    const bool change_after_open_rejected = !lib.set_domain("other");

    lib.unlink_region(topic);
    unlink_topic(std::string("ok_domain.") + topic);

    if (invalid_rejected && set_ok && too_long_rejected && dotted_topic_rejected &&
        wrote && change_after_open_rejected)
        report(Outcome::Pass, "domain_validation",
               "плохой домен, слишком длинное имя и смена домена после открытия отвергаются");
    else
        report(Outcome::Fail, "domain_validation",
               "проверка домена работает не так, как заявлено");
}

void test_skip_if_unchanged_keeps_sequence()
{
    const std::string topic = make_topic("skip");
    unlink_topic(topic);

    smc lib;
    lib.write_smc_data<int>(topic, 5);
    uint64_t seq1 = 0;
    int out = 0;
    lib.read_smc_data<int>(topic, out, &seq1);

    bool skipped = lib.write_smc_data<int>(topic, 5, true);
    uint64_t seq2 = 0;
    lib.read_smc_data<int>(topic, out, &seq2);
    unlink_topic(topic);

    if (skipped && seq1 == seq2)
        report(Outcome::Pass, "skip_if_unchanged_keeps_sequence",
               "повтор тех же байт не двигает sequence");
    else
        report(Outcome::Fail, "skip_if_unchanged_keeps_sequence",
               "повторная запись изменила sequence");
}

} // namespace

int main(int argc, char** argv)
{
#ifdef _WIN32
    const int child_status = run_windows_child(argc, argv);
    if (child_status >= 0)
        return child_status;
#else
    (void)argc;
    (void)argv;
#endif

    std::cout << "SMC vulnerability checks\n";

    test_region_name_validation();
    test_type_mismatch();
    test_undersized_region_no_sigbus();
    test_larger_type_on_smaller_region();
    test_shm_permissions();
    test_dead_writer_recovery();
    test_live_writer_lock_not_stolen();
    test_unpublished_lock_not_recovered();
    test_torn_payload_after_recovery();
    test_reader_can_tamper_payload();
    test_stale_region_after_exit();
    test_odd_sequence_dos();
    test_seqlock_starvation();
    test_two_writers_overwrite();
    test_wait_for_data_wakeup();
    test_waiters_leak_after_killed_reader();
    test_domain_isolation();
    test_domain_validation();
    test_skip_if_unchanged_keeps_sequence();

    std::cout << "\nИтого: PASS=" << g_passed
              << " FAIL=" << g_failed
              << " VULN=" << g_vuln << "\n";
    return g_failed == 0 ? 0 : 1;
}
