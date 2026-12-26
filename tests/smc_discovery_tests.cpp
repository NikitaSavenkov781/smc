#include "smc.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace
{

int g_passed = 0;
int g_failed = 0;

void report(bool ok, const char* name, const std::string& detail)
{
    if (ok)
        ++g_passed;
    else
        ++g_failed;

    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name;
    if (!detail.empty())
        std::cout << " — " << detail;
    std::cout << "\n";
}

std::string make_id(const char* suffix)
{
#ifdef _WIN32
    const unsigned id = static_cast<unsigned>(::GetCurrentProcessId());
#else
    const unsigned id = static_cast<unsigned>(::getpid());
#endif
    return std::string("disc_") + suffix + "_" + std::to_string(id);
}

bool has_pid(const std::vector<smc_registry::Participant>& participants, uint32_t pid)
{
    for (const auto& participant : participants)
    {
        if (participant.pid == pid)
            return true;
    }
    return false;
}

bool has_topic(const std::vector<std::string>& topics, const std::string& topic)
{
    for (const auto& item : topics)
    {
        if (item == topic)
            return true;
    }
    return false;
}

uint32_t current_pid()
{
#ifdef _WIN32
    return static_cast<uint32_t>(::GetCurrentProcessId());
#else
    return static_cast<uint32_t>(::getpid());
#endif
}

#ifdef _WIN32
std::string self_exe_path()
{
    char path[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return {};
    return std::string(path);
}

bool spawn_hold_publisher(const std::string& domain, const std::string& topic, PROCESS_INFORMATION& pi)
{
    const std::string exe = self_exe_path();
    if (exe.empty())
        return false;

    std::string cmd = "\"" + exe + "\" --child " + domain + " " + topic;
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    pi = PROCESS_INFORMATION{};
    return ::CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0,
                            nullptr, nullptr, &si, &pi) != 0;
}
#endif

int run_child(int argc, char** argv)
{
    if (argc < 4 || std::string(argv[1]) != "--child")
        return -1;

    smc lib(argv[2]);
    if (!lib.write_smc_data<int>(argv[3], 7))
        return 2;

    std::this_thread::sleep_for(std::chrono::seconds(15));
    return 0;
}

bool has_node(const std::vector<smc_registry::Participant>& participants, const std::string& node)
{
    for (const auto& participant : participants)
    {
        if (participant.node == node)
            return true;
    }
    return false;
}

void test_node_name_bound_to_process()
{
    const std::string domain = make_id("node");
    const std::string topic = "named";
    smc lib(domain);

    const bool named = lib.set_node_name("camera_front");
    const bool wrote = lib.write_smc_data<int>(topic, 3);
    const auto publishers = lib.list_publishers(topic);
    const bool rejected = !lib.set_node_name("bad name");

    const bool ok = named && wrote && rejected &&
                    lib.node_name() == "camera_front" &&
                    has_node(publishers, "camera_front") &&
                    has_pid(publishers, current_pid());
    report(ok, "node_name_bound_to_process",
           ok ? "имя ноды записано в реестр вместе с PID процесса"
              : "реестр не сохранил имя ноды или принял недопустимое имя");

    lib.unlink_region(topic);
    lib.unlink_registry();
}

void test_publisher_and_subscriber_visible()
{
    const std::string domain = make_id("local");
    const std::string topic = "telemetry";
    smc lib(domain);

    const bool wrote = lib.write_smc_data<int>(topic, 42);
    int value = 0;
    const bool read = lib.read_smc_data<int>(topic, value);

    const auto publishers = lib.list_publishers(topic);
    const auto subscribers = lib.list_subscribers(topic);
    const auto topics = lib.list_topics();
    const uint32_t pid = current_pid();

    const bool ok = wrote && read && value == 42 &&
                    has_pid(publishers, pid) &&
                    has_pid(subscribers, pid) &&
                    has_topic(topics, topic);
    report(ok, "publisher_and_subscriber_visible",
           ok ? "после записи и чтения процесс виден как издатель и подписчик"
              : "реестр не показал текущего издателя или подписчика");

    lib.unlink_region(topic);
    lib.unlink_registry();
}

void test_wrappers_announce_before_io()
{
    const std::string domain = make_id("wrap");
    const std::string topic = "commands";
    smc lib(domain);
    smc::Publisher<int> pub(lib, topic);
    smc::Subscriber<int> sub(lib, topic);

    const uint32_t pid = current_pid();
    const bool ok = has_pid(lib.list_publishers(topic), pid) &&
                    has_pid(lib.list_subscribers(topic), pid);
    report(ok, "wrappers_announce_before_io",
           ok ? "Publisher и Subscriber регистрируются при создании"
              : "обёртки не попали в реестр до первой передачи");

    lib.unlink_region(topic);
    lib.unlink_registry();
}

void test_domain_isolation()
{
    const std::string topic = "shared";
    smc alpha(make_id("alpha"));
    smc beta(make_id("beta"));

    alpha.write_smc_data<int>(topic, 1);
    beta.write_smc_data<int>(topic, 2);

    const bool ok = has_pid(alpha.list_publishers(topic), current_pid()) &&
                    has_pid(beta.list_publishers(topic), current_pid()) &&
                    alpha.list_topics().size() == 1 &&
                    beta.list_topics().size() == 1;
    report(ok, "domain_isolation",
           ok ? "реестры доменов не смешивают одинаковые имена топиков"
              : "обнаружение протекло между доменами");

    alpha.unlink_region(topic);
    beta.unlink_region(topic);
    alpha.unlink_registry();
    beta.unlink_registry();
}

void test_destructor_retracts()
{
    const std::string domain = make_id("dtor");
    const std::string topic = "state";
    {
        smc lib(domain);
        lib.write_smc_data<int>(topic, 5);
        if (!has_pid(lib.list_publishers(topic), current_pid()))
        {
            report(false, "destructor_retracts", "издатель не зарегистрировался");
            lib.unlink_region(topic);
            lib.unlink_registry();
            return;
        }
    }

    smc observer(domain);
    const bool gone = observer.list_publishers(topic).empty();
    report(gone, "destructor_retracts",
           gone ? "после разрушения smc запись издателя снята"
                : "разрушенный объект оставил себя в реестре");

    observer.unlink_region(topic);
    observer.unlink_registry();
}

void test_reserved_topic_rejected()
{
    smc lib(make_id("reserved"));
    const bool rejected = !lib.write_smc_data<int>("smc_registry", 1);
    report(rejected, "reserved_topic_rejected",
           rejected ? "имя служебного реестра нельзя занять обычным топиком"
                    : "топик smc_registry удалось открыть");
    lib.unlink_registry();
}

void test_dead_publisher_is_collected()
{
    const std::string domain = make_id("dead");
    const std::string topic = "alive";
    smc observer(domain);

#ifdef _WIN32
    PROCESS_INFORMATION pi{};
    if (!spawn_hold_publisher(domain, topic, pi))
    {
        report(false, "dead_publisher_is_collected", "не удалось запустить дочерний процесс");
        observer.unlink_registry();
        return;
    }
    const uint32_t child_pid = pi.dwProcessId;
#else
    const pid_t child = ::fork();
    if (child < 0)
    {
        report(false, "dead_publisher_is_collected", "fork не удался");
        observer.unlink_registry();
        return;
    }
    if (child == 0)
    {
        smc lib(domain);
        lib.write_smc_data<int>(topic, 7);
        std::this_thread::sleep_for(std::chrono::seconds(15));
        _exit(0);
    }
    const uint32_t child_pid = static_cast<uint32_t>(child);
#endif

    bool seen = false;
    for (int i = 0; i < 50; ++i)
    {
        if (has_pid(observer.list_publishers(topic), child_pid))
        {
            seen = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

#ifdef _WIN32
    ::TerminateProcess(pi.hProcess, 1);
    ::WaitForSingleObject(pi.hProcess, 5000);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
#else
    ::kill(child, SIGKILL);
    int status = 0;
    ::waitpid(child, &status, 0);
#endif

    bool collected = false;
    for (int i = 0; i < 50; ++i)
    {
        if (!has_pid(observer.list_publishers(topic), child_pid))
        {
            collected = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    const bool ok = seen && collected;
    report(ok, "dead_publisher_is_collected",
           ok ? "живой дочерний издатель был виден, после смерти запись снята"
              : "реестр не увидел живого издателя или не убрал мёртвый PID");

    observer.unlink_region(topic);
    observer.unlink_registry();
}

} // namespace

int main(int argc, char** argv)
{
    const int child = run_child(argc, argv);
    if (child >= 0)
        return child;

    std::cout << "SMC discovery checks\n";
    test_node_name_bound_to_process();
    test_publisher_and_subscriber_visible();
    test_wrappers_announce_before_io();
    test_domain_isolation();
    test_destructor_retracts();
    test_reserved_topic_rejected();
    test_dead_publisher_is_collected();

    std::cout << "\nИтого: PASS=" << g_passed << " FAIL=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
