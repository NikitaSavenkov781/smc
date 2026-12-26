#include "smc.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#else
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

std::string make_topic(const char* suffix)
{
#ifdef _WIN32
    const unsigned id = static_cast<unsigned>(::GetCurrentProcessId());
#else
    const unsigned id = static_cast<unsigned>(::getpid());
#endif
    return std::string("dom_") + suffix + "_" + std::to_string(id);
}

void cleanup(smc& lib, const std::string& topic)
{
    lib.unlink_region(topic);
}

void test_qualified_name_format()
{
    smc plain;
    smc robot("robot");
    std::string plain_name;
    std::string robot_name;
    const bool plain_ok = plain.qualified_region_name("data_topic", plain_name) &&
                          plain_name == "data_topic" &&
                          plain.domain().empty();
    const bool robot_ok = robot.qualified_region_name("data_topic", robot_name) &&
                          robot_name == "robot.data_topic" &&
                          robot.domain() == "robot";

    std::string too_long;
    const std::string topic(60, 't');
    const bool length_rejected = !robot.qualified_region_name(topic, too_long);

    report(plain_ok && robot_ok && length_rejected,
           "qualified_name_format",
           "без домена имя топика не меняется, с доменом получается domain.topic");
}

void test_same_domain_exchange()
{
    const std::string topic = make_topic("same");
    smc writer("alpha");
    smc reader("alpha");
    cleanup(writer, topic);

    const bool wrote = writer.write_smc_data<int>(topic, 41);
    int value = 0;
    const bool read = reader.read_smc_data<int>(topic, value);

    cleanup(writer, topic);
    cleanup(reader, topic);

    report(wrote && read && value == 41,
           "same_domain_exchange",
           "писатель и читатель одного домена видят общий кадр");
}

void test_different_domain_isolation()
{
    const std::string topic = make_topic("diff");
    smc writer_a("alpha");
    smc writer_b("beta");
    smc reader_a("alpha");
    smc reader_b("beta");
    cleanup(writer_a, topic);
    cleanup(writer_b, topic);

    const bool wrote_a = writer_a.write_smc_data<int>(topic, 11);
    const bool wrote_b = writer_b.write_smc_data<int>(topic, 22);

    int from_a = 0;
    int from_b = 0;
    int from_cross = 0;
    const bool read_a = reader_a.read_smc_data<int>(topic, from_a);
    const bool read_b = reader_b.read_smc_data<int>(topic, from_b);
    const bool cross = reader_b.read_smc_data<int>(topic, from_cross);

    cleanup(writer_a, topic);
    cleanup(writer_b, topic);
    cleanup(reader_a, topic);
    cleanup(reader_b, topic);

    report(wrote_a && wrote_b && read_a && from_a == 11 && read_b && from_b == 22 &&
               cross && from_cross == 22,
           "different_domain_isolation",
           "одинаковый топик в alpha и beta хранит разные значения");
}

void test_empty_domain_is_separate()
{
    const std::string topic = make_topic("plain");
    smc named("alpha");
    smc plain;
    cleanup(named, topic);
    cleanup(plain, topic);

    const bool wrote_named = named.write_smc_data<int>(topic, 7);
    int from_plain = 0;
    const bool plain_sees_named = plain.read_smc_data<int>(topic, from_plain);

    const bool wrote_plain = plain.write_smc_data<int>(topic, 8);
    int from_named = 0;
    int from_plain_again = 0;
    const bool named_read = named.read_smc_data<int>(topic, from_named);
    const bool plain_read = plain.read_smc_data<int>(topic, from_plain_again);

    cleanup(named, topic);
    cleanup(plain, topic);

    report(wrote_named && !plain_sees_named && wrote_plain && named_read &&
               from_named == 7 && plain_read && from_plain_again == 8,
           "empty_domain_is_separate",
           "топик без домена не пересекается с тем же топиком внутри домена");
}

void test_publisher_subscriber_same_domain()
{
    const std::string topic = make_topic("pubsub");
    smc writer("alpha");
    smc reader("alpha");
    cleanup(writer, topic);

    smc::Publisher<int> pub(writer, topic);
    smc::Subscriber<int> sub(reader, topic);

    const bool wrote = pub.write(55);
    int value = 0;
    const bool waited = sub.wait_for_data(std::chrono::milliseconds(300));
    const bool read = sub.read(value);

    cleanup(writer, topic);
    cleanup(reader, topic);

    report(wrote && waited && read && value == 55,
           "publisher_subscriber_same_domain",
           "обёртки Publisher/Subscriber работают внутри одного домена");
}

void test_wait_does_not_cross_domain()
{
    const std::string topic = make_topic("wait");
    smc writer_a("alpha");
    smc writer_b("beta");
    smc reader_b("beta");
    cleanup(writer_a, topic);
    cleanup(writer_b, topic);

    writer_b.write_smc_data<int>(topic, 1);

    smc::Subscriber<int> sub(reader_b, topic);
    int primed = 0;
    sub.read(primed);

    std::atomic<bool> woke_too_early{false};
    std::atomic<bool> woke_on_own_domain{false};
    std::thread waiter([&] {
        if (sub.wait_for_data(std::chrono::milliseconds(250)))
            woke_too_early.store(true, std::memory_order_release);
        if (sub.wait_for_data(std::chrono::milliseconds(500)))
            woke_on_own_domain.store(true, std::memory_order_release);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    writer_a.write_smc_data<int>(topic, 99);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    writer_b.write_smc_data<int>(topic, 2);
    waiter.join();

    int value = 0;
    const bool read = sub.read(value);

    cleanup(writer_a, topic);
    cleanup(writer_b, topic);
    cleanup(reader_b, topic);

    report(!woke_too_early.load(std::memory_order_acquire) &&
               woke_on_own_domain.load(std::memory_order_acquire) &&
               read && value == 2,
           "wait_does_not_cross_domain",
           "ожидание в beta не реагирует на запись в alpha");
}

void test_unlink_one_domain_keeps_other()
{
    const std::string topic = make_topic("unlink");
    smc writer_a("alpha");
    smc writer_b("beta");
    cleanup(writer_a, topic);
    cleanup(writer_b, topic);

    writer_a.write_smc_data<int>(topic, 3);
    writer_b.write_smc_data<int>(topic, 4);
    const bool unlinked_a = writer_a.unlink_region(topic);

    smc reader_a("alpha");
    smc reader_b("beta");
    int from_a = 0;
    int from_b = 0;
    const bool read_a = reader_a.read_smc_data<int>(topic, from_a);
    const bool read_b = reader_b.read_smc_data<int>(topic, from_b);

    cleanup(writer_b, topic);
    cleanup(reader_a, topic);
    cleanup(reader_b, topic);

    report(unlinked_a && !read_a && read_b && from_b == 4,
           "unlink_one_domain_keeps_other",
           "удаление alpha.topic не трогает beta.topic");
}

void test_type_hash_is_per_domain()
{
    const std::string topic = make_topic("hash");
    smc writer_a("alpha");
    smc writer_b("beta");
    smc reader_a("alpha");
    smc reader_b("beta");
    cleanup(writer_a, topic);
    cleanup(writer_b, topic);

    writer_a.set_type_hash(topic, 0x11111111ULL);
    reader_a.set_type_hash(topic, 0x11111111ULL);
    writer_b.set_type_hash(topic, 0x22222222ULL);
    reader_b.set_type_hash(topic, 0x22222222ULL);

    const bool wrote_a = writer_a.write_smc_data<int>(topic, 15);
    const bool wrote_b = writer_b.write_smc_data<int>(topic, 16);

    int from_a = 0;
    int from_b = 0;
    const bool read_a = reader_a.read_smc_data<int>(topic, from_a);
    const bool read_b = reader_b.read_smc_data<int>(topic, from_b);

    smc stranger("alpha");
    int from_stranger = 0;
    const bool stranger_read = stranger.read_smc_data<int>(topic, from_stranger);

    cleanup(writer_a, topic);
    cleanup(writer_b, topic);
    cleanup(reader_a, topic);
    cleanup(reader_b, topic);
    cleanup(stranger, topic);

    report(wrote_a && wrote_b && read_a && from_a == 15 && read_b && from_b == 16 &&
               !stranger_read,
           "type_hash_is_per_domain",
           "свой хеш типа действует внутри домена и не протекает в другой");
}

void test_has_new_data_is_per_domain()
{
    const std::string topic = make_topic("fresh");
    smc writer_a("alpha");
    smc reader_a("alpha");
    smc reader_b("beta");
    cleanup(writer_a, topic);

    smc::Subscriber<int> sub_a(reader_a, topic);
    smc::Subscriber<int> sub_b(reader_b, topic);

    writer_a.write_smc_data<int>(topic, 21);
    const bool fresh_a = sub_a.has_new_data();
    const bool fresh_b = sub_b.has_new_data();

    cleanup(writer_a, topic);
    cleanup(reader_a, topic);
    cleanup(reader_b, topic);

    report(fresh_a && !fresh_b,
           "has_new_data_is_per_domain",
           "новый кадр виден только подписчику того же домена");
}

void test_domain_can_change_before_open()
{
    const std::string topic = make_topic("switch");
    smc lib;
    const bool first = lib.set_domain("alpha");
    const bool second = lib.set_domain("beta");
    cleanup(lib, topic);

    const bool wrote = lib.write_smc_data<int>(topic, 31);
    smc reader_beta("beta");
    smc reader_alpha("alpha");
    int from_beta = 0;
    int from_alpha = 0;
    const bool beta_read = reader_beta.read_smc_data<int>(topic, from_beta);
    const bool alpha_read = reader_alpha.read_smc_data<int>(topic, from_alpha);

    cleanup(lib, topic);
    cleanup(reader_beta, topic);
    cleanup(reader_alpha, topic);

    report(first && second && wrote && beta_read && from_beta == 31 && !alpha_read,
           "domain_can_change_before_open",
           "до первого открытия домен можно сменить, кадр попадает в новый домен");
}

} // namespace

int main()
{
    std::cout << "SMC domain separation checks\n";

    test_qualified_name_format();
    test_same_domain_exchange();
    test_different_domain_isolation();
    test_empty_domain_is_separate();
    test_publisher_subscriber_same_domain();
    test_wait_does_not_cross_domain();
    test_unlink_one_domain_keeps_other();
    test_type_hash_is_per_domain();
    test_has_new_data_is_per_domain();
    test_domain_can_change_before_open();

    std::cout << "\nИтого: PASS=" << g_passed
              << " FAIL=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
