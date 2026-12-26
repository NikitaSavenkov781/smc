#include "smc.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

struct Telemetry
{
    int id = 0;
    std::string name;
};

namespace smc_codec
{
template <>
struct codec<Telemetry>
{
    static constexpr bool enabled = true;
    static const char* schema() { return "smc.telemetry.v1"; }

    static bool encode(const Telemetry& value, byte_writer& out)
    {
        return out.write_bytes(&value.id, sizeof(value.id)) &&
               codec<std::string>::encode(value.name, out);
    }

    static bool decode(byte_reader& in, Telemetry& value)
    {
        if (!in.read_bytes(&value.id, sizeof(value.id)))
            return false;
        uint32_t size = 0;
        if (!in.read_u32(size))
            return false;
        value.name.assign(size, '\0');
        if (size > 0 && !in.read_bytes(&value.name[0], size))
            return false;
        return in.finished();
    }
};
}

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
    return std::string("ser_") + suffix + "_" + std::to_string(id);
}

void test_string_roundtrip()
{
    const std::string topic = make_topic("str");
    smc writer;
    smc reader;
    writer.unlink_region(topic);

    const bool wrote = writer.write_smc_data<std::string>(topic, "hello smc");
    std::string out;
    const bool read = reader.read_smc_data<std::string>(topic, out);
    writer.unlink_region(topic);

    report(wrote && read && out == "hello smc",
           "string_roundtrip",
           "std::string проходит через сериализованный кадр");
}

void test_string_too_large()
{
    const std::string topic = make_topic("big");
    smc lib;
    lib.unlink_region(topic);

    const std::string huge(64, 'x');
    const bool rejected = !lib.write_serialized<std::string>(topic, huge, 16);
    lib.unlink_region(topic);

    report(rejected, "string_too_large",
           "кадр больше max_bytes отвергается");
}

void test_vector_pod_roundtrip()
{
    const std::string topic = make_topic("vec");
    smc lib;
    lib.unlink_region(topic);

    const std::vector<int> in{1, 2, 3, 5, 8};
    const bool wrote = lib.write_smc_data(topic, in);
    std::vector<int> out;
    const bool read = lib.read_smc_data(topic, out);
    lib.unlink_region(topic);

    report(wrote && read && out == in,
           "vector_pod_roundtrip",
           "std::vector<int> сериализуется как count + элементы");
}

void test_vector_string_roundtrip()
{
    const std::string topic = make_topic("vstr");
    smc lib;
    lib.unlink_region(topic);

    const std::vector<std::string> in{"alpha", "beta", ""};
    const bool wrote = lib.write_smc_data(topic, in);
    std::vector<std::string> out;
    const bool read = lib.read_smc_data(topic, out);
    lib.unlink_region(topic);

    report(wrote && read && out == in,
           "vector_string_roundtrip",
           "std::vector<std::string> сохраняет все строки");
}

void test_custom_codec()
{
    const std::string topic = make_topic("custom");
    smc lib;
    lib.unlink_region(topic);

    Telemetry in;
    in.id = 7;
    in.name = "imu";
    const bool wrote = lib.write_smc_data(topic, in);
    Telemetry out;
    const bool read = lib.read_smc_data(topic, out);
    lib.unlink_region(topic);

    report(wrote && read && out.id == 7 && out.name == "imu",
           "custom_codec",
           "пользовательская структура ходит через codec<T>");
}

void test_skip_if_unchanged_serialized()
{
    const std::string topic = make_topic("skip");
    smc lib;
    lib.unlink_region(topic);

    lib.write_smc_data<std::string>(topic, "same");
    uint64_t seq1 = 0;
    std::string out;
    lib.read_smc_data<std::string>(topic, out, &seq1);
    const bool skipped = lib.write_smc_data<std::string>(topic, "same", true);
    uint64_t seq2 = 0;
    lib.read_smc_data<std::string>(topic, out, &seq2);
    lib.unlink_region(topic);

    report(skipped && seq1 == seq2 && out == "same",
           "skip_if_unchanged_serialized",
           "повтор той же строки не двигает sequence");
}

void test_wait_for_serialized_frame()
{
    const std::string topic = make_topic("wait");
    smc writer;
    smc reader;
    writer.unlink_region(topic);

    smc::Publisher<std::string> pub(writer, topic);
    smc::Subscriber<std::string> sub(reader, topic);
    const bool wrote = pub.write("ready");
    const bool waited = sub.wait_for_data(std::chrono::milliseconds(300));
    std::string out;
    const bool read = sub.read(out);
    writer.unlink_region(topic);
    reader.unlink_region(topic);

    report(wrote && waited && read && out == "ready",
           "wait_for_serialized_frame",
           "Subscriber<std::string> дожидается сериализованного кадра");
}

void test_type_mismatch_serialized()
{
    const std::string topic = make_topic("mismatch");
    smc lib;
    lib.unlink_region(topic);

    const bool wrote = lib.write_smc_data<std::string>(topic, "text");
    std::vector<int> out;
    const bool wrong = lib.read_smc_data(topic, out);
    lib.unlink_region(topic);

    report(wrote && !wrong,
           "type_mismatch_serialized",
           "чтение string-топика как vector<int> отвергается");
}

void test_pod_path_still_works()
{
    const std::string topic = make_topic("pod");
    smc lib;
    lib.unlink_region(topic);
    const bool wrote = lib.write_smc_data<int>(topic, 42);
    int out = 0;
    const bool read = lib.read_smc_data<int>(topic, out);
    lib.unlink_region(topic);

    report(wrote && read && out == 42,
           "pod_path_still_works",
           "POD-топики продолжают работать без сериализации");
}

} // namespace

int main()
{
    std::cout << "SMC serialization checks\n";
    test_string_roundtrip();
    test_string_too_large();
    test_vector_pod_roundtrip();
    test_vector_string_roundtrip();
    test_custom_codec();
    test_skip_if_unchanged_serialized();
    test_wait_for_serialized_frame();
    test_type_mismatch_serialized();
    test_pod_path_still_works();

    std::cout << "\nИтого: PASS=" << g_passed
              << " FAIL=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
