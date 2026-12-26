#pragma once

#include <string>
#include <cstring>
#include <cstdint>
#include <atomic>
#include <thread>
#include <type_traits>
#include <typeinfo>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <chrono>
#include <optional>
#include <utility>
#include <vector>

#include "smc_codec.hpp"
#include "smc_registry.hpp"

// ---------------------------------------------------------------------------
// Опциональная тайм‑синхронизация.
// Определите SMC_ENABLE_TIMESYNC до включения этого заголовка, чтобы включить
// поле timestamp (наносекунды с начала эры system_clock) в каждый пакет.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Стабильный идентификатор типа.
// Вызывайте smc::set_type_hash(имя_региона, хеш) один раз перед первой записью,
// если хотите использовать свой хеш вместо typeid().name() (который зависит от
// компилятора и флагов сборки).
// ---------------------------------------------------------------------------

class smc
{
public:
    smc() = default;
    explicit smc(std::string domain);
    ~smc();

    // Домен изолирует одинаковые имена топиков. Пустая строка — без префикса.
    // Менять домен можно только до первого открытия региона.
    bool set_domain(const std::string& domain);
    std::string domain() const;
    bool qualified_region_name(const std::string& topic_name, std::string& out) const;

    // Имя ноды привязано к процессу и видно в реестре вместе с PID.
    // Если не задано, берётся имя исполняемого файла.
    bool set_node_name(const std::string& name);
    std::string node_name() const;

    static constexpr uint32_t kDefaultMaxBytes = 4096;
    static constexpr uint32_t kMaxSerializedBytes = 1u << 20;

    // Запрещаем копирование/перемещение: mutex и разделяемое состояние
    // не могут быть безопасно скопированы между объектами.
    smc(const smc&) = delete;
    smc& operator=(const smc&) = delete;
    smc(smc&&) = delete;
    smc& operator=(smc&&) = delete;

    // =======================================================================
    //  Запись данных в общую память (издатель)
    // =======================================================================

    template <typename T>
    bool write_smc_data(const std::string& topic_name, const T& data, bool skip_if_unchanged = true)
    {
        static_assert(smc_codec::is_smc_pod<T>::value || smc_codec::codec<T>::enabled,
                      "Data type error: T must be POD or have smc_codec::codec<T>");
        if constexpr (!smc_codec::is_smc_pod<T>::value)
            return write_serialized_data<T>(topic_name, data, kDefaultMaxBytes, skip_if_unchanged);

        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");
        static_assert(std::atomic<uint32_t>::is_always_lock_free, "atomic<uint32_t> must be lock-free");

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);

        // 1. Локальный кэш процесса: проверяем, не занят ли регион другим типом
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            auto type_it = region_types_.find(memory_region_name);
            if (type_it != region_types_.end() && type_it->second != current_type_hash)
                return false;
        }

        // 2. Отображаем разделяемую память в адресное пространство
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), true);
        if (raw_ptr == nullptr)
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);

        // 3. Защита на уровне общей памяти: регион уже занят другим типом?
        uint64_t current_seq = packet->sequence.load(std::memory_order_acquire);
        if (current_seq % 2 != 0)
        {
            recover_if_writer_dead(packet);
            current_seq = packet->sequence.load(std::memory_order_acquire);
        }
        if (current_seq > 0 && packet->data_size.load(std::memory_order_acquire) != 0)
        {
            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
                return false; // Топик занят другим типом!
        }
        if (!claim_or_check_owner(packet))
            return false;

        // Запоминаем тип в локальный кэш
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            region_types_[memory_region_name] = current_type_hash;
        }

        // 4. Захват писателя: чётный -> нечётный (CAS)
        constexpr int max_writer_spins = 100000;
        int writer_spins = 0;
        uint64_t locked_seq = 0;
        bool lock_acquired = false;
        while (writer_spins < max_writer_spins)
        {
            uint64_t expected = packet->sequence.load(std::memory_order_acquire);
            if (expected % 2 != 0)
            {
                if (recover_if_writer_dead(packet))
                    continue;
                writer_spins++;
                std::this_thread::yield();
                continue;
            }

            uint64_t new_val = expected + 1;
            if (packet->sequence.compare_exchange_weak(expected, new_val, std::memory_order_acq_rel))
            {
                locked_seq = new_val;
                lock_acquired = true;
                break;
            }
            writer_spins++;
            std::this_thread::yield();
        }
        if (!lock_acquired)
            return false; // Не удалось захватить лок

        // Публикуем владельца замка до записи payload.
        // recover_if_writer_dead смотрит на writer_lock_seq: пока он не равен
        // текущему нечётному sequence, замок ещё не считается опубликованным.
        packet->lock_started_ns.store(monotonic_time_ns(), std::memory_order_release);
        packet->writer_pid.store(current_process_id(), std::memory_order_relaxed);
        packet->writer_start_id.store(current_process_start_id(), std::memory_order_relaxed);
        packet->writer_lock_seq.store(locked_seq, std::memory_order_release);

        // 5. Повторная проверка типа и владельца под локом
        if (packet->data_size.load(std::memory_order_acquire) != 0)
        {
            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                packet->sequence.store(locked_seq + 1, std::memory_order_release);
                return false;
            }
        }
        if (!claim_or_check_owner(packet))
        {
            packet->sequence.store(locked_seq + 1, std::memory_order_release);
            return false;
        }

        uint32_t published = packet->published_slot.load(std::memory_order_acquire);
        if (published > 2)
            published = 0;

        // 6. Не перезаписывать, если данные не изменились.
        if (skip_if_unchanged && locked_seq > 1 &&
            packet->frame_valid.load(std::memory_order_acquire) != 0)
        {
            if (packet->data_size.load(std::memory_order_acquire) == sizeof(T) &&
                packet->type_hash.load(std::memory_order_acquire) == current_type_hash &&
                std::memcmp(&packet->payload[published], &data, sizeof(T)) == 0)
            {
                packet->sequence.store(locked_seq - 1, std::memory_order_release);
                announce_publisher<T>(topic_name);
                return true;
            }
        }

        // 7. Пишем в свободный слот, опубликованный кадр читатели не трогаем.
        uint32_t next_slot = (published + 1u) % 3u;
        std::memcpy(&packet->payload[next_slot], &data, sizeof(T));
        uint64_t checksum = checksum_bytes(&packet->payload[next_slot], sizeof(T));

        packet->data_size.store(static_cast<uint32_t>(sizeof(T)), std::memory_order_release);
        packet->type_hash.store(current_type_hash, std::memory_order_release);
        packet->payload_checksum.store(checksum, std::memory_order_release);
        packet->published_slot.store(next_slot, std::memory_order_release);
        packet->frame_valid.store(1u, std::memory_order_release);
        packet->owner_pid.store(current_process_id(), std::memory_order_release);
        packet->owner_start_id.store(current_process_start_id(), std::memory_order_release);

#ifdef SMC_ENABLE_TIMESYNC
        packet->timestamp.store(get_current_time_ns(), std::memory_order_release);
#endif

        packet->sequence.store(locked_seq + 1, std::memory_order_release);
        notify_waiters(packet);
        announce_publisher<T>(topic_name);
        return true;
    }

    template <typename T>
    bool write_serialized(const std::string& topic_name, const T& data,
                          uint32_t max_bytes, bool skip_if_unchanged = true)
    {
        static_assert(!smc_codec::is_smc_pod<T>::value, "write_serialized is for non-POD types");
        static_assert(smc_codec::codec<T>::enabled, "Data type error: T must have smc_codec::codec<T>");
        return write_serialized_data<T>(topic_name, data, max_bytes, skip_if_unchanged);
    }

    // =======================================================================
    //  Чтение данных из общей памяти (подписчик) — проверяемая версия
    // =======================================================================

    template <typename T>
    bool read_smc_data(const std::string& topic_name, T& out, uint64_t* seq_out = nullptr,
                       bool announce = true)
    {
        static_assert(smc_codec::is_smc_pod<T>::value || smc_codec::codec<T>::enabled,
                      "Data type error: T must be POD or have smc_codec::codec<T>");
        if constexpr (!smc_codec::is_smc_pod<T>::value)
            return read_serialized_data<T>(topic_name, out, seq_out, announce);

        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
        {
            out = T{};
            if (seq_out) *seq_out = 0;
            return false;
        }

        out = T{};
        if (announce)
            announce_subscriber<T>(topic_name);

        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr)
        {
            if (seq_out) *seq_out = 0;
            return false;
        }

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);

        int spin_count = 0;
        constexpr int max_spins = 10000;

        while (spin_count < max_spins)
        {
            recover_if_writer_dead(packet);

            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq = (seq1 % 2 == 0) ? seq1 : (seq1 > 0 ? seq1 - 1 : 0);
            if (stable_seq == 0 || packet->frame_valid.load(std::memory_order_acquire) == 0)
            {
                if (seq1 % 2 != 0)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                if (seq_out) *seq_out = 0;
                return false;
            }

            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                if (seq_out) *seq_out = 0;
                return false;
            }

            uint32_t slot = packet->published_slot.load(std::memory_order_acquire);
            if (slot > 2)
            {
                spin_count++;
                continue;
            }

            std::memcpy(&out, &packet->payload[slot], sizeof(T));
            uint64_t checksum = checksum_bytes(&out, sizeof(T));

#ifdef SMC_ENABLE_TIMESYNC
            (void)packet->timestamp.load(std::memory_order_acquire);
#endif

            uint32_t slot_after = packet->published_slot.load(std::memory_order_acquire);
            uint64_t stored_checksum = packet->payload_checksum.load(std::memory_order_acquire);
            uint32_t valid_after = packet->frame_valid.load(std::memory_order_acquire);
            uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq2 = (seq2 % 2 == 0) ? seq2 : (seq2 > 0 ? seq2 - 1 : 0);

            if (slot == slot_after && valid_after != 0 && checksum == stored_checksum &&
                stable_seq == stable_seq2)
            {
                {
                    std::lock_guard<std::mutex> lock(cache_mutex_);
                    last_read_seq_[memory_region_name] = stable_seq;
                }
                if (seq_out) *seq_out = stable_seq;
                return true;
            }

            spin_count++;
        }

        if (seq_out) *seq_out = 0;
        return false;
    }

    // =======================================================================
    //  Чтение данных — старая удобная версия (возвращает значение по умолчанию
    //  при ошибке, не позволяет отличить ошибку от корректного нулевого значения)
    // =======================================================================

    template <typename T>
    T read_smc_data(const std::string& memory_region_name)
    {
        T result{};
        read_smc_data(memory_region_name, result);
        return result;
    }

    // =======================================================================
    //  Проверка наличия новых данных
    // =======================================================================

    template <typename T>
    bool has_new_data(const std::string& topic_name)
    {
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        announce_subscriber<T>(topic_name);

        uint64_t current_seq = 0;
        if (!peek_smc_sequence<T>(topic_name, current_seq))
            return false;

        uint64_t last_seq = 0;
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            auto it = last_read_seq_.find(memory_region_name);
            if (it != last_read_seq_.end())
                last_seq = it->second;
        }

        return (current_seq > 0) && (current_seq != last_seq);
    }

    // =======================================================================
    //  Ожидание новых данных.
    //  Блокирует поток, пока писатель не опубликует новый кадр или не истечёт
    //  timeout. timeout == 0 означает «проверить один раз, не ждать».
    //  Не потребляет данные: после true нужно вызвать read_smc_data().
    // =======================================================================

    template <typename T>
    bool wait_for_new_data(const std::string& memory_region_name,
                           std::chrono::milliseconds timeout)
    {
        return wait_for_new_data_impl<T>(memory_region_name, timeout, nullptr);
    }

    // =======================================================================
    //  Стабильный хеш типа (вместо typeid().name())
    // =======================================================================

    void set_type_hash(const std::string& topic_name, uint64_t hash)
    {
        std::string region_name;
        if (!resolve_region_name(topic_name, region_name))
            return;
        std::lock_guard<std::mutex> lock(cache_mutex_);
        region_types_[region_name] = hash;
    }

    template <typename T>
    bool publisher_alive(const std::string& topic_name)
    {
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        if constexpr (!smc_codec::is_smc_pod<T>::value)
        {
            size_t mapped_size = 0;
            void* raw_ptr = map_existing_region(memory_region_name, mapped_size);
            if (raw_ptr == nullptr || mapped_size < sizeof(SerializedHeader))
                return false;
            auto* header = static_cast<SerializedHeader*>(raw_ptr);
            uint32_t pid = header->owner_pid.load(std::memory_order_acquire);
            uint64_t start_id = header->owner_start_id.load(std::memory_order_acquire);
            if (pid == 0)
                return false;
            return writer_still_alive(pid, start_id);
        }
        else
        {
            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            if (raw_ptr == nullptr)
                return false;

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
            uint32_t pid = packet->owner_pid.load(std::memory_order_acquire);
            uint64_t start_id = packet->owner_start_id.load(std::memory_order_acquire);
            if (pid == 0)
                return false;
            return writer_still_alive(pid, start_id);
        }
    }

    bool unlink_region(const std::string& memory_region_name);
    bool unlink_registry();

    std::vector<smc_registry::Participant> list_publishers(const std::string& topic = {}) const;
    std::vector<smc_registry::Participant> list_subscribers(const std::string& topic = {}) const;
    std::vector<std::string> list_topics() const;

    // =======================================================================
    //  Метка времени записи (только при SMC_ENABLE_TIMESYNC)
    // =======================================================================

    template <typename T>
    std::optional<uint64_t> get_write_time(const std::string& topic_name)
    {
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return std::nullopt;

#ifdef SMC_ENABLE_TIMESYNC
        if constexpr (!smc_codec::is_smc_pod<T>::value)
        {
            size_t mapped_size = 0;
            void* raw_ptr = map_existing_region(memory_region_name, mapped_size);
            if (!raw_ptr || mapped_size < sizeof(SerializedHeader))
                return std::nullopt;

            auto* header = static_cast<SerializedHeader*>(raw_ptr);
            uint64_t current_type_hash = resolve_serialized_type_hash<T>(memory_region_name);
            int spins = 0;
            constexpr int max_spins = 10000;
            while (spins < max_spins)
            {
                uint64_t seq1 = header->sequence.load(std::memory_order_acquire);
                if (seq1 % 2 != 0)
                {
                    if (recover_if_writer_dead(header))
                        continue;
                    spins++;
                    std::this_thread::yield();
                    continue;
                }
                if (header->type_hash.load(std::memory_order_acquire) != current_type_hash)
                    return std::nullopt;
                uint64_t ts = header->timestamp.load(std::memory_order_acquire);
                uint64_t seq2 = header->sequence.load(std::memory_order_acquire);
                if (seq1 == seq2)
                    return ts;
                spins++;
            }
            return std::nullopt;
        }
        else
        {
            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            if (!raw_ptr)
                return std::nullopt;

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
            uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);
            int spins = 0;
            constexpr int max_spins = 10000;
            while (spins < max_spins)
            {
                uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);
                if (seq1 % 2 != 0)
                {
                    if (recover_if_writer_dead(packet))
                        continue;
                    spins++;
                    std::this_thread::yield();
                    continue;
                }

                if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                    packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
                {
                    return std::nullopt;
                }

                uint64_t ts = packet->timestamp.load(std::memory_order_acquire);
                uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);
                if (seq1 == seq2)
                    return ts;
                spins++;
            }
            return std::nullopt;
        }
#else
        (void)memory_region_name;
        return std::nullopt;
#endif
    }

    // =======================================================================
    //  Publisher / Subscriber обёртки
    // =======================================================================

    template <typename T>
    class Publisher
    {
    public:
        Publisher(smc& middleware, std::string region_name,
                  uint32_t max_bytes = kDefaultMaxBytes)
            : middleware_(middleware), region_name_(std::move(region_name)), max_bytes_(max_bytes)
        {
            middleware_.announce_publisher<T>(region_name_);
        }

        bool write(const T& data)
        {
            if constexpr (smc_codec::is_smc_pod<T>::value)
                return middleware_.write_smc_data<T>(region_name_, data);
            else
                return middleware_.write_serialized<T>(region_name_, data, max_bytes_);
        }

    private:
        smc& middleware_;
        std::string region_name_;
        uint32_t max_bytes_ = kDefaultMaxBytes;
    };

    template <typename T>
    class Subscriber
    {
    public:
        Subscriber(smc& middleware, std::string region_name)
            : middleware_(middleware), region_name_(std::move(region_name)), last_seq_(0)
        {
            middleware_.announce_subscriber<T>(region_name_);
        }

        bool read(T& data)
        {
            uint64_t seq = 0;
            bool ok = middleware_.read_smc_data<T>(region_name_, data, &seq);
            if (ok)
                last_seq_ = seq;
            return ok;
        }

        bool has_new_data()
        {
            uint64_t current_seq = 0;
            if (!middleware_.peek_smc_sequence<T>(region_name_, current_seq))
                return false;
            return (current_seq > 0) && (current_seq != last_seq_);
        }

        bool wait_for_data(std::chrono::milliseconds timeout)
        {
            return middleware_.wait_for_new_data_impl<T>(region_name_, timeout, &last_seq_);
        }

    private:
        smc& middleware_;
        std::string region_name_;
        uint64_t last_seq_;
    };

private:

    // =======================================================================
    //  Структура пакета в разделяемой памяти
    // =======================================================================

    template <typename T>
    struct SharedPacket
    {
        std::atomic<uint64_t> sequence{0};          // чётный = данные готовы, нечётный = пишутся
        std::atomic<uint32_t> data_size{0};         // размер типа T
        std::atomic<uint64_t> type_hash{0};         // хеш типа T
#ifdef SMC_ENABLE_TIMESYNC
        std::atomic<uint64_t> timestamp{0};         // наносекунды с эры system_clock
#endif
        std::atomic<uint32_t> writer_pid{0};        // PID процесса, взявшего замок
        std::atomic<uint64_t> writer_start_id{0};   // start-id процесса, защита от reuse PID
        std::atomic<uint64_t> writer_lock_seq{0};   // нечётный sequence, для которого опубликован владелец
        std::atomic<uint64_t> lock_started_ns{0};   // CLOCK_MONOTONIC момента захвата замка
        std::atomic<uint32_t> owner_pid{0};         // PID последнего успешного писателя
        std::atomic<uint64_t> owner_start_id{0};    // start-id владельца топика
        std::atomic<uint64_t> payload_checksum{0};  // FNV-1a опубликованного слота
        std::atomic<uint32_t> frame_valid{0};       // 1 = опубликован целый кадр
        std::atomic<uint32_t> published_slot{0};    // индекс слота 0..2
        std::atomic<uint32_t> waiters{0};           // сколько потоков сейчас ждут новый кадр
        std::atomic<uint32_t> notify_seq{0};        // поколение уведомления для futex / WaitOnAddress
        T payload[3]{};                             // тройной буфер: читатель не пересекается с писателем
    };

    struct SerializedHeader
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
        std::atomic<uint32_t> slot_capacity{0};
    };

    struct RegionInfo
    {
        void* ptr = nullptr;
        size_t size = 0;
#ifdef _WIN32
        void* handle = nullptr;
#else
        int fd = -1;
#endif
    };

    std::unordered_map<std::string, RegionInfo> regions_cache_;
    std::unordered_map<std::string, uint64_t> last_read_seq_;
    std::unordered_map<std::string, uint64_t> region_types_; // хеш типа по имени региона
    std::unordered_set<std::string> announced_publishers_;
    std::unordered_set<std::string> announced_subscribers_;
    std::string domain_;
    bool domain_invalid_ = false;
    mutable std::mutex cache_mutex_; // защищает maps и domain_
    mutable smc_registry::Registry registry_;

    void* get_memory_pointer(const std::string& name, size_t size, bool create_if_missing);
    void* map_existing_region(const std::string& name, size_t& mapped_size);

    static bool validate_region_name(const std::string& name)
    {
        if (name.empty() || name.size() > 64)
            return false;
        if (smc_registry::is_reserved_topic(name))
            return false;
        for (char c : name)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-'))
                return false;
        }
        return true;
    }

    static bool validate_qualified_name(const std::string& name)
    {
        if (name.empty() || name.size() > 64)
            return false;

        const auto dot = name.find('.');
        if (dot == std::string::npos)
            return validate_region_name(name);
        if (name.find('.', dot + 1) != std::string::npos)
            return false;

        return validate_region_name(name.substr(0, dot)) &&
               validate_region_name(name.substr(dot + 1));
    }

    bool resolve_region_name(const std::string& name, std::string& qualified) const
    {
        qualified.clear();
        if (!validate_region_name(name))
            return false;

        std::lock_guard<std::mutex> lock(cache_mutex_);
        if (domain_invalid_)
            return false;

        if (domain_.empty())
        {
            qualified = name;
            return true;
        }

        if (domain_.size() + 1 + name.size() > 64)
            return false;

        qualified = domain_ + "." + name;
        return true;
    }

    void sync_registry_domain() const
    {
        std::string current_domain;
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            current_domain = domain_;
        }
        if (!registry_.mapped())
            registry_.set_domain(current_domain);
    }

    template <typename T>
    uint64_t discovery_type_hash(const std::string& topic_name)
    {
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return 0;
        if constexpr (smc_codec::is_smc_pod<T>::value)
            return resolve_type_hash<T>(memory_region_name);
        else
            return resolve_serialized_type_hash<T>(memory_region_name);
    }

    template <typename T>
    void announce_publisher(const std::string& topic_name)
    {
        announce_role<T>(smc_registry::Role::Publisher, topic_name, announced_publishers_);
    }

    template <typename T>
    void announce_subscriber(const std::string& topic_name)
    {
        announce_role<T>(smc_registry::Role::Subscriber, topic_name, announced_subscribers_);
    }

    template <typename T>
    void announce_role(smc_registry::Role role, const std::string& topic_name,
                       std::unordered_set<std::string>& announced)
    {
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            if (domain_invalid_ || announced.find(topic_name) != announced.end())
                return;
        }

        const uint64_t type_hash = discovery_type_hash<T>(topic_name);
        if (type_hash == 0)
            return;

        sync_registry_domain();
        if (!registry_.announce(role, topic_name, type_hash))
            return;

        std::lock_guard<std::mutex> lock(cache_mutex_);
        announced.insert(topic_name);
    }

    void retract_announcements()
    {
        std::unordered_set<std::string> publishers;
        std::unordered_set<std::string> subscribers;
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            publishers.swap(announced_publishers_);
            subscribers.swap(announced_subscribers_);
        }

        sync_registry_domain();
        for (const auto& topic : publishers)
            registry_.retract(smc_registry::Role::Publisher, topic);
        for (const auto& topic : subscribers)
            registry_.retract(smc_registry::Role::Subscriber, topic);
    }

    template <typename T>
    bool peek_smc_sequence(const std::string& topic_name, uint64_t& seq_out)
    {
        static_assert(smc_codec::is_smc_pod<T>::value || smc_codec::codec<T>::enabled,
                      "Data type error: T must be POD or have smc_codec::codec<T>");
        if constexpr (!smc_codec::is_smc_pod<T>::value)
            return peek_serialized_sequence<T>(topic_name, seq_out);

        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        seq_out = 0;
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr)
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);

        int spin_count = 0;
        constexpr int max_spins = 10000;

        while (spin_count < max_spins)
        {
            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

            recover_if_writer_dead(packet);
            seq1 = packet->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq = (seq1 % 2 == 0) ? seq1 : (seq1 > 0 ? seq1 - 1 : 0);

            if (stable_seq == 0 || packet->frame_valid.load(std::memory_order_acquire) == 0)
            {
                if (seq1 % 2 != 0)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                return false;
            }

            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                return false;
            }

            uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq2 = (seq2 % 2 == 0) ? seq2 : (seq2 > 0 ? seq2 - 1 : 0);
            if (stable_seq == stable_seq2)
            {
                seq_out = stable_seq;
                return true;
            }

            spin_count++;
        }

        return false;
    }

    template <typename Packet>
    bool recover_if_writer_dead(Packet* packet)
    {
        uint64_t seq = packet->sequence.load(std::memory_order_acquire);
        if (seq % 2 == 0)
            return false;

        constexpr uint64_t lock_timeout_ns = 500000000ULL; // 500 мс
        uint64_t started = packet->lock_started_ns.load(std::memory_order_acquire);
        uint64_t now = monotonic_time_ns();
        bool timed_out = (started == 0) || (now >= started && (now - started) > lock_timeout_ns);

        uint64_t lock_seq = packet->writer_lock_seq.load(std::memory_order_acquire);
        uint32_t pid = packet->writer_pid.load(std::memory_order_acquire);
        uint64_t start_id = packet->writer_start_id.load(std::memory_order_acquire);

        bool unpublished = (lock_seq != seq) || (started == 0);
        bool owner_dead = (pid == 0) || !writer_still_alive(pid, start_id);
        if (!timed_out && (unpublished || !owner_dead))
            return false;

        uint64_t seq_again = packet->sequence.load(std::memory_order_acquire);
        if (seq_again != seq)
            return false;

        uint64_t expected = seq;
        return packet->sequence.compare_exchange_strong(expected, seq + 1,
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_acquire);
    }

    template <typename Packet>
    bool claim_or_check_owner(Packet* packet)
    {
        uint32_t owner_pid = packet->owner_pid.load(std::memory_order_acquire);
        uint64_t owner_start = packet->owner_start_id.load(std::memory_order_acquire);
        if (owner_pid == 0)
            return true;

        uint32_t self_pid = current_process_id();
        uint64_t self_start = current_process_start_id();
        if (owner_pid == self_pid && (owner_start == 0 || owner_start == self_start))
            return true;

        return !writer_still_alive(owner_pid, owner_start);
    }

    // ---- вспомогательные ---------------------------------------------------

    template <typename T>
    static uint64_t compute_type_hash()
    {
        const char* name = typeid(T).name();
        uint64_t hash = 14695981039346656037ULL; // FNV-1a offset basis
        while (*name)
        {
            hash ^= static_cast<uint64_t>(static_cast<unsigned char>(*name));
            hash *= 1099511628211ULL;            // FNV-1a prime
            name++;
        }
        return hash;
    }

public:
    // Хеш типа по умолчанию: для POD это FNV-1a от typeid(T).name(),
    // для сериализуемых типов — FNV-1a от codec<T>::schema().
    template <typename T>
    static uint64_t default_type_hash()
    {
        static_assert(smc_codec::is_smc_pod<T>::value || smc_codec::codec<T>::enabled,
                      "Data type error: T must be POD or have smc_codec::codec<T>");
        if constexpr (smc_codec::is_smc_pod<T>::value)
            return compute_type_hash<T>();
        else
            return hash_schema(smc_codec::codec<T>::schema());
    }

private:

    template <typename T>
    uint64_t resolve_type_hash(const std::string& region_name)
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = region_types_.find(region_name);
        if (it != region_types_.end())
            return it->second; // используется хеш, заданный через set_type_hash
        return compute_type_hash<T>();
    }

    static uint64_t get_current_time_ns()
    {
        using namespace std::chrono;
        return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    }

    static uint32_t current_process_id();
    static uint64_t current_process_start_id();
    static bool writer_still_alive(uint32_t pid, uint64_t start_id);
    static uint64_t monotonic_time_ns();

    static uint64_t checksum_bytes(const void* data, size_t size)
    {
        const auto* bytes = static_cast<const unsigned char*>(data);
        uint64_t hash = 14695981039346656037ULL;
        for (size_t i = 0; i < size; ++i)
        {
            hash ^= static_cast<uint64_t>(bytes[i]);
            hash *= 1099511628211ULL;
        }
        return hash;
    }

    template <typename Packet>
    static void notify_waiters(Packet* packet)
    {
        packet->notify_seq.fetch_add(1u, std::memory_order_release);
        wake_u32(&packet->notify_seq);
    }

    template <typename T>
    bool wait_for_new_data_impl(const std::string& topic_name,
                                std::chrono::milliseconds timeout,
                                const uint64_t* last_seq_override)
    {
        static_assert(smc_codec::is_smc_pod<T>::value || smc_codec::codec<T>::enabled,
                      "Data type error: T must be POD or have smc_codec::codec<T>");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");
        static_assert(std::atomic<uint32_t>::is_always_lock_free, "atomic<uint32_t> must be lock-free");

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        announce_subscriber<T>(topic_name);

        const auto start = std::chrono::steady_clock::now();
        const bool wait_forever = timeout.count() < 0;

        auto remaining_ms = [&]() -> int {
            if (wait_forever)
                return -1;
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start);
            if (elapsed >= timeout)
                return 0;
            auto left = timeout - elapsed;
            int ms = static_cast<int>(left.count());
            return ms > 0 ? ms : 1;
        };

        auto has_fresh = [&](uint64_t seq) -> bool {
            uint64_t last_seq = 0;
            if (last_seq_override != nullptr)
            {
                last_seq = *last_seq_override;
            }
            else
            {
                std::lock_guard<std::mutex> lock(cache_mutex_);
                auto it = last_read_seq_.find(memory_region_name);
                if (it != last_read_seq_.end())
                    last_seq = it->second;
            }
            return (seq > 0) && (seq != last_seq);
        };

        while (true)
        {
            uint64_t current_seq = 0;
            if (peek_smc_sequence<T>(topic_name, current_seq) && has_fresh(current_seq))
                return true;

            int left_ms = remaining_ms();
            if (!wait_forever && left_ms == 0)
                return false;

            void* raw_ptr = nullptr;
            if constexpr (!smc_codec::is_smc_pod<T>::value)
            {
                size_t mapped_size = 0;
                raw_ptr = map_existing_region(memory_region_name, mapped_size);
            }
            else
            {
                raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            }
            if (raw_ptr == nullptr)
            {
                // Регион ещё не создан писателем: ждём коротко и пробуем снова.
                int slice_ms = 5;
                if (!wait_forever && left_ms < slice_ms)
                    slice_ms = left_ms;
                std::this_thread::sleep_for(std::chrono::milliseconds(slice_ms));
                continue;
            }

            std::atomic<uint32_t>* waiters = nullptr;
            std::atomic<uint32_t>* notify_seq = nullptr;
            if constexpr (!smc_codec::is_smc_pod<T>::value)
            {
                auto* header = static_cast<SerializedHeader*>(raw_ptr);
                waiters = &header->waiters;
                notify_seq = &header->notify_seq;
            }
            else
            {
                auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
                waiters = &packet->waiters;
                notify_seq = &packet->notify_seq;
            }

            waiters->fetch_add(1u, std::memory_order_acq_rel);

            current_seq = 0;
            if (peek_smc_sequence<T>(topic_name, current_seq) && has_fresh(current_seq))
            {
                waiters->fetch_sub(1u, std::memory_order_acq_rel);
                return true;
            }

            uint32_t observed = notify_seq->load(std::memory_order_acquire);
            current_seq = 0;
            if (peek_smc_sequence<T>(topic_name, current_seq) && has_fresh(current_seq))
            {
                waiters->fetch_sub(1u, std::memory_order_acq_rel);
                return true;
            }

            left_ms = remaining_ms();
            if (!wait_forever && left_ms == 0)
            {
                waiters->fetch_sub(1u, std::memory_order_acq_rel);
                return false;
            }

            wait_u32(notify_seq, observed, left_ms);
            waiters->fetch_sub(1u, std::memory_order_acq_rel);
        }
    }

    static size_t serialized_slot_stride(uint32_t capacity)
    {
        const size_t raw = sizeof(uint32_t) + static_cast<size_t>(capacity);
        return (raw + 3u) & ~size_t(3);
    }

    static size_t serialized_region_bytes(uint32_t capacity)
    {
        return sizeof(SerializedHeader) + 3u * serialized_slot_stride(capacity);
    }

    static uint32_t* serialized_slot_size(SerializedHeader* header, uint32_t capacity, uint32_t slot)
    {
        auto* base = reinterpret_cast<unsigned char*>(header) + sizeof(SerializedHeader);
        return reinterpret_cast<uint32_t*>(base + serialized_slot_stride(capacity) * slot);
    }

    static unsigned char* serialized_slot_bytes(SerializedHeader* header, uint32_t capacity, uint32_t slot)
    {
        return reinterpret_cast<unsigned char*>(serialized_slot_size(header, capacity, slot) + 1);
    }

    static uint64_t hash_schema(const char* name)
    {
        uint64_t hash = 14695981039346656037ULL;
        while (*name)
        {
            hash ^= static_cast<uint64_t>(static_cast<unsigned char>(*name));
            hash *= 1099511628211ULL;
            ++name;
        }
        return hash;
    }

    template <typename T>
    uint64_t resolve_serialized_type_hash(const std::string& region_name)
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = region_types_.find(region_name);
        if (it != region_types_.end())
            return it->second;
        return hash_schema(smc_codec::codec<T>::schema());
    }

    template <typename T>
    bool write_serialized_data(const std::string& topic_name, const T& data,
                               uint32_t max_bytes, bool skip_if_unchanged)
    {
        if (max_bytes == 0 || max_bytes > kMaxSerializedBytes)
            return false;

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        std::vector<unsigned char> encoded(max_bytes);
        smc_codec::byte_writer writer(encoded.data(), max_bytes);
        if (!smc_codec::codec<T>::encode(data, writer) || !writer.ok())
            return false;
        const uint32_t encoded_size = writer.size();

        const uint64_t current_type_hash = resolve_serialized_type_hash<T>(memory_region_name);
        const size_t region_size = serialized_region_bytes(max_bytes);
        void* raw_ptr = get_memory_pointer(memory_region_name, region_size, true);
        if (raw_ptr == nullptr)
            return false;

        auto* header = static_cast<SerializedHeader*>(raw_ptr);
        uint64_t current_seq = header->sequence.load(std::memory_order_acquire);
        if (current_seq % 2 != 0)
        {
            recover_if_writer_dead(header);
            current_seq = header->sequence.load(std::memory_order_acquire);
        }

        uint32_t existing_capacity = header->slot_capacity.load(std::memory_order_acquire);
        if (existing_capacity == 0 && current_seq == 0)
        {
            header->slot_capacity.store(max_bytes, std::memory_order_release);
            existing_capacity = max_bytes;
        }
        if (existing_capacity != max_bytes)
            return false;
        if (header->type_hash.load(std::memory_order_acquire) != 0 &&
            header->type_hash.load(std::memory_order_acquire) != current_type_hash)
            return false;
        if (!claim_or_check_owner(header))
            return false;

        constexpr int max_writer_spins = 100000;
        int writer_spins = 0;
        uint64_t locked_seq = 0;
        bool lock_acquired = false;
        while (writer_spins < max_writer_spins)
        {
            uint64_t expected = header->sequence.load(std::memory_order_acquire);
            if (expected % 2 != 0)
            {
                if (recover_if_writer_dead(header))
                    continue;
                writer_spins++;
                std::this_thread::yield();
                continue;
            }
            uint64_t new_val = expected + 1;
            if (header->sequence.compare_exchange_weak(expected, new_val, std::memory_order_acq_rel))
            {
                locked_seq = new_val;
                lock_acquired = true;
                break;
            }
            writer_spins++;
            std::this_thread::yield();
        }
        if (!lock_acquired)
            return false;

        header->lock_started_ns.store(monotonic_time_ns(), std::memory_order_release);
        header->writer_pid.store(current_process_id(), std::memory_order_relaxed);
        header->writer_start_id.store(current_process_start_id(), std::memory_order_relaxed);
        header->writer_lock_seq.store(locked_seq, std::memory_order_release);

        if (header->slot_capacity.load(std::memory_order_acquire) != max_bytes ||
            (header->type_hash.load(std::memory_order_acquire) != 0 &&
             header->type_hash.load(std::memory_order_acquire) != current_type_hash) ||
            !claim_or_check_owner(header))
        {
            header->sequence.store(locked_seq + 1, std::memory_order_release);
            return false;
        }

        uint32_t published = header->published_slot.load(std::memory_order_acquire);
        if (published > 2)
            published = 0;

        if (skip_if_unchanged && locked_seq > 1 &&
            header->frame_valid.load(std::memory_order_acquire) != 0)
        {
            const uint32_t published_size = *serialized_slot_size(header, max_bytes, published);
            if (published_size == encoded_size &&
                std::memcmp(serialized_slot_bytes(header, max_bytes, published),
                            encoded.data(), encoded_size) == 0)
            {
                header->sequence.store(locked_seq - 1, std::memory_order_release);
                announce_publisher<T>(topic_name);
                return true;
            }
        }

        const uint32_t next_slot = (published + 1u) % 3u;
        *serialized_slot_size(header, max_bytes, next_slot) = encoded_size;
        std::memcpy(serialized_slot_bytes(header, max_bytes, next_slot), encoded.data(), encoded_size);

        unsigned char checksum_src[4 + 8];
        (void)checksum_src;
        uint64_t checksum = checksum_bytes(encoded.data(), encoded_size);
        checksum ^= encoded_size;
        checksum *= 1099511628211ULL;

        header->data_size.store(encoded_size, std::memory_order_release);
        header->type_hash.store(current_type_hash, std::memory_order_release);
        header->payload_checksum.store(checksum, std::memory_order_release);
        header->published_slot.store(next_slot, std::memory_order_release);
        header->frame_valid.store(1u, std::memory_order_release);
        header->owner_pid.store(current_process_id(), std::memory_order_release);
        header->owner_start_id.store(current_process_start_id(), std::memory_order_release);
#ifdef SMC_ENABLE_TIMESYNC
        header->timestamp.store(get_current_time_ns(), std::memory_order_release);
#endif
        header->sequence.store(locked_seq + 1, std::memory_order_release);
        notify_waiters(header);
        announce_publisher<T>(topic_name);
        return true;
    }

    template <typename T>
    bool read_serialized_data(const std::string& topic_name, T& out, uint64_t* seq_out,
                              bool announce = true)
    {
        out = T{};
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
        {
            if (seq_out) *seq_out = 0;
            return false;
        }

        if (announce)
            announce_subscriber<T>(topic_name);

        size_t mapped_size = 0;
        void* raw_ptr = map_existing_region(memory_region_name, mapped_size);
        if (raw_ptr == nullptr || mapped_size < sizeof(SerializedHeader))
        {
            if (seq_out) *seq_out = 0;
            return false;
        }

        auto* header = static_cast<SerializedHeader*>(raw_ptr);
        const uint32_t capacity = header->slot_capacity.load(std::memory_order_acquire);
        if (capacity == 0 || capacity > kMaxSerializedBytes ||
            mapped_size < serialized_region_bytes(capacity))
        {
            if (seq_out) *seq_out = 0;
            return false;
        }

        const uint64_t current_type_hash = resolve_serialized_type_hash<T>(memory_region_name);
        std::vector<unsigned char> encoded(capacity);

        int spin_count = 0;
        constexpr int max_spins = 10000;
        while (spin_count < max_spins)
        {
            recover_if_writer_dead(header);
            uint64_t seq1 = header->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq = (seq1 % 2 == 0) ? seq1 : (seq1 > 0 ? seq1 - 1 : 0);
            if (stable_seq == 0 || header->frame_valid.load(std::memory_order_acquire) == 0)
            {
                if (seq1 % 2 != 0)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                if (seq_out) *seq_out = 0;
                return false;
            }

            if (header->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                if (seq_out) *seq_out = 0;
                return false;
            }

            uint32_t slot = header->published_slot.load(std::memory_order_acquire);
            if (slot > 2)
            {
                spin_count++;
                continue;
            }

            const uint32_t encoded_size = *serialized_slot_size(header, capacity, slot);
            if (encoded_size > capacity)
            {
                spin_count++;
                continue;
            }
            std::memcpy(encoded.data(), serialized_slot_bytes(header, capacity, slot), encoded_size);

            uint64_t checksum = checksum_bytes(encoded.data(), encoded_size);
            checksum ^= encoded_size;
            checksum *= 1099511628211ULL;

            uint32_t slot_after = header->published_slot.load(std::memory_order_acquire);
            uint64_t stored_checksum = header->payload_checksum.load(std::memory_order_acquire);
            uint32_t valid_after = header->frame_valid.load(std::memory_order_acquire);
            uint64_t seq2 = header->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq2 = (seq2 % 2 == 0) ? seq2 : (seq2 > 0 ? seq2 - 1 : 0);

            if (slot == slot_after && valid_after != 0 && checksum == stored_checksum &&
                stable_seq == stable_seq2)
            {
                smc_codec::byte_reader reader(encoded.data(), encoded_size);
                T decoded{};
                if (!smc_codec::codec<T>::decode(reader, decoded))
                {
                    if (seq_out) *seq_out = 0;
                    return false;
                }
                out = std::move(decoded);
                {
                    std::lock_guard<std::mutex> lock(cache_mutex_);
                    last_read_seq_[memory_region_name] = stable_seq;
                }
                if (seq_out) *seq_out = stable_seq;
                return true;
            }
            spin_count++;
        }

        if (seq_out) *seq_out = 0;
        return false;
    }

    template <typename T>
    bool peek_serialized_sequence(const std::string& topic_name, uint64_t& seq_out)
    {
        seq_out = 0;
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

        size_t mapped_size = 0;
        void* raw_ptr = map_existing_region(memory_region_name, mapped_size);
        if (raw_ptr == nullptr || mapped_size < sizeof(SerializedHeader))
            return false;

        auto* header = static_cast<SerializedHeader*>(raw_ptr);
        const uint64_t current_type_hash = resolve_serialized_type_hash<T>(memory_region_name);

        int spin_count = 0;
        constexpr int max_spins = 10000;
        while (spin_count < max_spins)
        {
            recover_if_writer_dead(header);
            uint64_t seq1 = header->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq = (seq1 % 2 == 0) ? seq1 : (seq1 > 0 ? seq1 - 1 : 0);
            if (stable_seq == 0 || header->frame_valid.load(std::memory_order_acquire) == 0)
            {
                if (seq1 % 2 != 0)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                return false;
            }
            if (header->type_hash.load(std::memory_order_acquire) != current_type_hash)
                return false;

            uint64_t seq2 = header->sequence.load(std::memory_order_acquire);
            uint64_t stable_seq2 = (seq2 % 2 == 0) ? seq2 : (seq2 > 0 ? seq2 - 1 : 0);
            if (stable_seq == stable_seq2)
            {
                seq_out = stable_seq;
                return true;
            }
            spin_count++;
        }
        return false;
    }

    static void wait_u32(std::atomic<uint32_t>* word, uint32_t expected, int timeout_ms);
    static void wake_u32(std::atomic<uint32_t>* word);
};
