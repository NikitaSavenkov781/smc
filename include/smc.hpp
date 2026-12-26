#pragma once

#include <string>
#include <cstring>
#include <cstdint>
#include <atomic>
#include <thread>
#include <type_traits>
#include <typeinfo>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include <optional>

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
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::is_trivially_default_constructible<T>::value, "Data type error: T must be trivially default-constructible");
        static_assert(!std::is_pointer<T>::value, "Pointers are not allowed");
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
        return true;
    }

    // =======================================================================
    //  Чтение данных из общей памяти (подписчик) — проверяемая версия
    // =======================================================================

    template <typename T>
    bool read_smc_data(const std::string& topic_name, T& out, uint64_t* seq_out = nullptr)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::is_trivially_default_constructible<T>::value, "Data type error: T must be trivially default-constructible");
        static_assert(!std::is_pointer<T>::value, "Pointers are not allowed");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
        {
            out = T{};
            if (seq_out) *seq_out = 0;
            return false;
        }

        out = T{};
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

    bool unlink_region(const std::string& memory_region_name);

    // =======================================================================
    //  Метка времени записи (только при SMC_ENABLE_TIMESYNC)
    // =======================================================================

    template <typename T>
    std::optional<uint64_t> get_write_time(const std::string& topic_name)
    {
        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return std::nullopt;

        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (!raw_ptr)
            return std::nullopt;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
#ifdef SMC_ENABLE_TIMESYNC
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
#else
        (void)packet;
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
        Publisher(smc& middleware, std::string region_name)
            : middleware_(middleware), region_name_(std::move(region_name)) {}

        bool write(const T& data)
        {
            return middleware_.write_smc_data<T>(region_name_, data);
        }

    private:
        smc& middleware_;
        std::string region_name_;
    };

    template <typename T>
    class Subscriber
    {
    public:
        Subscriber(smc& middleware, std::string region_name)
            : middleware_(middleware), region_name_(std::move(region_name)), last_seq_(0) {}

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
    std::string domain_;
    bool domain_invalid_ = false;
    mutable std::mutex cache_mutex_; // защищает maps и domain_

    void* get_memory_pointer(const std::string& name, size_t size, bool create_if_missing);

    static bool validate_region_name(const std::string& name)
    {
        if (name.empty() || name.size() > 64)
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

    template <typename T>
    bool peek_smc_sequence(const std::string& topic_name, uint64_t& seq_out)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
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

    template <typename T>
    bool recover_if_writer_dead(SharedPacket<T>* packet)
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

    template <typename T>
    bool claim_or_check_owner(SharedPacket<T>* packet)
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

    template <typename T>
    static void notify_waiters(SharedPacket<T>* packet)
    {
        packet->notify_seq.fetch_add(1u, std::memory_order_release);
        wake_u32(&packet->notify_seq);
    }

    template <typename T>
    bool wait_for_new_data_impl(const std::string& topic_name,
                                std::chrono::milliseconds timeout,
                                const uint64_t* last_seq_override)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");
        static_assert(std::atomic<uint32_t>::is_always_lock_free, "atomic<uint32_t> must be lock-free");

        std::string memory_region_name;
        if (!resolve_region_name(topic_name, memory_region_name))
            return false;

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

            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            if (raw_ptr == nullptr)
            {
                // Регион ещё не создан писателем: ждём коротко и пробуем снова.
                int slice_ms = 5;
                if (!wait_forever && left_ms < slice_ms)
                    slice_ms = left_ms;
                std::this_thread::sleep_for(std::chrono::milliseconds(slice_ms));
                continue;
            }

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
            packet->waiters.fetch_add(1u, std::memory_order_acq_rel);

            current_seq = 0;
            if (peek_smc_sequence<T>(topic_name, current_seq) && has_fresh(current_seq))
            {
                packet->waiters.fetch_sub(1u, std::memory_order_acq_rel);
                return true;
            }

            uint32_t observed = packet->notify_seq.load(std::memory_order_acquire);
            current_seq = 0;
            if (peek_smc_sequence<T>(topic_name, current_seq) && has_fresh(current_seq))
            {
                packet->waiters.fetch_sub(1u, std::memory_order_acq_rel);
                return true;
            }

            left_ms = remaining_ms();
            if (!wait_forever && left_ms == 0)
            {
                packet->waiters.fetch_sub(1u, std::memory_order_acq_rel);
                return false;
            }

            wait_u32(&packet->notify_seq, observed, left_ms);
            packet->waiters.fetch_sub(1u, std::memory_order_acq_rel);
        }
    }

    static void wait_u32(std::atomic<uint32_t>* word, uint32_t expected, int timeout_ms);
    static void wake_u32(std::atomic<uint32_t>* word);
};
