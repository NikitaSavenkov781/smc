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
    ~smc();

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
    bool write_smc_data(const std::string& memory_region_name, const T& data, bool skip_if_unchanged = true)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::is_trivially_default_constructible<T>::value, "Data type error: T must be trivially default-constructible");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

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
        if (current_seq > 0)
        {
            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
                return false; // Топик занят другим типом!
        }

        // Запоминаем тип в локальный кэш
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            region_types_[memory_region_name] = current_type_hash;
        }

        // 4. Не перезаписывать, если данные не изменились (опционально)
        if (skip_if_unchanged)
        {
            uint64_t s1 = packet->sequence.load(std::memory_order_acquire);
            if (s1 > 0 && s1 % 2 == 0 &&
                packet->data_size.load(std::memory_order_acquire) == sizeof(T) &&
                packet->type_hash.load(std::memory_order_acquire) == current_type_hash)
            {
                if (std::memcmp(&packet->payload, &data, sizeof(T)) == 0)
                {
                    uint64_t s2 = packet->sequence.load(std::memory_order_acquire);
                    if (s1 == s2)
                        return true; // Данные уже актуальны
                }
            }
        }

        // 5. Захват писателя: чётный -> нечётный (CAS)
        constexpr int max_writer_spins = 100000;
        int writer_spins = 0;
        uint64_t locked_seq = 0;
        bool lock_acquired = false;
        while (writer_spins < max_writer_spins)
        {
            uint64_t expected = packet->sequence.load(std::memory_order_acquire);
            if (expected % 2 != 0)
            {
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

        // 6. Повторная проверка типа под локом (защита от гонки двух первых писателей)
        if (packet->data_size.load(std::memory_order_acquire) != 0)
        {
            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                packet->sequence.store(locked_seq + 1, std::memory_order_release);
                return false;
            }
        }

        // 7. Записываем метаданные и полезные данные
        packet->data_size.store(static_cast<uint32_t>(sizeof(T)), std::memory_order_release);
        packet->type_hash.store(current_type_hash, std::memory_order_release);
        std::memcpy(&packet->payload, &data, sizeof(T));

        // 8. Тайм‑метка (опционально)
#ifdef SMC_ENABLE_TIMESYNC
        packet->timestamp.store(get_current_time_ns(), std::memory_order_release);
#endif

        // 9. Освобождаем писателя: нечётный -> чётный (данные готовы)
        packet->sequence.store(locked_seq + 1, std::memory_order_release);
        return true;
    }

    // =======================================================================
    //  Чтение данных из общей памяти (подписчик) — проверяемая версия
    // =======================================================================

    template <typename T>
    bool read_smc_data(const std::string& memory_region_name, T& out)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::is_trivially_default_constructible<T>::value, "Data type error: T must be trivially default-constructible");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        out = T{};
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr)
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);

        int spin_count = 0;
        constexpr int max_spins = 10000; // Защита от зависания при краше писателя

        while (spin_count < max_spins)
        {
            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

            // Писатель сейчас меняет данные — ждём
            if (seq1 % 2 != 0)
            {
                spin_count++;
                std::this_thread::yield();
                continue;
            }

            // Проверка метаданных типа внутри seqlock
            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                uint64_t seq2_check = packet->sequence.load(std::memory_order_acquire);
                if (seq1 != seq2_check)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                // Тип стабильно не наш
                return false;
            }

            std::memcpy(&out, &packet->payload, sizeof(T));

#ifdef SMC_ENABLE_TIMESYNC
            // Считываем метку времени (необязательно, для возраст‑аналитики)
            (void)packet->timestamp.load(std::memory_order_acquire);
#endif

            uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);

            if (seq1 == seq2)
            {
                // Данные целые, фиксируем последовательность
                std::lock_guard<std::mutex> lock(cache_mutex_);
                last_read_seq_[memory_region_name] = seq1;
                return true;
            }

            spin_count++;
        }

        return false; // Превышено количество спинов — считаем ошибкой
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
    bool has_new_data(const std::string& memory_region_name)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error: T must be trivially copyable");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr)
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = resolve_type_hash<T>(memory_region_name);

        int spin_count = 0;
        constexpr int max_spins = 10000;
        uint64_t current_seq = 0;

        while (spin_count < max_spins)
        {
            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

            if (seq1 % 2 != 0)
            {
                spin_count++;
                std::this_thread::yield();
                continue;
            }

            if (packet->data_size.load(std::memory_order_acquire) != sizeof(T) ||
                packet->type_hash.load(std::memory_order_acquire) != current_type_hash)
            {
                uint64_t seq2_check = packet->sequence.load(std::memory_order_acquire);
                if (seq1 != seq2_check)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                return false;
            }

            uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);
            if (seq1 == seq2)
            {
                current_seq = seq1;
                break;
            }

            spin_count++;
        }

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
    //  Стабильный хеш типа (вместо typeid().name())
    // =======================================================================

    void set_type_hash(const std::string& region_name, uint64_t hash)
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        region_types_[region_name] = hash;
    }

    // =======================================================================
    //  Метка времени записи (только при SMC_ENABLE_TIMESYNC)
    // =======================================================================

    template <typename T>
    std::optional<uint64_t> get_write_time(const std::string& memory_region_name)
    {
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (!raw_ptr)
            return std::nullopt;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
#ifdef SMC_ENABLE_TIMESYNC
        return packet->timestamp.load(std::memory_order_acquire);
#else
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
            : middleware_(middleware), region_name_(std::move(region_name)) {}

        bool read(T& data)
        {
            return middleware_.read_smc_data<T>(region_name_, data);
        }

        bool has_new_data()
        {
            return middleware_.has_new_data<T>(region_name_);
        }

    private:
        smc& middleware_;
        std::string region_name_;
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
        T payload{};                                // полезные данные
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
    mutable std::mutex cache_mutex_; // защищает все три map-а

    void* get_memory_pointer(const std::string& name, size_t size, bool create_if_missing);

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
};