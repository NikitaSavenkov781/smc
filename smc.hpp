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

// Optional time synchronization support.
// Define SMC_ENABLE_TIMESYNC before including this header to enable
// timestamp fields in SharedPacket. When defined, writers record a
// nanosecond‑since‑epoch timestamp and readers can retrieve it.
// -------------------------------------------------------------------

// Optional explicit type‑hash override.
// Define SMC_EXPLICIT_TYPE_HASH and call smc::set_type_hash(...) if you
// want to use a stable string‑based type identifier instead of typeid().
// -------------------------------------------------------------------

class smc
{
public:
    smc() = default;
    ~smc();

    template <typename T>
    bool write_smc_data(const std::string& memory_region_name, const T& data, bool skip_if_unchanged = true)
    {
        /*
            Функция для записи данных.
            Корректно работает только простыми типами данных: числами, массивами и простыми структурами.
            При передаче std::string, std::vector или обычных указателей в процессе-читателе произойдет
            сбой, так как у каждого процесса своё виртуальное адресное пространство и адреса
            одного процесса недействительны в другом.
        */
        static_assert(std::is_trivially_copyable<T>::value, "Data type error");
        static_assert(std::is_trivially_default_constructible<T>::value, "Data type error: T must be trivially default-constructible");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        // 1. Защита на уровне текущего процесса: проверяем, не привязан ли уже этот топик к другому типу
        uint64_t current_type_hash = compute_type_hash<T>();
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            auto type_it = region_types_.find(memory_region_name);
            
            if (type_it != region_types_.end() && type_it->second != current_type_hash)
                return false; 
        }

        // Выделяем память под заголовок + сами данные
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), true);
        if (raw_ptr == nullptr) 
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_seq = packet->sequence.load(std::memory_order_acquire);

        // 2. Защита на уровне общей памяти (между разными процессами):
        if (current_seq > 0)
        {
            if (packet->data_size != sizeof(T) || packet->type_hash != current_type_hash)
                return false; // Топик уже занят другим типом данных!
        }

        // Запоминаем тип в локальный кэш процесса
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            region_types_[memory_region_name] = current_type_hash;
        }

        // 3. Защита от перезаписи одинаковых данных (эвристика).
        if (skip_if_unchanged) 
        {
            uint64_t s1 = packet->sequence.load(std::memory_order_acquire);
            if (s1 > 0 && s1 % 2 == 0 && packet->data_size == sizeof(T) && packet->type_hash == current_type_hash)
            {
                if (std::memcmp(&packet->payload, &data, sizeof(T)) == 0) 
                {
                    uint64_t s2 = packet->sequence.load(std::memory_order_acquire);
                    if (s1 == s2)
                        return true; // Данные в общей памяти уже актуальны
                }
            }
        }

        // 4. Захват лока писателя: атомарный CAS переводит sequence из чётного в нечётное.
        constexpr int max_writer_spins = 100000;
        int writer_spins = 0;
        uint64_t locked_seq = 0;
        bool lock_acquired = false;
        while (writer_spins < max_writer_spins)
        {
            uint64_t expected = packet->sequence.load(std::memory_order_acquire);
            if (expected % 2 != 0)
            {
                // Другой_writer прямо сейчас меняет данные, ждём
                writer_spins++;
                std::this_thread::yield();
                continue;
            }

            uint64_t new_val = expected + 1; // нечётный — блокируем читателей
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
            return false; // Не смогли взять лок (другой_writer завис?)

        // 5. Повторная проверка типа под локом (safe-path):
        // закрывает гонку "два первых_writer с разными типами на пустом сегменте",
        // когда оба прошли проверку в шаге 2 до того, как кто-то из них записал тип.
        if (packet->data_size != 0)
        {
            if (packet->data_size != sizeof(T) || packet->type_hash != current_type_hash)
            {
                // Отпускаем лок без записи (payload не тронут — читатели увидят прежние данные)
                packet->sequence.store(locked_seq + 1, std::memory_order_release);
                return false;
            }
        }

        // 6. Записываем метаданные типа и полезные данные
        packet->data_size = static_cast<uint32_t>(sizeof(T));
        packet->type_hash = current_type_hash;
        std::memcpy(&packet->payload, &data, sizeof(T));

        // 7. Опционально: записываем метку времени (если включена синхронизация)
#ifdef SMC_ENABLE_TIMESYNC
        packet->timestamp = get_current_time_ns();
#endif

        // 8. Конец записи: делаем счётчик чётным (данные целые и готовы к чтению)
        packet->sequence.store(locked_seq + 1, std::memory_order_release);
        return true;
    }

    template <typename T>
    T read_smc_data(const std::string& memory_region_name)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error");
        static_assert(std::is_trivially_default_constructible<T>::value,"Data type error: T must be trivially default-constructible");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        T result{};
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr) 
            return result;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = compute_type_hash<T>();

        uint64_t read_seq = 0;
        int spin_count = 0;
        constexpr int max_spins = 10000; // Защита от вечного зависания при краше_writer

        while (spin_count < max_spins) 
        {
            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

            // Если счётчик нечётный —_writer прямо сейчас меняет данные, ждём
            if (seq1 % 2 != 0) 
            {
                spin_count++;
                std::this_thread::yield();
                continue;
            }

            // Проверка метаданных типа ВНУТРИ seqlock.
            if (packet->data_size != sizeof(T) || packet->type_hash != current_type_hash)
            {
                // Проверяем: может, это просто гонка с_writer (sequence изменился)?
                uint64_t seq2_check = packet->sequence.load(std::memory_order_acquire);
                if (seq1 != seq2_check)
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }
                // Тип стабильно не наш — возвращаем значение по умолчанию
                return result;
            }

            std::memcpy(&result, &packet->payload, sizeof(T));

#ifdef SMC_ENABLE_TIMESYNC
            // Запоминаем метку времени прочитанных данных (если нужна возраст-аналитика)
            (void)packet->timestamp.load(std::memory_order_acquire);
#endif

            uint64_t seq2 = packet->sequence.load(std::memory_order_acquire);

            if (seq1 == seq2) 
            {
                read_seq = seq1;
                break;
            }

            spin_count++;
        }

        // Сохраняем именно ту версию пакета, которую прочитали в цикле
        if (read_seq > 0)
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            last_read_seq_[memory_region_name] = read_seq;
        }

        return result;
    }

    template <typename T>
    bool has_new_data(const std::string& memory_region_name)
    {
        static_assert(std::is_trivially_copyable<T>::value, "Data type error");
        static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (raw_ptr == nullptr) 
            return false;

        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
        uint64_t current_type_hash = compute_type_hash<T>();

        // Проверяем тип и sequence ВНУТРИ seqlock (аналогично read_smc_data)
        uint64_t current_seq = 0;
        int spin_count = 0;
        constexpr int max_spins = 10000;
        while (spin_count < max_spins)
        {
            uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

            if (seq1 % 2 != 0) 
            {
                spin_count++;
                std::this_thread::yield();
                continue;
            }

            if (packet->data_size != sizeof(T) || packet->type_hash != current_type_hash)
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

        // Читаем last_read_seq_ без побочного эффекта вставки (find вместо operator[])
        uint64_t last_seq = 0;
        {
            std::lock_guard<std::mutex> lock(cache_mutex_);
            auto it = last_read_seq_.find(memory_region_name);
            if (it != last_read_seq_.end())
                last_seq = it->second;
        }

        return (current_seq > 0) && (current_seq != last_seq);
    }

    // ---- Новые публичные утилиты ------------------------------------------------

    // Регистрация хеша типа строкой. Позволяет использовать стабильные идентификаторы
    // типа без зависимости от typeid().name(). Вызывать один раз перед первым использованием.
    void set_type_hash(const std::string& region_name, uint64_t hash)
    {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        region_types_[region_name] = hash;
    }

    // Получить метку времени последней записи (наносекунды с начала эры системы).
    // Работает только если определён флаг SMC_ENABLE_TIMESYNC.
    // Возвращает std::nullopt, если тайм-синхронизация выключена.
    template <typename T>
    std::optional<uint64_t> get_write_time(const std::string& memory_region_name)
    {
        void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
        if (!raw_ptr) return std::nullopt;
        auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
#ifdef SMC_ENABLE_TIMESYNC
        return packet->timestamp.load(std::memory_order_acquire);
#else
        return std::nullopt;
#endif
    }

    // ---- Publisher / Subscriber обертки -----------------------------------------

    template <typename T>
    class Publisher
    {
    public:
        Publisher(smc& middleware, std::string region_name)
            : middleware_(middleware), region_name_(std::move(region_name)) {}

        bool write(const T& data)
        {
            return smc::write_smc_data<T>(region_name_, data);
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
            data = smc::read_smc_data<T>(region_name_);
            return true;
        }

        bool has_new_data()
        {
            return smc::has_new_data<T>(region_name_);
        }

    private:
        smc& middleware_;
        std::string region_name_;
    };

private:

    template <typename T>
    struct SharedPacket 
    {
        std::atomic<uint64_t> sequence{0};
        uint32_t data_size{0};
        uint64_t type_hash{0}; 
#ifdef SMC_ENABLE_TIMESYNC
        uint64_t timestamp{0} // nanoseconds since system epoch, written by writer
#endif
        T payload{};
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
    std::unordered_map<std::string, uint64_t> region_types_; // uint64_t: тот же тип, что и type_hash
    mutable std::mutex cache_mutex_; // защищает все три map-а (класс становится потокобезопасным)

    void* get_memory_pointer(const std::string& name, size_t size, bool create_if_missing);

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

    // Вспомогательная функция получения текущего времени в наносекундах.
    // Используется при определенном флаге SMC_ENABLE_TIMESYNC.
    static uint64_t get_current_time_ns()
    {
        using namespace std::chrono;
        return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    }
};