#pragma once

#include <string>
#include <cstring>
#include <cstdint>
#include <atomic>
#include <thread>
#include <type_traits>
#include <typeinfo>
#include <unordered_map>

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
            static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

            // 1. Защита на уровне текущего процесса: проверяем, не привязан ли уже этот топик к другому типу
            size_t current_type_hash = typeid(T).hash_code();
            auto type_it = region_types_.find(memory_region_name);
            if (type_it != region_types_.end() && type_it->second != current_type_hash)
                return false; // Попытка записать другой тип в уже используемый топик!


            // Выделяем память под заголовок + сами данные
            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), true);
            if (raw_ptr == nullptr) 
                return false;

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
            uint64_t current_seq = packet->sequence.load(std::memory_order_acquire);

            // 2. Защита на уровне общей памяти (между разными процессами):
            // Если топик уже создан другим процессом (current_seq > 0), сверяем тип и размер
            if (current_seq > 0)
            {
                if (packet->data_size != sizeof(T) || packet->type_hash != current_type_hash)
                    return false; // Топик уже занят другим типом данных!
            }

            // Запоминаем тип в локальный кэш процесса
            region_types_[memory_region_name] = current_type_hash;

            // Если предыдущий писатель упал во время записи (счётчик остался нечётным), выравниваем его
            if (current_seq % 2 != 0)
                current_seq++;

            // 3. Защита от перезаписи одинаковых данных (если это не самая первая запись)
            if (skip_if_unchanged && current_seq > 0) 
            {
                if (std::memcmp(&packet->payload, &data, sizeof(T)) == 0) 
                    return true; 
            }

            // 4. Начало записи: делаем счётчик нечётным (блокируем читателей на время копирования)
            packet->sequence.store(current_seq + 1, std::memory_order_release);

            // 5. Записываем метаданные типа и полезные данные
            packet->data_size = static_cast<uint32_t>(sizeof(T));
            packet->type_hash = current_type_hash;
            std::memcpy(&packet->payload, &data, sizeof(T));

            // 6. Конец записи: делаем счётчик чётным (данные целые и готовы к чтению)
            packet->sequence.store(current_seq + 2, std::memory_order_release);
            return true;
        }

        template <typename T>
        T read_smc_data(const std::string& memory_region_name)
        {
            static_assert(std::is_trivially_copyable<T>::value, "Data type error");
            static_assert(std::atomic<uint64_t>::is_always_lock_free, "Atomic must be lock-free for shared memory");

            T result{};
            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            if (raw_ptr == nullptr) 
                return result;

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);

            // Жёсткая проверка: совпадают ли и размер, и конкретный тип T
            if (packet->data_size != sizeof(T) || packet->type_hash != typeid(T).hash_code()) 
                return result; 

            uint64_t read_seq = 0;
            int spin_count = 0;
            constexpr int max_spins = 10000; // Защита от вечного зависания при краше писателя

            while (spin_count < max_spins) 
            {
                uint64_t seq1 = packet->sequence.load(std::memory_order_acquire);

                // Если счётчик нечётный — писатель прямо сейчас меняет данные, ждём
                if (seq1 % 2 != 0) 
                {
                    spin_count++;
                    std::this_thread::yield();
                    continue;
                }

                std::memcpy(&result, &packet->payload, sizeof(T));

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
                last_read_seq_[memory_region_name] = read_seq;

            return result;
        }

        template <typename T>
        bool has_new_data(const std::string& memory_region_name)
        {
            static_assert(std::is_trivially_copyable<T>::value, "Data type error");

            void* raw_ptr = get_memory_pointer(memory_region_name, sizeof(SharedPacket<T>), false);
            if (raw_ptr == nullptr) 
                return false;

            auto* packet = static_cast<SharedPacket<T>*>(raw_ptr);
            
            if (packet->data_size != sizeof(T) || packet->type_hash != typeid(T).hash_code())
                return false;

            uint64_t current_seq = packet->sequence.load(std::memory_order_acquire);

            return (current_seq > 0) && (current_seq % 2 == 0) && (current_seq != last_read_seq_[memory_region_name]);
        }

    private:

        template <typename T>
        struct SharedPacket 
        {
            std::atomic<uint64_t> sequence{0};
            uint32_t data_size{0};
            size_t type_hash{0};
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
        std::unordered_map<std::string, size_t> region_types_; // Кэш типов для каждого топика
        
        void* get_memory_pointer(const std::string& name, size_t size, bool create_if_missing);
};
