#include "smc.hpp"

#ifdef _WIN32
    #include <windows.h>
#else
    #include <sys/mman.h>
    #include <sys/stat.h>
    #include <fcntl.h>
    #include <unistd.h>
#endif

smc::~smc()
{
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

void* smc::get_memory_pointer(const std::string& name, size_t size, bool create_if_missing)
{
    // 1. Проверяем кэш: если память уже открыта, отдаём указатель за наносекунду
    auto it = regions_cache_.find(name);
    if (it != regions_cache_.end()) 
        return it->second.ptr;

    RegionInfo info;
    info.size = size;

#ifdef _WIN32
    // --- РЕАЛИЗАЦИЯ ДЛЯ WINDOWS ---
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

    int fd = shm_open(posix_name.c_str(), flags, 0666);
    if (fd == -1) 
        return nullptr;

    // Если мы создаём память, нужно задать ей размер
    if (create_if_missing) 
    {
        if (ftruncate(fd, size) == -1) 
        {
            close(fd);
            return nullptr;
        }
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

    regions_cache_[name] = info;
    return info.ptr;
}