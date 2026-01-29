#pragma once
#include <ntifs.h>
#include "structures.h"

namespace memory {
    namespace physical {
        NTSTATUS read(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read);
        NTSTATUS write(PVOID target_address, PVOID source, SIZE_T size, SIZE_T* bytes_written);

        void custom_memcpy(void* dest, const void* src, ULONG length);
        ULONG64 find_min(INT32 a, SIZE_T b);
    }
}