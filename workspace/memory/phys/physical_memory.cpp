#include "physical_memory.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/stack_spoof.h"

namespace memory {
    namespace physical {
        void custom_memcpy(void* dest, const void* src, ULONG length) {
            SPOOF_FUNC;

            ULONG* dst = reinterpret_cast<ULONG*>(dest);
            ULONG* source = reinterpret_cast<ULONG*>(const_cast<void*>(src));
            ULONG i = 0;
            ULONG tail = 0;

            for (i = 0; i < (length / sizeof(ULONG)); i++)
                *dst++ = *source++;

            tail = length & (sizeof(ULONG) - 1);
            if (tail) {
                UCHAR* dstb = reinterpret_cast<UCHAR*>(dest);
                UCHAR* srcb = reinterpret_cast<UCHAR*>(const_cast<void*>(src));
                for (i = length - tail; i < length; i++)
                    dstb[i] = srcb[i];
            }
        }

        NTSTATUS read(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read) {
            SPOOF_FUNC;

            if (!target_address || !buffer || !bytes_read) {
                return STATUS_INVALID_PARAMETER;
            }
            if (size == 0) {
                *bytes_read = 0;
                return STATUS_SUCCESS;
            }

            MM_COPY_ADDRESS to_read = { 0 };
            to_read.PhysicalAddress.QuadPart = reinterpret_cast<LONGLONG>(target_address);

            NTSTATUS status = fn::mm_copy_memory(buffer, to_read, size, MM_COPY_MEMORY_PHYSICAL, bytes_read);
            if (!NT_SUCCESS(status)) {
                return status;
            }
            if (*bytes_read > size) {
                *bytes_read = size;
            }
            return STATUS_SUCCESS;
        }

        NTSTATUS write(PVOID target_address, PVOID source, SIZE_T size, SIZE_T* bytes_written) {
            SPOOF_FUNC;

            if (!target_address || !source || size == 0)
                return STATUS_INVALID_PARAMETER;

            PHYSICAL_ADDRESS addr_to_write = { 0 };
            addr_to_write.QuadPart = reinterpret_cast<LONGLONG>(target_address);

            PVOID mapped_memory = fn::mm_map_io_space_ex(addr_to_write, size, PAGE_READWRITE);
            if (!mapped_memory)
                return STATUS_UNSUCCESSFUL;

            __try {
                custom_memcpy(mapped_memory, source, static_cast<ULONG>(size));
                *bytes_written = size;
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                fn::mm_unmap_io_space(mapped_memory, size);
                return GetExceptionCode();
            }

            fn::mm_unmap_io_space(mapped_memory, size);
            return STATUS_SUCCESS;
        }

        ULONG64 find_min(INT32 a, SIZE_T b) {
            SPOOF_FUNC;

            INT32 b_int = static_cast<INT32>(b);
            ULONG64 result = 0;
            result = (a < b_int) ? a : b_int;
            return result;
        }
    }
}