#pragma once
#include <ntifs.h>
#include "structures.h"
#include "../../device/ioctl_codes.h"

namespace memory {
    namespace page_tables {
        PVOID find_pattern_in_memory(PVOID start_address, SIZE_T memory_size, const void* pattern, SIZE_T pattern_size);
        bool is_windows_11_22h2_or_greater();

        NTSTATUS initialize_pfn_database();
        uintptr_t get_dirbase_from_base_address(void* process_base);

        UINT64 translate_linear_address(UINT64 directory_table_base, UINT64 virtual_address);
        void cache_pml4_entries(HANDLE process_id);

        NTSTATUS get_process_cr3(pdtb_request request);
    }
}