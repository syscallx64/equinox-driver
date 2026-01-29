#pragma once
#include <ntifs.h>

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY in_load_order_links;
    LIST_ENTRY in_memory_order_links;
    LIST_ENTRY in_initialization_order_links;
    PVOID dll_base;
    PVOID entry_point;
    ULONG size_of_image;
    UNICODE_STRING full_dll_name;
    UNICODE_STRING base_dll_name;
    ULONG flags;
    USHORT load_count;
    USHORT tls_index;
    LIST_ENTRY hash_links;
    PVOID section_pointer;
    ULONG check_sum;
    ULONG time_date_stamp;
    PVOID loaded_imports;
    PVOID entry_point_activation_context;
    PVOID patch_information;
    LIST_ENTRY forwarder_links;
    LIST_ENTRY service_tag_links;
    LIST_ENTRY static_links;
    PVOID context_information;
    ULONG original_base;
    LARGE_INTEGER load_time;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

typedef enum _SYSTEM_INFORMATION_CLASS {
    SystemBigPoolInformation = 0x42,
} SYSTEM_INFORMATION_CLASS;

typedef struct _SYSTEM_BIGPOOL_ENTRY {
    union {
        PVOID virtual_address;
        ULONG_PTR non_paged : 1;
    };
    ULONG_PTR size_in_bytes;
    union {
        UCHAR tag[4];
        ULONG tag_ulong;
    };
} SYSTEM_BIGPOOL_ENTRY, * PSYSTEM_BIGPOOL_ENTRY;

typedef struct _SYSTEM_BIGPOOL_INFORMATION {
    ULONG count;
    SYSTEM_BIGPOOL_ENTRY allocated_info[ANYSIZE_ARRAY];
} SYSTEM_BIGPOOL_INFORMATION, * PSYSTEM_BIGPOOL_INFORMATION;

extern "C" {
    PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS process);
    NTSTATUS NTAPI ZwQuerySystemInformation(
        SYSTEM_INFORMATION_CLASS system_information_class,
        PVOID system_information,
        ULONG system_information_length,
        PULONG return_length
    );
    extern POBJECT_TYPE* IoDriverObjectType;
}

extern UNICODE_STRING g_device_name;
extern UNICODE_STRING g_dos_device_name;
extern PLDR_DATA_TABLE_ENTRY g_kernel_module;
extern ULONGLONG g_stored_dtb;

constexpr int _fltused = 0;