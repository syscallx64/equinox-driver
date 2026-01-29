#pragma once
#include <ntifs.h>

namespace stealth {
    namespace trace {
        typedef struct _UNLOADED_DRIVERS {
            UNICODE_STRING name;
            PVOID start_address;
            PVOID end_address;
            LARGE_INTEGER current_time;
        } UNLOADED_DRIVERS, * PUNLOADED_DRIVERS;

        typedef struct _PIDDB_CACHE_ENTRY {
            LIST_ENTRY list;
            UNICODE_STRING driver_name;
            ULONG time_date_stamp;
            NTSTATUS load_status;
            CHAR _0x0028[16];
        } PIDDB_CACHE_ENTRY, * PPIDDB_CACHE_ENTRY;

        NTSTATUS clear_unloaded_drivers();
        NTSTATUS clear_piddb_cache(const wchar_t* driver_name);
    }
}