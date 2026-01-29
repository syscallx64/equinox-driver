#pragma once
#include <ntifs.h>

namespace stealth {
    namespace nmi {
        typedef struct _KNMI_HANDLER_CALLBACK {
            struct _KNMI_HANDLER_CALLBACK* next;
            void(*callback)();
            void* context;
            void* handle;
        } KNMI_HANDLER_CALLBACK, * PKNMI_HANDLER_CALLBACK;

        typedef struct _KAFFINITY_EX {
            USHORT count;
            USHORT size;
            ULONG reserved;
            ULONGLONG bitmap[20];
        } KAFFINITY_EX, * PKAFFINITY_EX;

        NTSTATUS prevent_nmi_execution();
        NTSTATUS restore_nmi_execution();

        bool resolve_nmi_functions(uintptr_t ntos_base);
        PKNMI_HANDLER_CALLBACK sigscan_nmi_callback_list();
    }
}