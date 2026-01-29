#include "hide.h"
#include "../memory/phys/pte.h"
#include "../memory/phys/physical_memory.h"
#include "../../impl/stack_spoof.h"
#include "../device/driver_defs.h"
#include <ntimage.h>

namespace stealth {
    namespace driver_hiding {
        void hide_driver(PDRIVER_OBJECT driver_object) {
            SPOOF_FUNC;

            PLDR_DATA_TABLE_ENTRY entry = static_cast<PLDR_DATA_TABLE_ENTRY>(driver_object->DriverSection);
            if (!entry || !driver_object->DriverStart)
                return;

            if (!g_kernel_module) {
                PLIST_ENTRY current = entry->in_load_order_links.Flink;

                while (current != &entry->in_load_order_links) {
                    PLDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(current, LDR_DATA_TABLE_ENTRY, in_load_order_links);

                    if (module->base_dll_name.Buffer &&
                        (module->base_dll_name.Buffer[0] == L'n' || module->base_dll_name.Buffer[0] == L'N')) {
                        g_kernel_module = module;
                        break;
                    }

                    current = current->Flink;
                }

                if (!g_kernel_module) {
                    current = entry->in_load_order_links.Blink;
                    while (current != &entry->in_load_order_links) {
                        PLDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(current, LDR_DATA_TABLE_ENTRY, in_load_order_links);

                        if (module->base_dll_name.Buffer &&
                            (module->base_dll_name.Buffer[0] == L'n' || module->base_dll_name.Buffer[0] == L'N')) {
                            g_kernel_module = module;
                            break;
                        }

                        current = current->Blink;
                    }
                }
            }

            if (!g_kernel_module)
                return;

            RemoveEntryList(&entry->in_load_order_links);
            RemoveEntryList(&entry->in_memory_order_links);
            RemoveEntryList(&entry->in_initialization_order_links);
            RemoveEntryList(&entry->hash_links);

            RtlCopyMemory(entry, g_kernel_module, sizeof(LDR_DATA_TABLE_ENTRY));

            entry->dll_base = driver_object->DriverStart;
            entry->entry_point = driver_object->DriverInit;
            entry->size_of_image = driver_object->DriverSize;

            auto insert_after = [](PLIST_ENTRY nt_entry, PLIST_ENTRY new_entry) {
                new_entry->Flink = nt_entry->Flink;
                new_entry->Blink = nt_entry;
                nt_entry->Flink->Blink = new_entry;
                nt_entry->Flink = new_entry;
                };

            insert_after(&g_kernel_module->in_load_order_links, &entry->in_load_order_links);
            insert_after(&g_kernel_module->in_memory_order_links, &entry->in_memory_order_links);
            insert_after(&g_kernel_module->in_initialization_order_links, &entry->in_initialization_order_links);
            insert_after(&g_kernel_module->hash_links, &entry->hash_links);

            driver_object->DriverSection = nullptr;
            driver_object->DriverStart = nullptr;
            driver_object->DriverSize = 0;
        }

        void zero_pe_headers(PVOID image_base) {
            SPOOF_FUNC;

            PIMAGE_DOS_HEADER dos = static_cast<PIMAGE_DOS_HEADER>(image_base);
            PIMAGE_NT_HEADERS nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
                reinterpret_cast<ULONG64>(image_base) + dos->e_lfanew
                );

            SIZE_T header_size = nt->OptionalHeader.SizeOfHeaders;

            ULONG seed = KeQueryTimeIncrement();
            for (SIZE_T i = 0; i < header_size; i++) {
                static_cast<UCHAR*>(image_base)[i] = static_cast<UCHAR>(RtlRandomEx(&seed));
            }
        }
    }
}