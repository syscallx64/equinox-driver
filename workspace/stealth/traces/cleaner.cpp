#include "cleaner.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/pattern_scan.h"
#include "../../impl/stack_spoof.h"
#include "../../impl/string_encryption.h"

extern "C" {
    BOOLEAN NTAPI RtlDeleteElementGenericTableAvl(PRTL_AVL_TABLE table, PVOID buffer);
    PVOID NTAPI RtlEnumerateGenericTableAvl(PRTL_AVL_TABLE table, BOOLEAN restart);
    BOOLEAN NTAPI ExAcquireResourceExclusiveLite(PERESOURCE resource, BOOLEAN wait);
    VOID NTAPI ExReleaseResourceLite(PERESOURCE resource);
}

namespace stealth {
    namespace trace {
        NTSTATUS clear_unloaded_drivers() {
            SPOOF_FUNC;

            PVOID mm_unloaded_drivers = nullptr;
            PULONG mm_last_unloaded_driver = nullptr;

            uintptr_t ntos_base = kernel::get_ntos_base_address();

            auto sig1 = encrypt_string("\x4C\x8B\x15\x00\x00\x00\x00\x4C\x8B\x1D");
            auto mask1 = encrypt_string("xxx????xxx");

            uintptr_t found = pattern::find_pattern(ntos_base, sig1.decrypt(), mask1.decrypt());
            if (found) {
                mm_unloaded_drivers = reinterpret_cast<PVOID>(kernel::resolve_address(found, 3, 7));
                mm_last_unloaded_driver = reinterpret_cast<PULONG>(kernel::resolve_address(found + 10, 3, 7));
            }

            sig1.clear();
            mask1.clear();

            if (!mm_unloaded_drivers || !mm_last_unloaded_driver)
                return STATUS_NOT_FOUND;

            PUNLOADED_DRIVERS drivers = *reinterpret_cast<PUNLOADED_DRIVERS*>(mm_unloaded_drivers);

            for (ULONG i = 0; i < *mm_last_unloaded_driver; i++) {
                drivers[i].name.Length = 0;
                drivers[i].name.MaximumLength = 0;
                drivers[i].name.Buffer = nullptr;
                drivers[i].start_address = nullptr;
                drivers[i].end_address = nullptr;
            }

            *mm_last_unloaded_driver = 0;
            return STATUS_SUCCESS;
        }

        NTSTATUS clear_piddb_cache(const wchar_t* driver_name) {
            SPOOF_FUNC;

            uintptr_t ntos_base = kernel::get_ntos_base_address();

            auto sig_lock = encrypt_string("\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9\x0F\x84");
            auto mask_lock = encrypt_string("xxx????xxxxx");

            uintptr_t lock_ptr = pattern::find_pattern(ntos_base, sig_lock.decrypt(), mask_lock.decrypt());
            if (!lock_ptr) {
                sig_lock.clear();
                mask_lock.clear();
                return STATUS_NOT_FOUND;
            }

            PERESOURCE piddb_lock = reinterpret_cast<PERESOURCE>(kernel::resolve_address(lock_ptr, 3, 7));

            auto sig_table = encrypt_string("\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x3D");
            auto mask_table = encrypt_string("xxx????x????x");

            uintptr_t table_ptr = pattern::find_pattern(ntos_base, sig_table.decrypt(), mask_table.decrypt());
            if (!table_ptr) {
                sig_lock.clear();
                mask_lock.clear();
                sig_table.clear();
                mask_table.clear();
                return STATUS_NOT_FOUND;
            }

            PRTL_AVL_TABLE piddb_cache_table = reinterpret_cast<PRTL_AVL_TABLE>(kernel::resolve_address(table_ptr, 3, 7));

            sig_lock.clear();
            mask_lock.clear();
            sig_table.clear();
            mask_table.clear();

            ExAcquireResourceExclusiveLite(piddb_lock, TRUE);

            PPIDDB_CACHE_ENTRY entry = static_cast<PPIDDB_CACHE_ENTRY>(RtlEnumerateGenericTableAvl(piddb_cache_table, TRUE));

            while (entry != nullptr) {
                if (entry->driver_name.Buffer != nullptr) {
                    if (wcsstr(entry->driver_name.Buffer, driver_name) != nullptr) {
                        RtlDeleteElementGenericTableAvl(piddb_cache_table, entry);
                        break;
                    }
                }
                entry = static_cast<PPIDDB_CACHE_ENTRY>(RtlEnumerateGenericTableAvl(piddb_cache_table, FALSE));
            }

            ExReleaseResourceLite(piddb_lock);
            return STATUS_SUCCESS;
        }
    }
}