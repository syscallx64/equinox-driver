#include "pte.h"
#include "physical_memory.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/stack_spoof.h"
#include "../../device/driver_defs.h"

extern "C" PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS process);
extern "C" NTSTATUS NTAPI PsLookupProcessByProcessId(HANDLE process_id, PEPROCESS* process);

namespace memory {
    namespace page_tables {
        void* g_kernel_pfn_database = nullptr;

        PVOID find_pattern_in_memory(PVOID start_address, SIZE_T memory_size, const void* pattern, SIZE_T pattern_size) {
            SPOOF_FUNC;

            const UCHAR* mem_start = static_cast<const UCHAR*>(start_address);
            const UCHAR* mem_pattern = static_cast<const UCHAR*>(pattern);

            for (SIZE_T i = 0; i <= memory_size - pattern_size; ++i) {
                SIZE_T j = 0;
                while (j < pattern_size && mem_start[i + j] == mem_pattern[j]) {
                    ++j;
                }
                if (j == pattern_size) {
                    return const_cast<UCHAR*>(&mem_start[i]);
                }
            }
            return nullptr;
        }

        bool is_windows_11_22h2_or_greater() {
            RTL_OSVERSIONINFOW os_version_info = { 0 };
            os_version_info.dwOSVersionInfoSize = sizeof(os_version_info);

            if (!NT_SUCCESS(RtlGetVersion(&os_version_info))) {
                return false;
            }

            return (os_version_info.dwMajorVersion == 10 &&
                os_version_info.dwBuildNumber >= 22621);
        }

        NTSTATUS initialize_pfn_database() {
            SPOOF_FUNC;

            struct pfn_database_pattern {
                const UCHAR* byte_pattern;
                SIZE_T byte_size;
                bool is_hardcoded;
            };

            static const UCHAR win10_x64_pattern[] = {
                0x48, 0x8B, 0xC1, 0x48, 0xC1, 0xE8, 0x0C, 0x48, 0x8D, 0x14, 0x40,
                0x48, 0x03, 0xD2, 0x48, 0xB8
            };
            static const UCHAR win11_x64_pattern[] = {
                0x48, 0x8B, 0xC1, 0x48, 0xC1, 0xE8, 0x0C, 0x48, 0x8D, 0x0D, 0x00,
                0x00, 0x00, 0x00, 0x48, 0x8D, 0x14, 0x40, 0x48, 0x03, 0xD1
            };
            static const UCHAR win11_22h2_pattern[] = {
                0x48, 0x8B, 0xC1, 0x48, 0xC1, 0xE8, 0x0C, 0x48, 0x8D, 0x15, 0x00,
                0x00, 0x00, 0x00, 0x48, 0x8D, 0x0C, 0x40, 0x48, 0x03, 0xCA
            };

            pfn_database_pattern pfn_search_config;
            if (is_windows_11_22h2_or_greater()) {
                pfn_search_config = { win11_x64_pattern, sizeof(win11_x64_pattern), true };
            }
            else {
                pfn_search_config = { win10_x64_pattern, sizeof(win10_x64_pattern), true };
            }

            UCHAR* get_virtual_fn = reinterpret_cast<UCHAR*>(MmGetVirtualForPhysical);
            if (!get_virtual_fn) {
                return STATUS_PROCEDURE_NOT_FOUND;
            }

            UCHAR* result_addr = reinterpret_cast<UCHAR*>(find_pattern_in_memory(
                get_virtual_fn,
                0x20,
                pfn_search_config.byte_pattern,
                pfn_search_config.byte_size
            ));

            if (!result_addr && is_windows_11_22h2_or_greater()) {
                pfn_search_config.byte_pattern = win11_22h2_pattern;
                pfn_search_config.byte_size = sizeof(win11_22h2_pattern);
                result_addr = reinterpret_cast<UCHAR*>(find_pattern_in_memory(
                    get_virtual_fn,
                    0x20,
                    pfn_search_config.byte_pattern,
                    pfn_search_config.byte_size
                ));
            }

            if (!result_addr) {
                return STATUS_UNSUCCESSFUL;
            }

            result_addr += pfn_search_config.byte_size;
            if (pfn_search_config.is_hardcoded) {
                g_kernel_pfn_database = *reinterpret_cast<void**>(result_addr);
            }
            else {
                uintptr_t pfn_addr = *reinterpret_cast<ULONG_PTR*>(result_addr);
                g_kernel_pfn_database = *reinterpret_cast<void**>(pfn_addr);
            }

            g_kernel_pfn_database = PAGE_ALIGN(g_kernel_pfn_database);
            return STATUS_SUCCESS;
        }

        uintptr_t get_dirbase_from_base_address(void* process_base) {
            SPOOF_FUNC;

            if (!NT_SUCCESS(initialize_pfn_database())) {
                return 0;
            }

            virt_addr_t virtual_base{};
            virtual_base.value = process_base;
            size_t bytes_read = 0;

            PHYSICAL_MEMORY_RANGE* physical_memory = fn::mm_get_physical_memory_ranges();

            for (int i = 0; physical_memory[i].BaseAddress.QuadPart; ++i) {
                PHYSICAL_MEMORY_RANGE& current_range = physical_memory[i];
                UINT64 physical_addr = current_range.BaseAddress.QuadPart;

                for (UINT64 offset = 0; offset < current_range.NumberOfBytes.QuadPart; offset += 0x1000, physical_addr += 0x1000) {
                    PMMPFN pfn = reinterpret_cast<PMMPFN>(
                        reinterpret_cast<uintptr_t>(g_kernel_pfn_database) +
                        ((physical_addr >> 12) * sizeof(MMPFN))
                        );

                    if (pfn->u4.pte_frame == (physical_addr >> 12)) {
                        MMPTE pml4_entry{};
                        if (!NT_SUCCESS(physical::read(
                            reinterpret_cast<PVOID>(physical_addr + 8 * virtual_base.pml4_index),
                            &pml4_entry, 8, &bytes_read))) {
                            continue;
                        }
                        if (!pml4_entry.u.Hard.valid) {
                            continue;
                        }

                        MMPTE pdpt_entry{};
                        if (!NT_SUCCESS(physical::read(
                            reinterpret_cast<PVOID>((pml4_entry.u.Hard.page_frame_number << 12) + 8 * virtual_base.pdpt_index),
                            &pdpt_entry, 8, &bytes_read))) {
                            continue;
                        }
                        if (!pdpt_entry.u.Hard.valid) {
                            continue;
                        }

                        MMPTE pde_entry{};
                        if (!NT_SUCCESS(physical::read(
                            reinterpret_cast<PVOID>((pdpt_entry.u.Hard.page_frame_number << 12) + 8 * virtual_base.pd_index),
                            &pde_entry, 8, &bytes_read))) {
                            continue;
                        }
                        if (!pde_entry.u.Hard.valid) {
                            continue;
                        }

                        MMPTE pte_entry{};
                        if (!NT_SUCCESS(physical::read(
                            reinterpret_cast<PVOID>((pde_entry.u.Hard.page_frame_number << 12) + 8 * virtual_base.pt_index),
                            &pte_entry, 8, &bytes_read))) {
                            continue;
                        }
                        if (!pte_entry.u.Hard.valid) {
                            continue;
                        }

                        return physical_addr;
                    }
                }
            }
            return 0;
        }

        UINT64 translate_linear_address(UINT64 directory_table_base, UINT64 virtual_address) {
            SPOOF_FUNC;

            directory_table_base &= ~0xf;
            UINT64 page_offset = virtual_address & ~(~0ul << PAGE_OFFSET_SIZE);
            UINT64 pte = ((virtual_address >> 12) & (0x1ffll));
            UINT64 pt = ((virtual_address >> 21) & (0x1ffll));
            UINT64 pd = ((virtual_address >> 30) & (0x1ffll));
            UINT64 pdp = ((virtual_address >> 39) & (0x1ffll));

            SIZE_T read_size = 0;
            UINT64 pdpe = g_cached_pml4e[pdp];
            if (~pdpe & 1)
                return 0;

            UINT64 pde = 0;
            physical::read(reinterpret_cast<PVOID>((pdpe & PMASK) + 8 * pd), &pde, sizeof(pde), &read_size);
            if (~pde & 1)
                return 0;

            if (pde & 0x80)
                return (pde & (~0ull << 42 >> 12)) + (virtual_address & ~(~0ull << 30));

            UINT64 pte_addr = 0;
            physical::read(reinterpret_cast<PVOID>((pde & PMASK) + 8 * pt), &pte_addr, sizeof(pte_addr), &read_size);
            if (~pte_addr & 1)
                return 0;

            if (pte_addr & 0x80)
                return (pte_addr & PMASK) + (virtual_address & ~(~0ull << 21));

            virtual_address = 0;
            physical::read(reinterpret_cast<PVOID>((pte_addr & PMASK) + 8 * pte), &virtual_address, sizeof(virtual_address), &read_size);
            virtual_address &= PMASK;

            if (!virtual_address)
                return 0;

            return virtual_address + page_offset;
        }

        void cache_pml4_entries(HANDLE process_id) {
            SPOOF_FUNC;

            size_t bytes{};
            PEPROCESS process_dtb{};
            PsLookupProcessByProcessId(process_id, &process_dtb);

            g_stored_dtb = get_dirbase_from_base_address(
                PsGetProcessSectionBaseAddress(process_dtb)
            );

            for (int i = 0; i < 512; i++) {
                physical::read(
                    reinterpret_cast<PVOID>(g_stored_dtb + 8 * i),
                    &g_cached_pml4e[i],
                    8,
                    &bytes
                );
            }

            ObDereferenceObject(process_dtb);
        }

        NTSTATUS get_process_cr3(pdtb_request request) {
            SPOOF_FUNC;

            if (!request->process_id)
                return STATUS_UNSUCCESSFUL;

            PEPROCESS process{ 0 };
            PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->process_id)),
                &process
            );

            g_stored_dtb = get_dirbase_from_base_address(
                PsGetProcessSectionBaseAddress(process)
            );

            fn::obf_dereference_object(process);
            return STATUS_SUCCESS;
        }
    }
}