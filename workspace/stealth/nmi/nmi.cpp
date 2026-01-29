#include "nmi.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/stack_spoof.h"
#include "../../impl/string_encryption.h"
#include "../../impl/crt.h"
#include <ntimage.h>

namespace stealth {
    namespace nmi {
        typedef ULONG(*ke_query_active_processor_count_t)(PKAFFINITY_EX affinity_mask);
        typedef BOOLEAN(*ke_interlock_set_processor_affinity_ex_t)(PKAFFINITY_EX affinity, ULONG idx_processor);
        typedef KIRQL(*kf_raise_irql_t)(KIRQL new_irql);
        typedef VOID(*ke_lower_irql_t)(KIRQL new_irql);

        static ke_query_active_processor_count_t ke_query_active_processor_count_ptr = nullptr;
        static ke_interlock_set_processor_affinity_ex_t ke_interlock_set_processor_affinity_ex_ptr = nullptr;
        static kf_raise_irql_t kf_raise_irql_ptr = nullptr;
        static ke_lower_irql_t ke_lower_irql_ptr = nullptr;
        static PKNMI_HANDLER_CALLBACK ki_nmi_callback_list_head = nullptr;

        bool resolve_nmi_functions(uintptr_t ntos_base) {
            SPOOF_FUNC;

            if (!ntos_base) return false;

            ke_query_active_processor_count_ptr = reinterpret_cast<ke_query_active_processor_count_t>(
                kernel::get_kernel_export(ntos_base, encrypt_string("KeQueryActiveProcessorCount").decrypt())
                );

            ke_interlock_set_processor_affinity_ex_ptr = reinterpret_cast<ke_interlock_set_processor_affinity_ex_t>(
                kernel::get_kernel_export(ntos_base, encrypt_string("KeInterlockedSetProcessorAffinityEx").decrypt())
                );

            kf_raise_irql_ptr = reinterpret_cast<kf_raise_irql_t>(
                kernel::get_kernel_export(ntos_base, encrypt_string("KfRaiseIrql").decrypt())
                );

            ke_lower_irql_ptr = reinterpret_cast<ke_lower_irql_t>(
                kernel::get_kernel_export(ntos_base, encrypt_string("KeLowerIrql").decrypt())
                );

            return (ke_query_active_processor_count_ptr &&
                ke_interlock_set_processor_affinity_ex_ptr &&
                kf_raise_irql_ptr &&
                ke_lower_irql_ptr);
        }

        PKNMI_HANDLER_CALLBACK sigscan_nmi_callback_list() {
            SPOOF_FUNC;

            uintptr_t ntos_base_address = kernel::get_ntos_base_address();
            if (!ntos_base_address)
                return nullptr;

            auto nmi_sig = encrypt_string("\x81\x25\x00\x00\x00\x00\x00\x00\x00\x00\xB9\x00\x00\x00\x00");
            auto nmi_mask = encrypt_string("xx????????x????");

            PIMAGE_DOS_HEADER dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(ntos_base_address);
            if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
                nmi_sig.clear();
                nmi_mask.clear();
                return nullptr;
            }

            PIMAGE_NT_HEADERS64 nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS64>(
                ntos_base_address + dos_header->e_lfanew
                );

            PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt_headers);

            for (USHORT i = 0; i < nt_headers->FileHeader.NumberOfSections; i++, section++) {
                if (crt::kmemcmp(section->Name, encrypt_string(".text").decrypt(), 5) == 0 ||
                    crt::kmemcmp(section->Name, encrypt_string("PAGE").decrypt(), 4) == 0) {

                    uintptr_t section_start = ntos_base_address + section->VirtualAddress;
                    size_t section_size = section->Misc.VirtualSize;

                    for (size_t offset = 0; offset < section_size; offset++) {
                        bool found = true;
                        for (size_t j = 0; nmi_mask.decrypt()[j]; j++) {
                            if (nmi_mask.decrypt()[j] == 'x') {
                                if (*reinterpret_cast<UCHAR*>(section_start + offset + j) !=
                                    static_cast<UCHAR>(nmi_sig.decrypt()[j])) {
                                    found = false;
                                    break;
                                }
                            }
                        }

                        if (found) {
                            uintptr_t pattern_addr = section_start + offset;
                            UCHAR* search_ptr = reinterpret_cast<UCHAR*>(pattern_addr);

                            for (int k = 0; k < 0x100; k++) {
                                if (search_ptr[k] == 0x48 &&
                                    search_ptr[k + 1] == 0x8D &&
                                    search_ptr[k + 2] == 0x0D) {

                                    int32_t rip_offset = *reinterpret_cast<int32_t*>(&search_ptr[k + 3]);
                                    uintptr_t resolved_addr = reinterpret_cast<uintptr_t>(&search_ptr[k + 7]) + rip_offset;

                                    nmi_sig.clear();
                                    nmi_mask.clear();

                                    return reinterpret_cast<PKNMI_HANDLER_CALLBACK>(resolved_addr);
                                }
                            }
                        }
                    }
                }
            }

            nmi_sig.clear();
            nmi_mask.clear();
            return nullptr;
        }

        NTSTATUS prevent_nmi_execution() {
            SPOOF_FUNC;

            uintptr_t ntos_base = kernel::get_ntos_base_address();
            if (!resolve_nmi_functions(ntos_base))
                return STATUS_UNSUCCESSFUL;

            ki_nmi_callback_list_head = sigscan_nmi_callback_list();
            if (!ki_nmi_callback_list_head)
                return STATUS_UNSUCCESSFUL;

            UCHAR* nmi_in_progress = reinterpret_cast<UCHAR*>(ki_nmi_callback_list_head);

            bool found_progress = false;
            for (int i = 0; i < 0x200; i++) {
                if (nmi_in_progress[i] == 0x48 &&
                    nmi_in_progress[i + 1] == 0x8D &&
                    nmi_in_progress[i + 2] == 0x0D) {

                    int32_t offset = *reinterpret_cast<int32_t*>(&nmi_in_progress[i + 3]);
                    nmi_in_progress = reinterpret_cast<UCHAR*>(&nmi_in_progress[i + 7] + offset);
                    found_progress = true;
                    break;
                }
            }

            if (!found_progress)
                return STATUS_UNSUCCESSFUL;

            KIRQL old_irql = kf_raise_irql_ptr(DISPATCH_LEVEL);
            ULONG cores = ke_query_active_processor_count_ptr(nullptr);

            for (ULONG i = 0; i < cores; ++i) {
                KAFFINITY_EX affinity = { 0 };
                affinity.count = 1;
                affinity.size = sizeof(KAFFINITY_EX);

                ke_interlock_set_processor_affinity_ex_ptr(&affinity, i);
                _interlockedbittestandset64(reinterpret_cast<LONG64*>(nmi_in_progress), i);
            }

            ke_lower_irql_ptr(old_irql);
            return STATUS_SUCCESS;
        }

        NTSTATUS restore_nmi_execution() {
            SPOOF_FUNC;

            if (!ki_nmi_callback_list_head || !kf_raise_irql_ptr || !ke_lower_irql_ptr)
                return STATUS_UNSUCCESSFUL;

            UCHAR* nmi_in_progress = reinterpret_cast<UCHAR*>(ki_nmi_callback_list_head);

            for (int i = 0; i < 0x200; i++) {
                if (nmi_in_progress[i] == 0x48) {
                    nmi_in_progress = &nmi_in_progress[i + 3];
                    break;
                }
            }

            KIRQL old_irql = kf_raise_irql_ptr(DISPATCH_LEVEL);
            ULONG cores = ke_query_active_processor_count_ptr(nullptr);

            for (ULONG i = 0; i < cores; ++i) {
                _interlockedbittestandreset64(reinterpret_cast<LONG64*>(nmi_in_progress), i);
            }

            ke_lower_irql_ptr(old_irql);
            return STATUS_SUCCESS;
        }
    }
}