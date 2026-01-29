#include "virtual_memory.h"
#include "../phys/physical_memory.h"
#include "../phys/pte.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/stack_spoof.h"
#include "../../device/driver_defs.h"

extern "C" PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS process);
extern "C" NTSTATUS NTAPI PsLookupProcessByProcessId(HANDLE process_id, PEPROCESS* process);

namespace memory {
    namespace virt {
        NTSTATUS read_write_virtual(pread_write_virtual_request request) {
            SPOOF_FUNC;

            if (request->security != CODE_SECURITY)
                return STATUS_UNSUCCESSFUL;

            if (!request || !request->process_id || !request->address || !request->buffer || !request->size)
                return STATUS_INVALID_PARAMETER;

            PEPROCESS target_process = nullptr;
            PEPROCESS current_process = IoGetCurrentProcess();

            NTSTATUS status = PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->process_id)),
                &target_process
            );

            if (!NT_SUCCESS(status) || !target_process)
                return STATUS_INVALID_PARAMETER;

            SIZE_T bytes_transferred = 0;

            if (request->write) {
                status = fn::mm_copy_virtual_memory(
                    current_process,
                    reinterpret_cast<PVOID>(request->buffer),
                    target_process,
                    reinterpret_cast<PVOID>(request->address),
                    request->size,
                    KernelMode,
                    &bytes_transferred
                );
            }
            else {
                status = fn::mm_copy_virtual_memory(
                    target_process,
                    reinterpret_cast<PVOID>(request->address),
                    current_process,
                    reinterpret_cast<PVOID>(request->buffer),
                    request->size,
                    KernelMode,
                    &bytes_transferred
                );
            }

            fn::obf_dereference_object(target_process);
            return status;
        }

        NTSTATUS read_write_physical_mapped(pread_write_request request) {
            SPOOF_FUNC;

            if (request->security != CODE_SECURITY)
                return STATUS_UNSUCCESSFUL;

            if (!request || !request->process_id || !g_stored_dtb) {
                return STATUS_INVALID_PARAMETER;
            }

            SIZE_T this_offset = 0;
            SIZE_T total_size = request->size;

            INT64 physical_address = page_tables::translate_linear_address(
                g_stored_dtb,
                request->address + this_offset
            );

            if (physical_address <= 0) {
                return STATUS_UNSUCCESSFUL;
            }

            ULONG64 final_size = physical::find_min(
                PAGE_SIZE - (physical_address & 0xFFF),
                total_size
            );

            if (final_size == 0) {
                return STATUS_UNSUCCESSFUL;
            }

            SIZE_T bytes_transferred = 0;

            if (request->write) {
                return physical::write(
                    reinterpret_cast<PVOID>(physical_address),
                    reinterpret_cast<PVOID>(request->buffer + this_offset),
                    final_size,
                    &bytes_transferred
                );
            }
            else {
                PHYSICAL_ADDRESS addr_to_read = { 0 };
                addr_to_read.QuadPart = physical_address;

                PVOID mapped_memory = fn::mm_map_io_space_ex(addr_to_read, final_size, PAGE_READWRITE);
                if (!mapped_memory) {
                    return STATUS_UNSUCCESSFUL;
                }

                SIZE_T bytes_to_copy = min(final_size, PAGE_SIZE);
                physical::custom_memcpy(
                    reinterpret_cast<PVOID>(request->buffer + this_offset),
                    mapped_memory,
                    static_cast<ULONG>(bytes_to_copy)
                );

                bytes_transferred = bytes_to_copy;
                fn::mm_unmap_io_space(mapped_memory, final_size);

                return STATUS_SUCCESS;
            }
        }

        NTSTATUS get_base_address(pbase_address_request request) {
            SPOOF_FUNC;

            if (request->security != CODE_SECURITY)
                return STATUS_UNSUCCESSFUL;
            if (!request->process_id)
                return STATUS_UNSUCCESSFUL;

            PEPROCESS target_process = nullptr;
            NTSTATUS status = PsLookupProcessByProcessId(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(request->process_id)),
                &target_process
            );

            if (!target_process)
                return STATUS_UNSUCCESSFUL;

            ULONGLONG base_address = reinterpret_cast<ULONGLONG>(
                PsGetProcessSectionBaseAddress(target_process)
                );

            if (!base_address)
                return STATUS_UNSUCCESSFUL;

            physical::custom_memcpy(request->address, &base_address, sizeof(base_address));
            fn::obf_dereference_object(target_process);

            return STATUS_SUCCESS;
        }
    }
}