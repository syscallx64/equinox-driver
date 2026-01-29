#include "mouse.h"
#include "../../impl/kernel_exports.h"
#include "../../impl/stack_spoof.h"
#include "../../impl/string_encryption.h"
#include "../../impl/pattern_scan.h"
#include <ntimage.h>
#include "../device/driver_defs.h"

extern "C" {
    NTSTATUS NTAPI ObReferenceObjectByName(
        PUNICODE_STRING object_name,
        ULONG attributes,
        PACCESS_STATE access_state,
        ACCESS_MASK desired_access,
        POBJECT_TYPE object_type,
        KPROCESSOR_MODE access_mode,
        PVOID parse_context,
        PVOID* object
    );
    extern POBJECT_TYPE* IoDriverObjectType;
}

namespace input {
    namespace mouse {
        MOUSE_OBJECT g_mouse_obj = { 0 };

        typedef struct _IOC_REQUEST {
            PVOID buffer;
            ULONG buffer_length;
            PVOID old_context;
            PIO_COMPLETION_ROUTINE old_routine;
            NTSTATUS status;
            ULONG_PTR information_returned;
        } IOC_REQUEST, * PIOC_REQUEST;

        NTSTATUS mouse_hook_callback(PDEVICE_OBJECT device_object, PIRP irp, PVOID context) {
            SPOOF_FUNC;
            UNREFERENCED_PARAMETER(device_object);

            if (context) {
                IOC_REQUEST request_complete;
                request_complete.information_returned = irp->IoStatus.Information;
                request_complete.status = irp->IoStatus.Status;
                KeSetEvent(static_cast<PKEVENT>(context), IO_NO_INCREMENT, FALSE);
            }

            return STATUS_MORE_PROCESSING_REQUIRED;
        }

        NTSTATUS mouse_call_driver(PDEVICE_OBJECT device_object, PIRP irp) {
            SPOOF_FUNC;

            if (!device_object || !irp)
                return STATUS_UNSUCCESSFUL;

            KEVENT event;
            KeInitializeEvent(&event, NotificationEvent, FALSE);

            IoCopyCurrentIrpStackLocationToNext(irp);
            IoSetCompletionRoutine(irp, mouse_hook_callback, &event, TRUE, TRUE, TRUE);

            NTSTATUS status = fn::iof_call_driver(device_object, irp);
            if (status == STATUS_PENDING)
                KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, nullptr);

            return status;
        }

        uintptr_t get_mouclass_base_address(PDRIVER_OBJECT driver_object) {
            SPOOF_FUNC;

            if (!driver_object || !driver_object->DriverSection)
                return 0;

            PLDR_DATA_TABLE_ENTRY ldr_entry = static_cast<PLDR_DATA_TABLE_ENTRY>(driver_object->DriverSection);
            if (!ldr_entry || !ldr_entry->dll_base)
                return 0;

            return reinterpret_cast<uintptr_t>(ldr_entry->dll_base);
        }

        mouse_class_service_callback_t find_mouse_callback_signature(uintptr_t mouclass_base) {
            SPOOF_FUNC;

            if (!mouclass_base)
                return nullptr;

            auto sig = encrypt_string_key(
                "\x40\x53\x48\x83\xEC\x20\x48\x8B\xD9\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9",
                '5', '3'
            );
            auto mask = encrypt_string_key("xxxxxxxxxxxx????xxx", '5', '3');

            uintptr_t callback_address = pattern::find_pattern_in_section(
                mouclass_base,
                sig.decrypt(),
                mask.decrypt(),
                ".text"
            );

            sig.clear();
            mask.clear();

            if (!callback_address)
                return nullptr;

            return reinterpret_cast<mouse_class_service_callback_t>(callback_address);
        }

        NTSTATUS find_mouse_device() {
            SPOOF_FUNC;

            UNICODE_STRING class_string;
            auto mouse_class_string = encrypt_string_key(L"\\Driver\\MouClass", '5', '3');
            RtlInitUnicodeString(&class_string, mouse_class_string.decrypt());

            PDRIVER_OBJECT class_driver_object = nullptr;

            uintptr_t ntos_base = kernel::get_ntos_base_address();

            auto ob_ref_str = encrypt_string_key("ObReferenceObjectByName", '5', '3');
            auto io_drv_str = encrypt_string_key("IoDriverObjectType", '5', '3');

            auto ob_reference_object_by_name_func = reinterpret_cast<decltype(&ObReferenceObjectByName)>(
                kernel::get_kernel_export(ntos_base, ob_ref_str.decrypt())
                );
            auto io_driver_object_type_ptr = reinterpret_cast<POBJECT_TYPE*>(
                kernel::get_kernel_export(ntos_base, io_drv_str.decrypt())
                );

            mouse_class_string.clear();
            ob_ref_str.clear();
            io_drv_str.clear();

            if (!ob_reference_object_by_name_func || !io_driver_object_type_ptr) {
                return STATUS_NOT_FOUND;
            }

            NTSTATUS status = ob_reference_object_by_name_func(
                &class_string,
                OBJ_CASE_INSENSITIVE,
                nullptr,
                0,
                *io_driver_object_type_ptr,
                KernelMode,
                nullptr,
                reinterpret_cast<PVOID*>(&class_driver_object)
            );

            if (!NT_SUCCESS(status))
                return status;

            if (!class_driver_object) {
                return STATUS_NOT_FOUND;
            }

            uintptr_t mouclass_base = get_mouclass_base_address(class_driver_object);
            if (!mouclass_base) {
                fn::obf_dereference_object(class_driver_object);
                return STATUS_NOT_FOUND;
            }

            mouse_class_service_callback_t callback = find_mouse_callback_signature(mouclass_base);
            if (!callback) {
                fn::obf_dereference_object(class_driver_object);
                return STATUS_NOT_FOUND;
            }

            PDEVICE_OBJECT mouse_device = class_driver_object->DeviceObject;
            if (!mouse_device) {
                fn::obf_dereference_object(class_driver_object);
                return STATUS_NOT_FOUND;
            }

            g_mouse_obj.service_callback = callback;
            g_mouse_obj.mouse_device = mouse_device;

            fn::obf_dereference_object(class_driver_object);
            return STATUS_SUCCESS;
        }

        NTSTATUS perform_mouse_move(pmouse_movement_request mouse_data) {
            SPOOF_FUNC;

            if (!g_mouse_obj.mouse_device || !g_mouse_obj.service_callback) {
                NTSTATUS status = find_mouse_device();
                if (!NT_SUCCESS(status))
                    return status;
            }

            if (!mouse_data)
                return STATUS_INVALID_PARAMETER;

            MOUSE_INPUT_DATA input_data = { 0 };
            input_data.LastX = mouse_data->x;
            input_data.LastY = mouse_data->y;
            input_data.ButtonFlags = mouse_data->button_flags;

            ULONG input_consumed = 0;

            __try {
                g_mouse_obj.service_callback(
                    g_mouse_obj.mouse_device,
                    &input_data,
                    (&input_data) + 1,
                    &input_consumed
                );
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                return GetExceptionCode();
            }

            return STATUS_SUCCESS;
        }
    }
}