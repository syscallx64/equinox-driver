#pragma once
#include <ntifs.h>
#include <ntddmou.h>
#include "../device/ioctl_codes.h"

namespace input {
    namespace mouse {
        typedef VOID(*mouse_class_service_callback_t)(
            PDEVICE_OBJECT device_object,
            PMOUSE_INPUT_DATA input_data_start,
            PMOUSE_INPUT_DATA input_data_end,
            PULONG input_data_consumed
            );

        typedef struct _MOUSE_OBJECT {
            PDEVICE_OBJECT mouse_device;
            mouse_class_service_callback_t service_callback;
        } MOUSE_OBJECT, * PMOUSE_OBJECT;

        extern MOUSE_OBJECT g_mouse_obj;

        NTSTATUS find_mouse_device();
        NTSTATUS perform_mouse_move(pmouse_movement_request request);
        NTSTATUS mouse_hook_callback(PDEVICE_OBJECT device_object, PIRP irp, PVOID context);
        NTSTATUS mouse_call_driver(PDEVICE_OBJECT device_object, PIRP irp);
    }
}