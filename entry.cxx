#include "impl/kernel_exports.h"
#include "impl/stack_spoof.h"
#include "impl/string_encryption.h"

#include "workspace/device/driver_defs.h"
#include "workspace/device/ioctl_codes.h"

#include "workspace/stealth/hide.h"
#include "workspace/stealth/nmi/nmi.h"
#include "workspace/stealth/traces/cleaner.h"
#include "workspace/stealth/etw.h"

#include "workspace/input/mouse.h"

#include "workspace/memory/phys/structures.h"

namespace device_control {
    NTSTATUS io_controller(PDEVICE_OBJECT device_obj, PIRP irp);
}

namespace handlers {
    NTSTATUS request_not_supported(PDEVICE_OBJECT device_object, PIRP irp_request);
    NTSTATUS request_dispatch(PDEVICE_OBJECT device_object, PIRP irp_request);
    NTSTATUS iop_invalid_device_request(PDEVICE_OBJECT device_object, PIRP irp);
}

UNICODE_STRING g_device_name;
UNICODE_STRING g_dos_device_name;
PLDR_DATA_TABLE_ENTRY g_kernel_module = nullptr;
ULONGLONG g_stored_dtb = 0;
UINT64 g_cached_pml4e[512];

void driver_unload(PDRIVER_OBJECT driver_obj) {
    SPOOF_FUNC;

   // stealth::nmi::restore_nmi_execution();

    if (driver_obj->DeviceObject) {
        fn::io_delete_device(driver_obj->DeviceObject);
    }
}

NTSTATUS driver_initialization(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path) {
    SPOOF_FUNC;
    UNREFERENCED_PARAMETER(registry_path);

    if (!kernel::internal::ntos_image_base) {
        kernel::internal::ntos_image_base = kernel::get_ntos_base_address();
    }

     //in testing, features are unstable and use up memory, especially nmi callback 
    // stealth::etw::disable_etw_ti_logging();
     stealth::nmi::prevent_nmi_execution();

    NTSTATUS status = { };
    PDEVICE_OBJECT device_obj = { };

    RtlInitUnicodeString(&g_device_name, encrypt_string(L"\\Device\\AudioFilter9a31flc"));
    RtlInitUnicodeString(&g_dos_device_name, encrypt_string(L"\\DosDevices\\AudioFilter9a31flc"));

    status = fn::io_create_device(
        driver_obj,
        0,
        &g_device_name,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &device_obj
    );

    if (!NT_SUCCESS(status))
        return status;

    input::mouse::find_mouse_device();

    stealth::driver_hiding::hide_driver(driver_obj);
	stealth::trace::clear_unloaded_drivers();
	//stealth::trace::clear_piddb_cache(encrypt_string(L"AudioFilter9a31flc").decrypt());

    status = fn::io_create_symbolic_link(&g_dos_device_name, &g_device_name);
    if (!NT_SUCCESS(status))
        return status;

    for (int i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        driver_obj->MajorFunction[i] = handlers::request_not_supported;

    device_obj->Flags |= DO_BUFFERED_IO;
    driver_obj->MajorFunction[IRP_MJ_CREATE] = handlers::request_dispatch;
    driver_obj->MajorFunction[IRP_MJ_CLOSE] = handlers::request_dispatch;
    driver_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = device_control::io_controller;
    driver_obj->DriverUnload = driver_unload;
    driver_obj->DriverSection = nullptr;
    device_obj->Flags &= ~DO_DEVICE_INITIALIZING;

    return status;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path) {
    SPOOF_FUNC;

    fn::initialize_kernel_functions();

    UNREFERENCED_PARAMETER(registry_path);
    UNREFERENCED_PARAMETER(driver_object);

    return kernel::create_driver_object(&driver_initialization);
}