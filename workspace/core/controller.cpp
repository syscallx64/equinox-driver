#include "../device/ioctl_codes.h"
#include "../memory/virt/virtual_memory.h"
#include "../memory/phys/pte.h"
#include "../input/mouse.h"
#include "../../impl/stack_spoof.h"

namespace device_control {
    NTSTATUS io_controller(PDEVICE_OBJECT device_obj, PIRP irp) {
        SPOOF_FUNC;

        UNREFERENCED_PARAMETER(device_obj);
        NTSTATUS status = { };
        ULONG bytes = { };
        PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
        ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
        ULONG size = stack->Parameters.DeviceIoControl.InputBufferLength;

        if (code == IOCTL_READ_MEMORY) {
            if (size == sizeof(read_write_request)) {
                pread_write_request req = static_cast<pread_write_request>(irp->AssociatedIrp.SystemBuffer);
                status = memory::virt::read_write_physical_mapped(req);
                bytes = sizeof(read_write_request);
            }
            else {
                status = STATUS_INFO_LENGTH_MISMATCH;
                bytes = 0;
            }
        }
        else if (code == IOCTL_PML4) {
            pdtb_request req = static_cast<pdtb_request>(irp->AssociatedIrp.SystemBuffer);
            status = STATUS_SUCCESS;
            memory::page_tables::cache_pml4_entries(
                reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(req->process_id))
            );
            bytes = sizeof(dtb_request);
        }
        else if (code == IOCTL_BASE_ADDRESS) {
            if (size == sizeof(base_address_request)) {
                pbase_address_request req = static_cast<pbase_address_request>(irp->AssociatedIrp.SystemBuffer);
                status = memory::virt::get_base_address(req);
                bytes = sizeof(base_address_request);
            }
            else {
                status = STATUS_INFO_LENGTH_MISMATCH;
                bytes = 0;
            }
        }
        else if (code == IOCTL_READ_VIRTUAL) {
            if (size == sizeof(read_write_virtual_request)) {
                pread_write_virtual_request req = static_cast<pread_write_virtual_request>(irp->AssociatedIrp.SystemBuffer);
                status = memory::virt::read_write_virtual(req);
                bytes = sizeof(read_write_virtual_request);
            }
            else {
                status = STATUS_INFO_LENGTH_MISMATCH;
                bytes = 0;
            }
        }
        else if (code == IOCTL_MOVE_MOUSE) {
            if (size == sizeof(mouse_movement_request)) {
                pmouse_movement_request req = static_cast<pmouse_movement_request>(irp->AssociatedIrp.SystemBuffer);
                status = input::mouse::perform_mouse_move(req);
                bytes = sizeof(mouse_movement_request);
            }
            else {
                status = STATUS_INFO_LENGTH_MISMATCH;
                bytes = 0;
            }
        }

        irp->IoStatus.Status = status;
        irp->IoStatus.Information = bytes;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return status;
    }
}