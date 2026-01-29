#include "../device/ioctl_codes.h"
#include "../../impl/stack_spoof.h"
#include "../../impl/kernel_exports.h"

namespace handlers {
    NTSTATUS request_not_supported(PDEVICE_OBJECT device_object, PIRP irp_request) {
        SPOOF_FUNC;

        UNREFERENCED_PARAMETER(device_object);
        irp_request->IoStatus.Status = STATUS_NOT_SUPPORTED;
        IoCompleteRequest(irp_request, IO_NO_INCREMENT);
        return irp_request->IoStatus.Status;
    }

    NTSTATUS request_dispatch(PDEVICE_OBJECT device_object, PIRP irp_request) {
        SPOOF_FUNC;

        UNREFERENCED_PARAMETER(device_object);
        PIO_STACK_LOCATION stack_location = IoGetCurrentIrpStackLocation(irp_request);

        switch (stack_location->MajorFunction) {
        case IRP_MJ_CREATE:
            break;
        case IRP_MJ_CLOSE:
            break;
        default:
            break;
        }

        IoCompleteRequest(irp_request, IO_NO_INCREMENT);
        return irp_request->IoStatus.Status;
    }

    NTSTATUS iop_invalid_device_request(PDEVICE_OBJECT device_object, PIRP irp) {
        SPOOF_FUNC;

        UNREFERENCED_PARAMETER(device_object);
        irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        irp->IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}