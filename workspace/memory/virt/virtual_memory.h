#pragma once
#include <ntifs.h>
#include "../../device/ioctl_codes.h"

namespace memory {
    namespace virt {
        NTSTATUS read_write_virtual(pread_write_virtual_request request);
        NTSTATUS read_write_physical_mapped(pread_write_request request);
        NTSTATUS get_base_address(pbase_address_request request);
    }
}