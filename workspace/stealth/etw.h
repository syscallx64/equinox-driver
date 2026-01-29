#pragma once
#include <ntifs.h>

namespace stealth {
    namespace etw {
        NTSTATUS disable_etw_ti_logging();
    }
}