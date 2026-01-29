#pragma once
#include <ntifs.h>

namespace stealth {
    namespace driver_hiding {
        void hide_driver(PDRIVER_OBJECT driver_object);
        void zero_pe_headers(PVOID image_base);
    }
}