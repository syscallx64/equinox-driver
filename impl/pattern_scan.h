#pragma once
#include <ntifs.h>

namespace pattern {
    uintptr_t find_pattern(uintptr_t image_base, const char* signature, const char* mask);
    uintptr_t find_pattern_in_section(uintptr_t image_base, const char* signature, const char* mask, const char* section_name = ".text");
}