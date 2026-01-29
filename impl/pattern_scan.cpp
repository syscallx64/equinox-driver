#include "pattern_scan.h"
#include "crt.h"
#include "stack_spoof.h"
#include "../workspace/memory/phys/physical_memory.h"
#include <ntimage.h>

namespace pattern {
    uintptr_t find_pattern(uintptr_t image_base, const char* signature, const char* mask) {
        SPOOF_FUNC;

        if (!image_base || !signature || !mask)
            return 0;

        auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(image_base);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
            return 0;

        auto nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(image_base + dos->e_lfanew);
        if (!nt || nt->Signature != IMAGE_NT_SIGNATURE)
            return 0;

        auto size_of_image = nt->OptionalHeader.SizeOfImage;
        auto scan_start = reinterpret_cast<const unsigned char*>(image_base);
        auto scan_end = scan_start + size_of_image;

        const size_t sig_len = crt::strlen(signature);
        const char* m = mask;

        for (auto cur = scan_start; cur + sig_len <= scan_end; ++cur) {
            bool found = true;
            for (size_t i = 0; i < sig_len; ++i) {
                if (m[i] != '?' && cur[i] != static_cast<unsigned char>(signature[i])) {
                    found = false;
                    break;
                }
            }
            if (found)
                return reinterpret_cast<uintptr_t>(cur);
        }

        return 0;
    }

    uintptr_t find_pattern_in_section(uintptr_t image_base, const char* signature, const char* mask, const char* section_name) {
        SPOOF_FUNC;

        if (!image_base || !signature || !mask || !section_name)
            return 0;

        auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(image_base);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
            return 0;

        auto nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(image_base + dos->e_lfanew);
        if (!nt || nt->Signature != IMAGE_NT_SIGNATURE)
            return 0;

        auto sec = IMAGE_FIRST_SECTION(nt);
        for (UINT16 i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            char name[9] = {};
            memory::physical::custom_memcpy(name, sec[i].Name, sizeof(sec[i].Name));

            if (crt::strcmp(name, section_name) == false) {
                auto section_va = image_base + sec[i].VirtualAddress;
                auto section_size = sec[i].Misc.VirtualSize;
                auto scan_start = reinterpret_cast<const unsigned char*>(section_va);
                auto scan_end = scan_start + section_size;

                const size_t sig_len = crt::strlen(signature);
                const char* m = mask;

                for (auto cur = scan_start; cur + sig_len <= scan_end; ++cur) {
                    bool found = true;
                    for (size_t j = 0; j < sig_len; ++j) {
                        if (m[j] != '?' && cur[j] != static_cast<unsigned char>(signature[j])) {
                            found = false;
                            break;
                        }
                    }
                    if (found)
                        return reinterpret_cast<uintptr_t>(cur);
                }
            }
        }

        return find_pattern(image_base, signature, mask);
    }
}