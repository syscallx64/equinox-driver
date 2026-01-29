#pragma once

namespace crt {
    template <typename T>
    __forceinline int strlen(T str) {
        if (!str) {
            return 0;
        }
        T buffer = str;
        while (*buffer) {
            *buffer++;
        }
        return static_cast<int>(buffer - str);
    }

    inline bool strcmp(const char* src, const char* dst) {
        if (!src || !dst) {
            return true;
        }
        const auto src_sz = strlen(src);
        const auto dst_sz = strlen(dst);
        if (src_sz != dst_sz) {
            return true;
        }
        for (int i = 0; i < src_sz; i++) {
            if (src[i] != dst[i]) {
                return true;
            }
        }
        return false;
    }

    inline int kmemcmp(const void* s1, const void* s2, size_t n) {
        const unsigned char* p1 = static_cast<const unsigned char*>(s1);
        const unsigned char* end1 = p1 + n;
        const unsigned char* p2 = static_cast<const unsigned char*>(s2);
        int d = 0;

        for (;;) {
            if (d || p1 >= end1) break;
            d = static_cast<int>(*p1++) - static_cast<int>(*p2++);

            if (d || p1 >= end1) break;
            d = static_cast<int>(*p1++) - static_cast<int>(*p2++);

            if (d || p1 >= end1) break;
            d = static_cast<int>(*p1++) - static_cast<int>(*p2++);

            if (d || p1 >= end1) break;
            d = static_cast<int>(*p1++) - static_cast<int>(*p2++);
        }
        return d;
    }

    inline void* kmemcpy(void* dest, const void* src, size_t len) {
        char* d = static_cast<char*>(dest);
        const char* s = static_cast<const char*>(src);
        while (len--)
            *d++ = *s++;
        return dest;
    }

    inline void* kmemset(void* dest, int c, size_t count) {
        char* d = static_cast<char*>(dest);
        while (count--)
            *d++ = static_cast<char>(c);
        return dest;
    }
}