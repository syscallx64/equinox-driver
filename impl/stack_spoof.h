#pragma once
#include <ntifs.h>
#include <intrin.h>

#define SPOOF_FUNC stack_spoofer spoof(_AddressOfReturnAddress());

class stack_spoofer {
public:
    uintptr_t temp = 0;
    const uintptr_t xor_key = 0xff00ff00ff00ff00;
    void* ret_addr_in_stack = nullptr;

    stack_spoofer(void* addr) : ret_addr_in_stack(addr) {
        temp = *static_cast<uintptr_t*>(ret_addr_in_stack);
        temp ^= xor_key;
        *static_cast<uintptr_t*>(ret_addr_in_stack) = 0;
    }

    ~stack_spoofer() {
        temp ^= xor_key;
        *static_cast<uintptr_t*>(ret_addr_in_stack) = temp;
    }
};