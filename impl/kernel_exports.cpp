#include "../../impl/kernel_exports.h"
#include "../../impl/crt.h"
#include <ntimage.h>

namespace kernel {
    NTSTATUS create_driver_object(_In_ NTSTATUS(__fastcall* driver_entry)(_In_ PDRIVER_OBJECT, _In_ PUNICODE_STRING)) {
        SPOOF_FUNC;

        auto timestamp = fn::ke_query_unbiased_interrupt_time();
        std::uint16_t name_buffer[100];
        auto pos = 0;

        constexpr std::uint16_t prefix[] = { '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 0 };
        for (auto p = prefix; *p != 0; ++p)
            name_buffer[pos++] = *p;

        for (auto i = 0; i < 8; ++i) {
            auto digit = (timestamp >> (28 - i * 4)) & 0xF;
            name_buffer[pos++] = digit < 10 ? (L'0' + digit) : (L'A' + digit - 10);
        }
        name_buffer[pos] = 0;

        UNICODE_STRING driver_name;
        RtlInitUnicodeString(&driver_name, reinterpret_cast<PCWSTR>(name_buffer));

        if (!driver_name.Length)
            return STATUS_UNSUCCESSFUL;

        OBJECT_ATTRIBUTES obj_attrs;
        InitializeObjectAttributes(
            &obj_attrs,
            &driver_name,
            OBJ_PERMANENT | OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            nullptr,
            nullptr
        );

        auto obj_size = sizeof(DRIVER_OBJECT) + sizeof(void*) * 10;

        if (!fn::io_driver_object_type)
            return STATUS_UNSUCCESSFUL;

        void* driver_obj_ptr = nullptr;

        auto status = fn::ob_create_object(
            0,
            *fn::io_driver_object_type,
            &obj_attrs,
            0,
            nullptr,
            obj_size,
            0,
            0,
            &driver_obj_ptr
        );

        if (!NT_SUCCESS(status) || !driver_obj_ptr)
            return status;

        auto driver_obj = static_cast<PDRIVER_OBJECT>(driver_obj_ptr);

        volatile auto ptr = reinterpret_cast<std::uint8_t*>(driver_obj);
        for (auto i = 0ull; i < obj_size; ++i)
            ptr[i] = 0;

        driver_obj->Type = 4;
        driver_obj->Size = sizeof(DRIVER_OBJECT);
        driver_obj->Flags = 2;
        driver_obj->DriverExtension = reinterpret_cast<PDRIVER_EXTENSION>(
            reinterpret_cast<std::uint8_t*>(driver_obj) + sizeof(DRIVER_OBJECT)
            );

        if (!driver_obj->DriverExtension) {
            fn::ob_make_temporary_object(driver_obj);
            fn::obf_dereference_object(driver_obj);
            return STATUS_UNSUCCESSFUL;
        }

        volatile auto major_function = driver_obj->MajorFunction;
        for (auto i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i)
            major_function[i] = nullptr;

        status = driver_entry(driver_obj, nullptr);

        if (!NT_SUCCESS(status)) {
            fn::ob_make_temporary_object(driver_obj);
            fn::obf_dereference_object(driver_obj);
        }

        return status;
    }

    namespace internal {
        uintptr_t ntos_image_base = 0;
    }

    uintptr_t get_ntos_base_address() {
        SPOOF_FUNC;

        if (internal::ntos_image_base) {
            return internal::ntos_image_base;
        }

        auto idt_base = reinterpret_cast<uintptr_t>(KeGetPcr()->IdtBase);
        auto align_page = *reinterpret_cast<uintptr_t*>(idt_base + 4) >> 0xc << 0xc;

        for (; align_page; align_page -= PAGE_SIZE) {
            for (int index = 0; index < PAGE_SIZE - 0x7; index++) {
                auto current_address = static_cast<intptr_t>(align_page) + index;

                if (*reinterpret_cast<uint8_t*>(current_address) == 0x48 &&
                    *reinterpret_cast<uint8_t*>(current_address + 1) == 0x8D &&
                    *reinterpret_cast<uint8_t*>(current_address + 2) == 0x1D &&
                    *reinterpret_cast<uint8_t*>(current_address + 6) == 0xFF) {

                    auto ntos_base = resolve_address(current_address, 3, 7);
                    if (!((UINT64)ntos_base & 0xfff)) {
                        internal::ntos_image_base = ntos_base;
                        return ntos_base;
                    }
                }
            }
        }
        return 0;
    }

    uintptr_t resolve_address(uintptr_t instruction, ULONG offset_offset, ULONG instruction_size) {
        SPOOF_FUNC;

        LONG rip_offset = *reinterpret_cast<PLONG>(instruction + offset_offset);
        auto resolved_addr = instruction + instruction_size + rip_offset;
        return resolved_addr;
    }

    int kstrcmp(const char* s1, const char* s2) {
        while (*s1 == *s2++)
            if (*s1++ == 0)
                return 0;
        return (*reinterpret_cast<const unsigned char*>(s1) -
            *reinterpret_cast<const unsigned char*>(--s2));
    }

    uintptr_t get_kernel_export(uintptr_t base, LPCSTR routine_name) {
        if (!base) return 0;

        auto dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        if (dos_header->e_magic != IMAGE_DOS_SIGNATURE)
            return 0;

        auto nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos_header->e_lfanew);
        UINT32 exports_rva = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        if (!exports_rva)
            return 0;

        auto exports = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(base + exports_rva);
        UINT32* name_rva = reinterpret_cast<UINT32*>(base + exports->AddressOfNames);

        for (UINT32 i = 0; i < exports->NumberOfNames; ++i) {
            CHAR* func = reinterpret_cast<CHAR*>(base + name_rva[i]);
            if (kstrcmp(func, routine_name) == 0) {
                UINT32* func_rva = reinterpret_cast<UINT32*>(base + exports->AddressOfFunctions);
                UINT16* ordinal_rva = reinterpret_cast<UINT16*>(base + exports->AddressOfNameOrdinals);
                return base + func_rva[ordinal_rva[i]];
            }
        }
        return 0;
    }
}

extern "C" std::uintptr_t get_nt_base();

namespace fn {
    iof_call_driver_t iof_call_driver = nullptr;
    io_delete_device_t io_delete_device = nullptr;
    io_delete_symbolic_link_t io_delete_symbolic_link = nullptr;
    io_create_driver_t io_create_driver = nullptr;
    io_create_symbolic_link_t io_create_symbolic_link = nullptr;
    io_create_device_t io_create_device = nullptr;
    mm_get_physical_memory_ranges_t mm_get_physical_memory_ranges = nullptr;
    mm_copy_virtual_memory_t mm_copy_virtual_memory = nullptr;
    mm_copy_memory_t mm_copy_memory = nullptr;
    mm_map_io_space_ex_t mm_map_io_space_ex = nullptr;
    mm_unmap_io_space_t mm_unmap_io_space = nullptr;
    mm_is_address_valid_t mm_is_address_valid = nullptr;
    ex_allocate_pool2_t ex_allocate_pool2 = nullptr;
    ex_free_pool_with_tag_t ex_free_pool_with_tag = nullptr;
    ex_free_pool_t ex_free_pool = nullptr;
    rtl_compare_unicode_string_t rtl_compare_unicode_string = nullptr;
    ob_dereference_object_defer_delete_t ob_dereference_object_defer_delete = nullptr;
    ob_reference_object_safe_t ob_reference_object_safe = nullptr;
    ke_release_spin_lock_t ke_release_spin_lock = nullptr;
    io_get_device_object_pointer_t io_get_device_object_pointer = nullptr;
    obf_dereference_object_t obf_dereference_object = nullptr;
    ke_query_unbiased_interrupt_time_t ke_query_unbiased_interrupt_time = nullptr;
    ob_create_object_t ob_create_object = nullptr;
    ob_make_temporary_object_t ob_make_temporary_object = nullptr;
    POBJECT_TYPE* io_driver_object_type = nullptr;
    ob_insert_object_t ob_insert_object = nullptr;
    zw_close_t zw_close = nullptr;

    void* resolve_kernel_function(LPWSTR function_name) {
        SPOOF_FUNC;

        struct {
            ULONG_PTR padding1;
            USHORT length;
            USHORT max_length;
            PWSTR buffer;
            ULONG_PTR padding2;
        } custom_stack;

        UNICODE_STRING* unicode_str = reinterpret_cast<UNICODE_STRING*>(
            reinterpret_cast<char*>(&custom_stack) + sizeof(ULONG_PTR)
            );

        custom_stack.padding1 = reinterpret_cast<ULONG_PTR>(function_name);
        custom_stack.padding2 = reinterpret_cast<ULONG_PTR>(unicode_str);

        RtlInitUnicodeString(unicode_str, function_name);

        void* mm_get_addr = MmGetSystemRoutineAddress;
        if (unicode_str->Buffer) {
            return reinterpret_cast<void* (*)(UNICODE_STRING*)>(mm_get_addr)(unicode_str);
        }
        return nullptr;
    }

    void initialize_kernel_functions() {
        SPOOF_FUNC;

        iof_call_driver =
            reinterpret_cast<iof_call_driver_t>(
                resolve_kernel_function(encrypt_string(L"IofCallDriver"))
                );

        io_delete_device =
            reinterpret_cast<io_delete_device_t>(
                resolve_kernel_function(encrypt_string(L"IoDeleteDevice"))
                );

        io_delete_symbolic_link =
            reinterpret_cast<io_delete_symbolic_link_t>(
                resolve_kernel_function(encrypt_string(L"IoDeleteSymbolicLink"))
                );

        io_create_driver =
            reinterpret_cast<io_create_driver_t>(
                resolve_kernel_function(encrypt_string(L"IoCreateDriver"))
                );

        io_create_symbolic_link =
            reinterpret_cast<io_create_symbolic_link_t>(
                resolve_kernel_function(encrypt_string(L"IoCreateSymbolicLink"))
                );

        io_create_device =
            reinterpret_cast<io_create_device_t>(
                resolve_kernel_function(encrypt_string(L"IoCreateDevice"))
                );

        mm_get_physical_memory_ranges =
            reinterpret_cast<mm_get_physical_memory_ranges_t>(
                resolve_kernel_function(encrypt_string(L"MmGetPhysicalMemoryRanges"))
                );

        mm_copy_virtual_memory =
            reinterpret_cast<mm_copy_virtual_memory_t>(
                resolve_kernel_function(encrypt_string(L"MmCopyVirtualMemory"))
                );

        mm_copy_memory =
            reinterpret_cast<mm_copy_memory_t>(
                resolve_kernel_function(encrypt_string(L"MmCopyMemory"))
                );

        mm_map_io_space_ex =
            reinterpret_cast<mm_map_io_space_ex_t>(
                resolve_kernel_function(encrypt_string(L"MmMapIoSpaceEx"))
                );

        mm_unmap_io_space =
            reinterpret_cast<mm_unmap_io_space_t>(
                resolve_kernel_function(encrypt_string(L"MmUnmapIoSpace"))
                );

        mm_is_address_valid =
            reinterpret_cast<mm_is_address_valid_t>(
                resolve_kernel_function(encrypt_string(L"MmIsAddressValid"))
                );

        ex_allocate_pool2 =
            reinterpret_cast<ex_allocate_pool2_t>(
                resolve_kernel_function(encrypt_string(L"ExAllocatePool2"))
                );

        ex_free_pool_with_tag =
            reinterpret_cast<ex_free_pool_with_tag_t>(
                resolve_kernel_function(encrypt_string(L"ExFreePoolWithTag"))
                );

        ex_free_pool =
            reinterpret_cast<ex_free_pool_t>(
                resolve_kernel_function(encrypt_string(L"ExFreePool"))
                );

        rtl_compare_unicode_string =
            reinterpret_cast<rtl_compare_unicode_string_t>(
                resolve_kernel_function(encrypt_string(L"RtlCompareUnicodeString"))
                );

        ob_dereference_object_defer_delete =
            reinterpret_cast<ob_dereference_object_defer_delete_t>(
                resolve_kernel_function(encrypt_string(L"ObDereferenceObjectDeferDelete"))
                );

        ob_reference_object_safe =
            reinterpret_cast<ob_reference_object_safe_t>(
                resolve_kernel_function(encrypt_string(L"ObReferenceObjectSafe"))
                );

        ke_release_spin_lock =
            reinterpret_cast<ke_release_spin_lock_t>(
                resolve_kernel_function(encrypt_string(L"KeReleaseSpinLock"))
                );

        io_get_device_object_pointer =
            reinterpret_cast<io_get_device_object_pointer_t>(
                resolve_kernel_function(encrypt_string(L"IoGetDeviceObjectPointer"))
                );

        obf_dereference_object =
            reinterpret_cast<obf_dereference_object_t>(
                resolve_kernel_function(encrypt_string(L"ObfDereferenceObject"))
                );

        ke_query_unbiased_interrupt_time =
            reinterpret_cast<ke_query_unbiased_interrupt_time_t>(
                resolve_kernel_function(encrypt_string(L"KeQueryUnbiasedInterruptTime"))
                );

        ob_create_object =
            reinterpret_cast<ob_create_object_t>(
                resolve_kernel_function(encrypt_string(L"ObCreateObject"))
                );

        ob_make_temporary_object =
            reinterpret_cast<ob_make_temporary_object_t>(
                resolve_kernel_function(encrypt_string(L"ObMakeTemporaryObject"))
                );
        zw_close =
            reinterpret_cast<zw_close_t>(
                resolve_kernel_function(encrypt_string(L"ZwClose"))
                );
        if (!kernel::internal::ntos_image_base) {
            kernel::internal::ntos_image_base = kernel::get_ntos_base_address();
        }

        if (kernel::internal::ntos_image_base) {
            io_driver_object_type = reinterpret_cast<POBJECT_TYPE*>(
                kernel::get_kernel_export(kernel::internal::ntos_image_base, "IoDriverObjectType")
                );
        }
    }

}