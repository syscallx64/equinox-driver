#pragma once
#include <ntifs.h>
#include <intrin.h>
#include <cstdint>
#include "../../impl/stack_spoof.h"
#include "../../impl/string_encryption.h"

namespace kernel {
    namespace internal {
        extern uintptr_t ntos_image_base;
    }
    uintptr_t get_ntos_base_address();
    uintptr_t resolve_address(uintptr_t instruction, ULONG offset_offset, ULONG instruction_size);
    uintptr_t get_kernel_export(uintptr_t base, LPCSTR routine_name);

    template <uint64_t ExportHash>
    uintptr_t find_kernel_export();

    template <uint64_t ExportHash>
    uintptr_t find_kernel_export_cached();

    NTSTATUS create_driver_object(_In_ NTSTATUS(__fastcall* driver_entry)(_In_ PDRIVER_OBJECT, _In_ PUNICODE_STRING));
}

namespace fn {
    typedef NTSTATUS(*iof_call_driver_t)(PDEVICE_OBJECT device_object, PIRP irp);
    typedef VOID(*io_delete_device_t)(PDEVICE_OBJECT device_object);
    typedef NTSTATUS(*io_delete_symbolic_link_t)(PUNICODE_STRING symbolic_link_name);
    typedef NTSTATUS(*io_create_driver_t)(PUNICODE_STRING driver_name, PDRIVER_INITIALIZE initialization_function);
    typedef NTSTATUS(*io_create_symbolic_link_t)(PUNICODE_STRING symbolic_link_name, PUNICODE_STRING device_name);
    typedef NTSTATUS(*io_create_device_t)(PDRIVER_OBJECT driver_object, ULONG device_extension_size, PUNICODE_STRING device_name, DEVICE_TYPE device_type, ULONG device_characteristics, BOOLEAN exclusive, PDEVICE_OBJECT* device_object);
    typedef PHYSICAL_MEMORY_RANGE* (*mm_get_physical_memory_ranges_t)();
    typedef NTSTATUS(*mm_copy_virtual_memory_t)(PEPROCESS source_process, PVOID source_address, PEPROCESS target_process, PVOID target_address, SIZE_T buffer_size, KPROCESSOR_MODE previous_mode, PSIZE_T return_size);
    typedef NTSTATUS(*mm_copy_memory_t)(PVOID destination, MM_COPY_ADDRESS source, SIZE_T length, ULONG flags, SIZE_T* bytes_written);
    typedef PVOID(*mm_map_io_space_ex_t)(PHYSICAL_ADDRESS physical_address, SIZE_T number_of_bytes, ULONG protect);
    typedef VOID(*mm_unmap_io_space_t)(PVOID base_address, SIZE_T number_of_bytes);
    typedef BOOLEAN(*mm_is_address_valid_t)(PVOID virtual_address);
    typedef PVOID(*ex_allocate_pool2_t)(POOL_FLAGS pool_type, SIZE_T number_of_bytes, ULONG tag);
    typedef VOID(*ex_free_pool_with_tag_t)(PVOID p, ULONG tag);
    typedef VOID(*ex_free_pool_t)(PVOID p);
    typedef LONG(*rtl_compare_unicode_string_t)(PUNICODE_STRING string1, PUNICODE_STRING string2, BOOLEAN case_insensitive);
    typedef VOID(*ob_dereference_object_defer_delete_t)(PVOID object);
    typedef BOOLEAN(*ob_reference_object_safe_t)(PVOID object);
    typedef VOID(*ke_release_spin_lock_t)(PKSPIN_LOCK spin_lock, KIRQL new_irql);
    typedef NTSTATUS(*io_get_device_object_pointer_t)(PUNICODE_STRING object_name, ACCESS_MASK desired_access, PFILE_OBJECT* file_object, PDEVICE_OBJECT* device_object);
    typedef LONG_PTR(*obf_dereference_object_t)(_In_ PVOID object);

    typedef ULONGLONG(*ke_query_unbiased_interrupt_time_t)();
    typedef NTSTATUS(*ob_create_object_t)(ULONG create_info, POBJECT_TYPE object_type, POBJECT_ATTRIBUTES object_attributes, KPROCESSOR_MODE owner_mode, PVOID parse_context, ULONG object_size, ULONG page_pool_charge, ULONG non_paged_pool_charge, PVOID* object);
    typedef VOID(*ob_make_temporary_object_t)(PVOID object);
    typedef NTSTATUS(*ob_insert_object_t)(PVOID, PACCESS_STATE, ACCESS_MASK, ULONG, PVOID*, PHANDLE);
    typedef NTSTATUS(*zw_close_t)(HANDLE);

    extern iof_call_driver_t iof_call_driver;
    extern io_delete_device_t io_delete_device;
    extern io_delete_symbolic_link_t io_delete_symbolic_link;
    extern io_create_driver_t io_create_driver;
    extern io_create_symbolic_link_t io_create_symbolic_link;
    extern io_create_device_t io_create_device;
    extern mm_get_physical_memory_ranges_t mm_get_physical_memory_ranges;
    extern mm_copy_virtual_memory_t mm_copy_virtual_memory;
    extern mm_copy_memory_t mm_copy_memory;
    extern mm_map_io_space_ex_t mm_map_io_space_ex;
    extern mm_unmap_io_space_t mm_unmap_io_space;
    extern mm_is_address_valid_t mm_is_address_valid;
    extern ex_allocate_pool2_t ex_allocate_pool2;
    extern ex_free_pool_with_tag_t ex_free_pool_with_tag;
    extern ex_free_pool_t ex_free_pool;
    extern rtl_compare_unicode_string_t rtl_compare_unicode_string;
    extern ob_dereference_object_defer_delete_t ob_dereference_object_defer_delete;
    extern ob_reference_object_safe_t ob_reference_object_safe;
    extern ke_release_spin_lock_t ke_release_spin_lock;
    extern io_get_device_object_pointer_t io_get_device_object_pointer;
    extern obf_dereference_object_t obf_dereference_object;

    extern ke_query_unbiased_interrupt_time_t ke_query_unbiased_interrupt_time;
    extern ob_create_object_t ob_create_object;
    extern ob_make_temporary_object_t ob_make_temporary_object;
    extern POBJECT_TYPE* io_driver_object_type;
    extern ob_insert_object_t ob_insert_object;
    extern zw_close_t zw_close;

    void initialize_kernel_functions();
    void* resolve_kernel_function(LPWSTR function_name);
}