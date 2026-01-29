#pragma once
#include <ntifs.h>

#define PAGE_OFFSET_SIZE 12
#define PMASK (~0xfull << 8) & 0xfffffffffull

typedef union _virt_addr_t {
    void* value;
    struct {
        uintptr_t offset : 12;
        uintptr_t pt_index : 9;
        uintptr_t pd_index : 9;
        uintptr_t pdpt_index : 9;
        uintptr_t pml4_index : 9;
        uintptr_t reserved : 16;
    };
} virt_addr_t, * pvirt_addr_t;

typedef struct _MI_ACTIVE_PFN {
    union {
        struct {
            struct {
                unsigned __int64 tradable : 1;
                unsigned __int64 non_paged_buddy : 43;
            } leaf;
        };
        struct {
            struct {
                unsigned __int64 tradable : 1;
                unsigned __int64 wsle_age : 3;
                unsigned __int64 oldest_wsle_leaf_entries : 10;
                unsigned __int64 oldest_wsle_leaf_age : 3;
                unsigned __int64 non_paged_buddy : 43;
            } page_table;
        };
        unsigned __int64 entire_active_field;
    };
} MI_ACTIVE_PFN, * PMI_ACTIVE_PFN;

typedef struct _MMPTE_HARDWARE {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 dirty1 : 1;
        unsigned __int64 owner : 1;
        unsigned __int64 write_through : 1;
        unsigned __int64 cache_disable : 1;
        unsigned __int64 accessed : 1;
        unsigned __int64 dirty : 1;
        unsigned __int64 large_page : 1;
        unsigned __int64 global : 1;
        unsigned __int64 copy_on_write : 1;
        unsigned __int64 unused : 1;
        unsigned __int64 write : 1;
        unsigned __int64 page_frame_number : 40;
        unsigned __int64 reserved_for_software : 4;
        unsigned __int64 wsle_age : 4;
        unsigned __int64 wsle_protection : 3;
        unsigned __int64 no_execute : 1;
    };
} MMPTE_HARDWARE, * PMMPTE_HARDWARE;

typedef struct _MMPTE_PROTOTYPE {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 demand_fill_proto : 1;
        unsigned __int64 hiber_verify_converted : 1;
        unsigned __int64 read_only : 1;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 combined : 1;
        unsigned __int64 unused1 : 4;
        __int64 proto_address : 48;
    };
} MMPTE_PROTOTYPE, * PMMPTE_PROTOTYPE;

typedef struct _MMPTE_SOFTWARE {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 page_file_reserved : 1;
        unsigned __int64 page_file_allocated : 1;
        unsigned __int64 cold_page : 1;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 transition : 1;
        unsigned __int64 page_file_low : 4;
        unsigned __int64 used_page_table_entries : 10;
        unsigned __int64 shadow_stack : 1;
        unsigned __int64 unused : 5;
        unsigned __int64 page_file_high : 32;
    };
} MMPTE_SOFTWARE, * PMMPTE_SOFTWARE;

typedef struct _MMPTE_TIMESTAMP {
    struct {
        unsigned __int64 must_be_zero : 1;
        unsigned __int64 unused : 3;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 transition : 1;
        unsigned __int64 page_file_low : 4;
        unsigned __int64 reserved : 16;
        unsigned __int64 global_time_stamp : 32;
    };
} MMPTE_TIMESTAMP, * PMMPTE_TIMESTAMP;

typedef struct _MMPTE_TRANSITION {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 write : 1;
        unsigned __int64 spare : 1;
        unsigned __int64 io_tracker : 1;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 transition : 1;
        unsigned __int64 page_frame_number : 40;
        unsigned __int64 unused : 12;
    };
} MMPTE_TRANSITION, * PMMPTE_TRANSITION;

typedef struct _MMPTE_SUBSECTION {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 unused0 : 3;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 cold_page : 1;
        unsigned __int64 unused1 : 3;
        unsigned __int64 execute_privilege : 1;
        __int64 subsection_address : 48;
    };
} MMPTE_SUBSECTION, * PMMPTE_SUBSECTION;

typedef struct _MMPTE_LIST {
    struct {
        unsigned __int64 valid : 1;
        unsigned __int64 one_entry : 1;
        unsigned __int64 filler0 : 2;
        unsigned __int64 swizzle_bit : 1;
        unsigned __int64 protection : 5;
        unsigned __int64 prototype : 1;
        unsigned __int64 transition : 1;
        unsigned __int64 filler1 : 16;
        unsigned __int64 next_entry : 36;
    };
} MMPTE_LIST, * PMMPTE_LIST;

typedef struct _MMPTE {
    union {
        union {
            unsigned __int64 Long;
            volatile unsigned __int64 VolatileLong;
            struct _MMPTE_HARDWARE Hard;
            struct _MMPTE_PROTOTYPE Proto;
            struct _MMPTE_SOFTWARE Soft;
            struct _MMPTE_TIMESTAMP TimeStamp;
            struct _MMPTE_TRANSITION Trans;
            struct _MMPTE_SUBSECTION Subsect;
            struct _MMPTE_LIST List;
        } u;
    };
} MMPTE, * PMMPTE;

typedef struct _MIPFNBLINK {
    union {
        struct {
            unsigned __int64 blink : 40;
            unsigned __int64 node_blink_low : 19;
            unsigned __int64 tb_flush_stamp : 3;
            unsigned __int64 page_blink_delete_bit : 1;
            unsigned __int64 page_blink_lock_bit : 1;
        };
        struct {
            unsigned __int64 share_count : 62;
            unsigned __int64 page_share_count_delete_bit : 1;
            unsigned __int64 page_share_count_lock_bit : 1;
        };
        unsigned __int64 entire_field;
        volatile __int64 Lock;
        struct {
            unsigned __int64 lock_not_used : 62;
            unsigned __int64 delete_bit : 1;
            unsigned __int64 lock_bit : 1;
        };
    };
} MIPFNBLINK, * PMIPFNBLINK;

typedef struct _MMPFNENTRY1 {
    struct {
        unsigned char page_location : 3;
        unsigned char write_in_progress : 1;
        unsigned char modified : 1;
        unsigned char read_in_progress : 1;
        unsigned char cache_attribute : 2;
    };
} MMPFNENTRY1, * PMMPFNENTRY1;

typedef struct _MMPFNENTRY3 {
    struct {
        unsigned char priority : 3;
        unsigned char on_protected_standby : 1;
        unsigned char in_page_error : 1;
        unsigned char system_charged_page : 1;
        unsigned char removal_requested : 1;
        unsigned char parity_error : 1;
    };
} MMPFNENTRY3, * PMMPFNENTRY3;

typedef struct _MI_PFN_ULONG5 {
    union {
        unsigned long entire_field;
        struct {
            struct {
                unsigned long node_blink_high : 21;
                unsigned long node_flink_middle : 11;
            } standby_list;
        };
        struct {
            unsigned char modified_list_bucket_index : 4;
        } mapped_page_list;
        struct {
            struct {
                unsigned char anchor_large_page_size : 2;
                unsigned char spare1 : 6;
            };
            unsigned char view_count;
            unsigned short spare2;
        } active;
    };
} MI_PFN_ULONG5, * PMI_PFN_ULONG5;

typedef struct _MMPFN {
    union {
        struct _LIST_ENTRY list_entry;
        struct _RTL_BALANCED_NODE tree_node;
        struct {
            union {
                union {
                    struct _SINGLE_LIST_ENTRY next_slist_pfn;
                    void* next;
                    struct {
                        unsigned __int64 flink : 40;
                        unsigned __int64 node_flink_low : 24;
                    };
                    struct _MI_ACTIVE_PFN active;
                } u1;
            };
            union {
                struct _MMPTE* pte_address;
                unsigned __int64 pte_long;
            };
            struct _MMPTE original_pte;
        };
    };
    struct _MIPFNBLINK u2;
    union {
        union {
            struct {
                unsigned short reference_count;
                struct _MMPFNENTRY1 e1;
                struct _MMPFNENTRY3 e3;
            };
            struct {
                unsigned short reference_count;
            } e2;
            struct {
                unsigned long entire_field;
            } e4;
        } u3;
    };
    struct _MI_PFN_ULONG5 u5;
    union {
        union {
            struct {
                unsigned __int64 pte_frame : 40;
                unsigned __int64 resident_page : 1;
                unsigned __int64 unused1 : 1;
                unsigned __int64 unused2 : 1;
                unsigned __int64 partition : 10;
                unsigned __int64 file_only : 1;
                unsigned __int64 pfn_exists : 1;
                unsigned __int64 node_flink_high : 5;
                unsigned __int64 page_identity : 3;
                unsigned __int64 prototype_pte : 1;
            };
            unsigned __int64 entire_field;
        } u4;
    };
} MMPFN, * PMMPFN;

typedef union _CR0 {
    ULONG_PTR value;
    struct {
        ULONG_PTR protection_enable : 1;
        ULONG_PTR monitor_coprocessor : 1;
        ULONG_PTR emulation : 1;
        ULONG_PTR task_switched : 1;
        ULONG_PTR extension_type : 1;
        ULONG_PTR numeric_error : 1;
        ULONG_PTR reserved1 : 10;
        ULONG_PTR write_protect : 1;
        ULONG_PTR reserved2 : 1;
        ULONG_PTR alignment_mask : 1;
        ULONG_PTR reserved3 : 10;
        ULONG_PTR not_write_through : 1;
        ULONG_PTR cache_disable : 1;
        ULONG_PTR paging : 1;
        ULONG_PTR reserved4 : (sizeof(ULONG_PTR) * 8 - 32);
    };
} CR0;

extern UINT64 g_cached_pml4e[512];