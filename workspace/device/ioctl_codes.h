#pragma once
#include <ntifs.h>

#define IOCTL_PML4 CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9A1B3D5F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_MEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x6C8D0E2A, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_BASE_ADDRESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x3F4C7A9B, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_READ_VIRTUAL CTL_CODE(FILE_DEVICE_UNKNOWN, 0x7D4E8C1B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MOVE_MOUSE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x2E9F4D7C, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define CODE_SECURITY 0x8B7E5F1C

typedef struct _base_address_request {
    INT32 security;
    INT32 process_id;
    ULONGLONG* address;
} base_address_request, * pbase_address_request;

typedef struct _read_write_request {
    INT32 security;
    INT32 process_id;
    ULONGLONG address;
    ULONGLONG buffer;
    ULONGLONG size;
    BOOLEAN write;
} read_write_request, * pread_write_request;

typedef struct _read_write_virtual_request {
    INT32 security;
    INT32 process_id;
    ULONGLONG address;
    ULONGLONG buffer;
    ULONGLONG size;
    BOOLEAN write;
} read_write_virtual_request, * pread_write_virtual_request;

typedef struct _dtb_request {
    INT32 process_id;
} dtb_request, * pdtb_request;

typedef struct _mouse_movement_request {
    long x;
    long y;
    unsigned short button_flags;
} mouse_movement_request, * pmouse_movement_request;