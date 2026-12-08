/*
 * The small subset of UEFI 2.x types this project needs. Built with
 * clang -target x86_64-unknown-windows, so the default calling convention is
 * already the Microsoft x64 ABI that UEFI uses.
 */
#ifndef EFI_MIN_H
#define EFI_MIN_H

typedef unsigned long long UINT64;
typedef unsigned int UINT32;
typedef unsigned short UINT16;
typedef unsigned char UINT8;
typedef UINT64 UINTN;
typedef UINT64 EFI_STATUS;
typedef UINT64 EFI_PHYSICAL_ADDRESS;
typedef void *EFI_HANDLE;
typedef unsigned short CHAR16;
typedef UINT8 BOOLEAN;

#define EFI_SUCCESS 0
#define EFI_ERROR(s) (((long long)(s)) < 0)

typedef struct {
	UINT32 Data1;
	UINT16 Data2;
	UINT16 Data3;
	UINT8 Data4[8];
} EFI_GUID;

typedef struct {
	UINT64 Signature;
	UINT32 Revision;
	UINT32 HeaderSize;
	UINT32 CRC32;
	UINT32 Reserved;
} EFI_TABLE_HEADER;

typedef struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
	void *Reset;
	EFI_STATUS (*OutputString)(struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
} EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;

typedef struct {
	UINT8 Type;
	UINT8 SubType;
	UINT8 Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

typedef enum { AllocateAnyPages, AllocateMaxAddress, AllocateAddress } EFI_ALLOCATE_TYPE;
#define EfiReservedMemoryType 0
#define EfiLoaderData 2
#define EfiACPIReclaimMemory 9
#define EfiACPIMemoryNVS 10

typedef struct {
	EFI_TABLE_HEADER Hdr;
	void *RaiseTPL;
	void *RestoreTPL;
	EFI_STATUS (*AllocatePages)(EFI_ALLOCATE_TYPE Type, UINT32 MemoryType, UINTN Pages,
	                            EFI_PHYSICAL_ADDRESS *Memory);
	void *FreePages;
	void *GetMemoryMap;
	EFI_STATUS (*AllocatePool)(UINT32 PoolType, UINTN Size, void **Buffer);
	void *FreePool;
	void *CreateEvent;
	void *SetTimer;
	void *WaitForEvent;
	void *SignalEvent;
	void *CloseEvent;
	void *CheckEvent;
	void *InstallProtocolInterface;
	void *ReinstallProtocolInterface;
	void *UninstallProtocolInterface;
	EFI_STATUS (*HandleProtocol)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);
	void *Reserved;
	void *RegisterProtocolNotify;
	void *LocateHandle;
	void *LocateDevicePath;
	EFI_STATUS (*InstallConfigurationTable)(EFI_GUID *Guid, void *Table);
	EFI_STATUS (*LoadImage)(BOOLEAN BootPolicy, EFI_HANDLE ParentImageHandle,
	                        EFI_DEVICE_PATH_PROTOCOL *DevicePath, void *SourceBuffer,
	                        UINTN SourceSize, EFI_HANDLE *ImageHandle);
	EFI_STATUS (*StartImage)(EFI_HANDLE ImageHandle, UINTN *ExitDataSize, CHAR16 **ExitData);
	void *Exit;
	void *UnloadImage;
	void *ExitBootServices;
	void *GetNextMonotonicCount;
	EFI_STATUS (*Stall)(UINTN Microseconds);
	EFI_STATUS (*SetWatchdogTimer)(UINTN Timeout, UINT64 WatchdogCode, UINTN DataSize,
	                               CHAR16 *WatchdogData);
	void *ConnectController;
	void *DisconnectController;
	void *OpenProtocol;
	void *CloseProtocol;
	void *OpenProtocolInformation;
	void *ProtocolsPerHandle;
	void *LocateHandleBuffer;
	EFI_STATUS (*LocateProtocol)(EFI_GUID *Protocol, void *Registration, void **Interface);
} EFI_BOOT_SERVICES;

typedef enum { EfiResetCold, EfiResetWarm, EfiResetShutdown } EFI_RESET_TYPE;

typedef struct {
	EFI_TABLE_HEADER Hdr;
	void *GetTime;
	void *SetTime;
	void *GetWakeupTime;
	void *SetWakeupTime;
	void *SetVirtualAddressMap;
	void *ConvertPointer;
	void *GetVariable;
	void *GetNextVariableName;
	void *SetVariable;
	void *GetNextHighMonotonicCount;
	void (*ResetSystem)(EFI_RESET_TYPE ResetType, EFI_STATUS ResetStatus, UINTN DataSize,
	                    void *ResetData);
} EFI_RUNTIME_SERVICES;

typedef struct {
	EFI_GUID VendorGuid;
	void *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
	EFI_TABLE_HEADER Hdr;
	CHAR16 *FirmwareVendor;
	UINT32 FirmwareRevision;
	EFI_HANDLE ConsoleInHandle;
	void *ConIn;
	EFI_HANDLE ConsoleOutHandle;
	EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
	EFI_HANDLE StandardErrorHandle;
	EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
	EFI_RUNTIME_SERVICES *RuntimeServices;
	EFI_BOOT_SERVICES *BootServices;
	UINTN NumberOfTableEntries;
	EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

typedef struct {
	UINT32 Revision;
	EFI_HANDLE ParentHandle;
	EFI_SYSTEM_TABLE *SystemTable;
	EFI_HANDLE DeviceHandle;
	EFI_DEVICE_PATH_PROTOCOL *FilePath;
	void *Reserved;
	UINT32 LoadOptionsSize;
	void *LoadOptions;
	void *ImageBase;
	UINT64 ImageSize;
} EFI_LOADED_IMAGE_PROTOCOL;

/* EFI_TCG2_PROTOCOL (TCG EFI Protocol Specification, TPM 2.0) */
#define EFI_TCG2_EVENT_LOG_FORMAT_TCG_2 0x00000002

typedef struct EFI_TCG2_PROTOCOL {
	void *GetCapability;
	EFI_STATUS (*GetEventLog)(struct EFI_TCG2_PROTOCOL *This, UINT32 EventLogFormat,
	                          EFI_PHYSICAL_ADDRESS *EventLogLocation,
	                          EFI_PHYSICAL_ADDRESS *EventLogLastEntry,
	                          BOOLEAN *EventLogTruncated);
	EFI_STATUS (*HashLogExtendEvent)(struct EFI_TCG2_PROTOCOL *This, UINT64 Flags,
	                                 EFI_PHYSICAL_ADDRESS DataToHash, UINT64 DataToHashLen,
	                                 void *EfiTcgEvent);
	EFI_STATUS (*SubmitCommand)(struct EFI_TCG2_PROTOCOL *This, UINT32 InputSize, UINT8 *Input,
	                            UINT32 OutputSize, UINT8 *Output);
	void *GetActivePcrBanks;
	void *SetActivePcrBanks;
	void *GetResultOfSetActivePcrBanks;
} EFI_TCG2_PROTOCOL;

/* EFI_TCG2_EVENT: UINT32 Size, then a packed header
 * { UINT32 HeaderSize; UINT16 HeaderVersion; UINT32 PCRIndex; UINT32 EventType; }
 * and the event data. Built byte by byte in the loader to keep it packed. */
#define EFI_TCG2_EVENT_HEADER_SIZE 14
#define EV_IPL 0x0000000D

#define EFI_TCG2_PROTOCOL_GUID \
	{ 0x607f766c, 0x7455, 0x42be, { 0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f } }
#define EFI_LOADED_IMAGE_PROTOCOL_GUID \
	{ 0x5b1b31a1, 0x9562, 0x11d2, { 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b } }
#define EFI_DEVICE_PATH_PROTOCOL_GUID \
	{ 0x09576e91, 0x6d3f, 0x11d2, { 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b } }

#endif
