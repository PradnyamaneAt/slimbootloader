/** @file
  Header file for PsdLib instance implementing the PSDS v0.5 layout.

  Copyright (c) 2026, Intel Corporation. All rights reserved.<BR>
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef _PSD_LIB_05_H_
#define _PSD_LIB_05_H_

#include <Uefi/UefiBaseType.h>
#include <IndustryStandard/Acpi.h>

#define EFI_ACPI_PSD_SIGNATURE              SIGNATURE_32('P', 'S', 'D', 'S')  // 'PSDS'
#define PSDS_EFI_ACPI_OEM_ID                "INTEL "  // OEMID 6 bytes long
#define EFI_ACPI_PSD_TABLE_REVISION         0x1
#define EFI_ACPI_PSD_FW_VENDOR_SIZE         16
#define EFI_ACPI_PSD_FW_VENDOR              "INTEL           "   // 16 bytes long
#define EFI_ACPI_PSD_BTG_PQC_INFO_REVISION  0x01

// All-0xFF across the field width means "Not Available"
#define PSD_FIELD_NOT_AVAILABLE_32          0xFFFFFFFF
#define PSD_FIELD_NOT_AVAILABLE_8           0xFF

#define PSDS_EFI_ACPI_OEM_TABLE_ID          SIGNATURE_64('E','D','K','2',' ',' ',' ',' ') // OEM table id 8 bytes long
#define PSDS_EFI_ACPI_OEM_REVISION          0x00000005
#define PSDS_EFI_ACPI_CREATOR_ID            SIGNATURE_32('I','N','T','L')
#define PSDS_EFI_ACPI_CREATOR_REVISION      0x0100000D

#pragma pack(1)

typedef union {
  struct {
    UINT32      Enabled:1;
    UINT32      PRMRR:15;
    UINT32      FlcEnabled:1;
    UINT32      SgxQos:1;
    UINT32      SgxAutoMpRegistration:1;
    UINT32      SgxDebugMode:1;
    UINT32      Reserved:12;
  } Bits;
  UINT32  Sgx32;
} PSD_SGX_CAPS;

typedef union {
  struct {
    UINT32      Enabled:1;
    UINT32      TmeMtEnabled:1;
    UINT32      TmeMtMaxKeys:16;
    UINT32      EncryptionAlgorithm:8;
    UINT32      Reserved:6;
  } Bits;
  UINT32  Tme32;
} PSD_TME_CAPS;

//
//FW Version information
//
typedef struct {
  UINT32 CodeMinor;
  UINT32 CodeMajor;
  UINT32 CodeBuildNo;
  UINT32 CodeHotFix;
} SEC_VERSION_INFO;

//
//PSD Version information
//
typedef struct {
  UINT16 PsdVerMinor;
  UINT16 PsdVerMajor;
} PSD_VERSION_INFO;

//
// PSDT Table which will be populated to OS
//
typedef struct {
  EFI_ACPI_DESCRIPTION_HEADER      Header;                        // Offset 0
  PSD_VERSION_INFO                 PsdVersion;                    // Offset 36
  UINT32                           CsmeSecCapabilities;           // Offset 40, Platform Security FW Capabilities
  UINT32                           SgxCapabilities;               // Offset 44
  SEC_VERSION_INFO                 FwVer;                         // Offset 48
  UINT8                            FwVendor[EFI_ACPI_PSD_FW_VENDOR_SIZE]; // Offset 64
  UINT8                            EomState;                      // Offset 80
  UINT8                            SecureBoot;                    // Offset 81
  UINT8                            MeasuredBoot;                  // Offset 82
  UINT8                            HwrotType;                     // Offset 83
  UINT32                           TmeStatus;                     // Offset 84
  UINT32                           BootGuardPqcCapability;        // Offset 88
  UINT32                           BootGuardSupportedAlgBitmap;   // Offset 92
  UINT8                            BootGuardActiveAlg;            // Offset 96
  UINT8                            BootGuardPqcInfoRevision;      // Offset 97
  UINT8                            FipsEnableMode;                // Offset 98
  UINT8                            Reserved[2];                   // Offset 99
  UINT8                            TxtStatus;                     // Offset 101
} EFI_ACPI_PSD_TABLE;

#pragma pack()

STATIC_ASSERT (OFFSET_OF (EFI_ACPI_PSD_TABLE, TxtStatus) == 101, "PSDS TxtStatus must be at offset 101");
STATIC_ASSERT (sizeof (EFI_ACPI_PSD_TABLE) == 102, "PSDS table size must be 102 bytes");

/**
  Initialize and add an ACPI PSD (Platform Security Discovery) table.

  @param[in]                   Table  Pointer to the ACPI table to be initialized.

  @retval EFI_SUCCESS            The table was initialized successfully.
  @retval EFI_INVALID_PARAMETER  Invalid parameter provided.
**/
EFI_STATUS
EFIAPI
UpdateAcpiPsdTable (
  IN VOID*               Table
  );

#endif //_PSD_LIB_05_H_
