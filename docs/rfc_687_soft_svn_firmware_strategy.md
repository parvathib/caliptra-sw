# Caliptra Soft SVN: ROM, FMC, and Runtime Proposal

**Reference:** [chipsalliance/Caliptra#687](https://github.com/chipsalliance/Caliptra/issues/687)

## 1. Problem and Objective

Long-running cloud fleets need to apply firmware security updates and prevent rollback to vulnerable versions without interrupting host workloads.

1. **Hitlessly updating Caliptra Runtime to a higher-SVN image does not raise the fuse floor.** Older Runtime images that meet `fw_fuse_svn` can still pass Caliptra ROM's SVN check.
2. **A higher fuse floor requires a cold boot to take effect.** When operators decide to block firmware below a chosen SVN, this makes the new policy difficult to roll out across a running fleet.

**Objectives**

1. Enforce a higher SVN floor during hitless operation, without waiting for a cold boot.
2. Allow the SVN floor enforced by Caliptra ROM's anti-rollback (ARB) check to be raised independently of firmware updates. Fallback remains limited to versions that meet the active floor.
3. Make the current firmware SVN, the minimum SVN executed since cold boot, and the fuse and soft rollback floors available to attestation verifiers as signed claims in the Runtime Alias certificate (`RT_Alias`).

## 2. Proposed Model and SVN Definitions

Introduce `fw_soft_svn`, a ROM-enforced anti-rollback floor that can only increase within the current power cycle.

1. **At cold boot:** ROM sets `fw_soft_svn = fw_fuse_svn`, using the fuse value loaded for that boot. The two floors start at the same value.
2. **During hitless operation:** The fuse floor stays unchanged. `fw_soft_svn` can be raised above `fw_fuse_svn`, allowing Caliptra ROM's ARB check to enforce that floor without a cold boot.

These rules maintain `fw_soft_svn >= fw_fuse_svn` throughout the power cycle. Soft-floor enforcement follows the existing fuse-floor ARB policy: ROM bypasses the floor comparison in the Unprovisioned lifecycle or when the anti-rollback disable flag is set. Otherwise, ROM checks:

`image.fw_svn >= fw_soft_svn`

The existing maximum supported SVN check remains enforced.

A separate floor-increase mailbox command carries the requested floor, referred to below as `requested_svn`. No separate pending-floor register is needed. Runtime may perform preliminary checks, then hands the pending transaction to ROM through the existing Update Reset mechanism. ROM independently validates the request and is the only stage that commits and locks `fw_soft_svn`.

| Value | Status and ownership | Storage | Meaning |
| :--- | :--- | :--- | :--- |
| **`fw_fuse_svn`** | Existing, hardware fuses | Physical OTP; loaded into Core's `fuse_runtime_svn` registers at cold boot. | Permanent baseline anti-rollback floor across power cycles. |
| **`fw_svn`** | Existing, ROM-locked | Data Vault in DCCM, write-protected by ROM using PMP. | SVN of the currently running, verified firmware image. |
| **`fw_min_svn`** | Existing, ROM-locked | Data Vault in DCCM, write-protected by ROM using PMP. | Lowest `fw_svn` executed since cold boot (`min(old_fw_min_svn, image.fw_svn)`). |
| **`fw_soft_svn`** | New (Proposed), ROM-locked | Data Vault in DCCM (`WarmResetEntries`), write-protected by ROM using PMP. | Active anti-rollback floor for the current power cycle. |

Existing `fw_min_svn` tracking and firmware key-ladder behavior are retained.

## 3. ROM Flow Across Resets

FMC Alias records cold-boot fuse-policy evidence and is retained across warm and Update Resets. The floor-increase command also enters ROM through Update Reset without loading an image; see [Section 4](#4-soft-svn-floor-increase).

### Cold boot

1. ROM reads `fw_fuse_svn` from the fuse registers loaded for this cold boot.
2. ROM initializes `fw_soft_svn = fw_fuse_svn`.
3. ROM authenticates the boot image. When ARB enforcement is enabled, it checks `image.fw_svn >= fw_soft_svn`.
4. ROM completes the existing image-load flow, recording `fw_svn = image.fw_svn` and initializing `fw_min_svn = fw_svn`.
5. ROM generates FMC Alias, including `fw_fuse_svn` in its owner-fuse TCB evidence.
6. ROM applies PMP protection before launching FMC.

A cold reset discards the previous soft floor; the fuse floor remains the permanent baseline.

### Firmware update (Update Reset)

1. ROM enters the firmware-load path after Caliptra Update Reset and takes over the pending `FIRMWARE_LOAD` mailbox transaction.
2. ROM reads the request and authenticates the incoming image. When ARB enforcement is enabled, it checks `image.fw_svn >= fw_soft_svn`.
3. ROM records `fw_svn = image.fw_svn` and `fw_min_svn = min(previous_fw_min_svn, image.fw_svn)` through the existing update flow.
4. After successful image verification and load, ROM completes the mailbox transaction.
5. ROM leaves `fw_soft_svn` unchanged and re-applies PMP protection to prevent Runtime from modifying it. ROM then launches the existing FMC.

**Note (optional future extension):** `FIRMWARE_LOAD` could be extended to combine a firmware update with a soft-floor increase. This is not supported today, and the combined request format would need to be defined. ROM would authenticate the incoming image and check `fw_soft_svn <= requested_svn <= image.fw_svn`. It would commit the new floor only after successful image verification and load, then re-apply PMP protection before launching FMC. An invalid request would reject the update without changing the floor or launching the new image.

### Warm reset

1. ROM leaves `fw_svn`, `fw_min_svn`, and `fw_soft_svn` unchanged.
2. ROM re-applies PMP protection before launching the existing FMC.

## 4. Soft SVN Floor Increase

This uses the same mailbox handoff as the existing `FIRMWARE_LOAD` Update Reset flow, but without loading an image.

1. A caller submits a new PL0-only floor-increase mailbox command (e.g., `INCREASE_FW_SOFT_SVN`) carrying `requested_svn` to Caliptra Runtime.
2. Runtime rejects non-PL0 callers and may pre-check the request without consuming it. Requests passed to ROM remain intact and pending.
3. Runtime triggers the existing Caliptra Update Reset. The mailbox command and payload are retained for ROM.
4. ROM selects the floor-only path from the mailbox command ID, without a separate retained reset-reason field. It reads `requested_svn` and independently checks `fw_soft_svn <= requested_svn <= fw_svn`, using the currently loaded, verified firmware SVN as the upper bound.
5. If the request is invalid, ROM leaves `fw_soft_svn` unchanged and reports a nonfatal error before completing the mailbox transaction with `CMD_FAILURE`, following the existing `FIRMWARE_LOAD` error-reporting pattern.
6. If the request is valid, ROM commits `fw_soft_svn = requested_svn` and completes the mailbox transaction successfully.
7. For either outcome, ROM records Update Reset completion and re-applies PMP protection to prevent Runtime from modifying `fw_soft_svn`. ROM then launches the existing FMC, which launches the existing Runtime from its entry point. The previous Runtime execution context is not resumed.

ROM preserves the current manifest, `fw_svn`, `fw_min_svn`, `rt_tci`, `rt_entry_point`, and Runtime bytes. FMC and Runtime processing follows [Section 5](#5-fmc-and-runtime-flow-across-resets).

## 5. FMC and Runtime Flow Across Resets

FMC and Runtime reuse their existing reset-entry paths. FMC regenerates the Runtime Alias certificate (`RT_Alias`) during the existing cold, warm, and Update Reset flows. The `TcbInfo` entry for RT TCI already reports `fw_svn` in `TcbInfo.svn`. This proposal adds `FwSvnInfo` to `TcbInfo.vendorInfo` to report the raw `fw_min_svn`, `fw_fuse_svn`, and `fw_soft_svn` values.

FMC reads the firmware SVNs and committed soft floor from ROM-protected Data Vault, and `fw_fuse_svn` from the fuse registers loaded at cold boot.

On each path, FMC follows the existing key-derivation flow and launches Runtime from its entry point. Runtime rebuilds its certificate chain using the regenerated `RT_Alias` and completes reset processing before accepting mailbox commands.

### Cold boot

1. FMC extends the ROM-provided Runtime TCI into the Runtime PCRs and generates `RT_Alias`. In the RT TCI entry, `TcbInfo.svn` already reports current `fw_svn`. This proposal adds `FwSvnInfo` to `TcbInfo.vendorInfo`.
2. Runtime initializes DPE using the existing Runtime measurements. Its certificate chain includes the newly generated `RT_Alias`.

### Firmware update (Update Reset)

1. FMC applies the existing PCR update handling and regenerates `RT_Alias` with the new `fw_svn` and ROM-tracked `fw_min_svn`. The fuse and soft floors remain unchanged. Matching Runtime measurements do not extend the Runtime PCRs again.
2. Runtime validates retained DPE state and updates DPE's Runtime measurements from the PCRs. Its rebuilt certificate chain includes the updated `RT_Alias`.

### Soft SVN floor increase (Update Reset)

1. FMC retains the Runtime PCRs for the unchanged measurement and regenerates `RT_Alias` with ROM's committed `fw_soft_svn`. The `fw_svn`, `fw_min_svn`, and `fw_fuse_svn` claims remain unchanged. A rejected request also leaves the soft-floor claim unchanged.
2. Runtime rebuilds its certificate chain with the regenerated `RT_Alias` and validates retained DPE state. Runtime measurements remain unchanged.

### Warm reset

1. FMC preserves the Runtime PCRs and regenerates `RT_Alias` with the retained SVN values.
2. Runtime validates retained DPE state and checks DPE's Runtime measurements against the PCRs. The SVN values in its rebuilt certificate chain remain unchanged.

## 6. Attestation and Reporting Changes

**Today,** `FW_INFO` returns `fw_min_svn` as `min_fw_svn` and the current firmware SVN as `fw_svn`. The `RT_Alias` certificate reports current `fw_svn`.

**Proposed reporting:** Keep `fw_svn` in `TcbInfo.svn`. For the RT TCI entry in `RT_Alias`, `TcbInfo.vendorInfo` carries only the additional values, encoded using `FwSvnInfo`:

```rust
#[repr(C)]
pub struct FwSvnInfo {
    pub fw_min_svn: u8,
    pub fw_fuse_svn: u8,
    pub fw_soft_svn: u8,
}
```

The `TcbInfo.vendorInfo` payload is exactly three bytes in declaration order. The supported SVN range of 0 through 128 fits in `u8`; encoding and decoding use the same structure.

The minimum-since-cold-boot claim remains distinct from the anti-rollback floors. FMC regenerates the certificate after each reset, so a floor-only increase updates the soft-floor claim even though the firmware image and SVN history have not changed. The same SVN reporting applies to ECC and ML-DSA certificates and the corresponding Runtime-generated CSRs.

FMC Alias remains the ROM-signed cold-boot snapshot; a soft-floor increase does not change it. Its owner-information structure includes cold-boot Field Entropy state and matches the data hashed into the firmware ID, allowing verifiers to recompute and compare the digest. Runtime rebuilds and serves the certificate chain containing the updated `RT_Alias`.
