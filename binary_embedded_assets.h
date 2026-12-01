#pragma once
// Symbols injected by objcopy --input binary (Linux/ELF builds).
// Generated when cmake detects objcopy and BINARY_ASSETS_EMBEDDED is defined.
// Each symbol pair brackets the raw bytes of the asset file.
#ifdef BINARY_ASSETS_EMBEDDED
#include <cstdint>

extern "C" {
    // CoreFP (~29 MB)
    extern const uint8_t _binary_CoreFP_start[];
    extern const uint8_t _binary_CoreFP_end[];
    // CoreFP.icxs (~5 MB) — dots → underscores in symbol name
    extern const uint8_t _binary_CoreFP_icxs_start[];
    extern const uint8_t _binary_CoreFP_icxs_end[];
    // CoreADI (~2.5 MB, OS X 10.9 CoreADI.framework, fat i386/x86_64)
    extern const uint8_t _binary_CoreADI_start[];
    extern const uint8_t _binary_CoreADI_end[];
    // AppleMediaServices (~5 MB, Catalina FairPlay/ADI agent)
    extern const uint8_t _binary_AppleMediaServices_start[];
    extern const uint8_t _binary_AppleMediaServices_end[];
}

// Convenience: span-like view of each embedded asset
#include <cstddef>
struct EmbeddedAsset { const uint8_t* data; size_t size; };

inline EmbeddedAsset embedded_CoreFP()       { return {_binary_CoreFP_start,       (size_t)(_binary_CoreFP_end       - _binary_CoreFP_start      )}; }
inline EmbeddedAsset embedded_CoreFP_icxs() { return {_binary_CoreFP_icxs_start,  (size_t)(_binary_CoreFP_icxs_end  - _binary_CoreFP_icxs_start  )}; }
inline EmbeddedAsset embedded_CoreADI()     { return {_binary_CoreADI_start,      (size_t)(_binary_CoreADI_end      - _binary_CoreADI_start      )}; }
inline EmbeddedAsset embedded_AppleMediaServices() { return {_binary_AppleMediaServices_start, (size_t)(_binary_AppleMediaServices_end - _binary_AppleMediaServices_start)}; }
#endif // BINARY_ASSETS_EMBEDDED
