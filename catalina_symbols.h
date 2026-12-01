#pragma once
// ─────────────────────────────────────────────────────────────────────────────
//  Catalina (macOS 10.15) asset symbol map
//
//  AppleMediaServices consolidates everything the old 10.9 storeagent +
//  CommerceKit provided: ADI provisioning/OTP, IDMS routing (RINFO), the
//  FairPlay crypt lifecycle, keybag sync/import, and SAP — all present as
//  LOCAL nlist symbols. The names are obfuscated but survive because AMS is
//  not stripped, so resolve them by name:
//
//      uint64_t begin = ams->Symbol(cat::ams::FairPlayCryptBegin, amsBase);
//
//  AMS dlopen()s CoreADI and CoreFP at runtime; their primitives are real
//  export symbols, resolved the same way on those images. The offsets in the
//  trailing comments are from this specific build (for xref/sanity only) —
//  resolve-by-name is preferred, as it survives minor rebuilds.
// ─────────────────────────────────────────────────────────────────────────────

namespace cat::ams {   // local symbols inside AppleMediaServices

    // ── ADI provisioning / OTP ──────────────────────────────────────────────
    inline constexpr const char* ADIProvisioningStart = "_rsegvyrt87"; // 0x13a6d0
    inline constexpr const char* ADIProvisioningEnd   = "_uv5t6nhkui"; // 0x129c60
    inline constexpr const char* ADIOTPRequest        = "_qi864985u0"; // 0x1502c0
    inline constexpr const char* ADIProvisioningErase = "_p435tmhbla"; // 0x130ec0
    inline constexpr const char* ADISynchronize       = "_tn46gtiuhw"; // 0x124f50

    // ── IDMS routing / RINFO (GSA-era; absent on Mavericks) ─────────────────
    inline constexpr const char* ADISetIDMSRouting    = "_gJa8aF901k"; // 0x12dd00
    inline constexpr const char* ADIGetIDMSRouting    = "_jkag7Bg01u"; // 0x1349a0

    // ── FairPlay crypt lifecycle + keybag ───────────────────────────────────
    inline constexpr const char* FairPlayInitContext      = "_XtCqEf5X";   // 0x16a960
    inline constexpr const char* FairPlayCryptBegin       = "_NOAHabXy";   // 0x18e870
    inline constexpr const char* FairPlayDecryptOneSample = "_YHrWZQ6wU";  // 0x1b1860
    inline constexpr const char* FairPlayCryptEndAll      = "_Hz73b";      // 0x1b8700
    inline constexpr const char* FairPlayKeybagSyncData   = "_Mt76Vq80ux"; // 0x19cec0
    inline constexpr const char* FairPlayImportKeybagData = "_lCUad";      // 0x199140

    // ── SAP (also lives here, not only in CommerceKit) ──────────────────────
    inline constexpr const char* FairPlaySAPInit        = "_cp2g1b9ro";    // 0x2c79d0
    inline constexpr const char* FairPlaySAPExchange    = "_Mib5yocT";     // 0x2afbd0
    inline constexpr const char* FairPlaySAPSign        = "_Fc3vhtJDvr";   // 0x268d50
    inline constexpr const char* FairPlaySAPTeardown    = "_IPaI1oem5iL";  // 0x1ccee0
    inline constexpr const char* FairPlayDisposeStorage = "_jEHf8Xzsv8K";  // 0x1c8390

} // namespace cat::ams

namespace cat::coreadi {   // CoreADI.framework exports (dlopen'd by AMS)
    // Two exports; one is the dispatch worker, the second is not yet identified.
    inline constexpr const char* Worker = "_vdfut768ig";  // 0x0979a0  (dispatch worker)
    inline constexpr const char* Second = "_cvu8io98wun"; // 0x088140  (not yet identified)
} // namespace cat::coreadi

namespace cat::corefp {    // CoreFP.framework exports (dlopen'd by AMS)
    // Six exports; low-level FairPlay primitives, roles not yet identified.
    inline constexpr const char* Export1 = "_WIn9UJ86JKdV4dM"; // 0x10a2ef0
    inline constexpr const char* Export2 = "_X46O5IeS";        // 0x0a2cf80
    inline constexpr const char* Export3 = "_YlCJ3lg";         // 0x0e72830
    inline constexpr const char* Export4 = "_dku592fbFAj";     // 0x087d950
    inline constexpr const char* Export5 = "_fdjkDSAFjklaf2s"; // 0x0193db0
    inline constexpr const char* Export6 = "_lxpgvVMLd0S7uRl"; // 0x1101b90
} // namespace cat::corefp
