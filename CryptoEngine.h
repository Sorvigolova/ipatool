#pragma once
#include "MachImage.h"
#include "ShimRuntime.h"   // reuse SapShims
#include "catalina_symbols.h"   // cat::ams / cat::coreadi / cat::corefp symbol names

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

struct uc_struct;
typedef struct uc_struct uc_engine;

// ─────────────────────────────────────────────────────────────────────────────
//  CryptoEngine
//
//  Runs the Catalina (10.15) AppleMediaServices FairPlay/ADI agent under Unicorn
//  x86-64 — with CoreADI + CoreFP dlopen()'d — to produce the kbsync keybag blob,
//  provision ADI/anisette, and decrypt macOS .pkg files from the App Store.
//  Entry points are resolved by name (see catalina_symbols.h).
//
//  Usage:
//      auto sa = CryptoEngine::CreateFromAMS(appleMediaServices, coreFP,
//                                                 coreFPIcxs, coreADI);
//      auto globalCtx = sa->InitializeGlobal(hardwareID);  // raw MAC bytes
//      auto cryptRef   = sa->InitializeSession(globalCtx, dpInfo);
//      sa->DecryptChunk(cryptRef, data);   // in-place, 32 KB at a time
//      sa->CloseSession(cryptRef);
// ─────────────────────────────────────────────────────────────────────────────
class CryptoEngine {
public:
    // Catalina (10.15) asset set — the only factory. AppleMediaServices is the
    // agent: it dlopen()s CoreADI and CoreFP at runtime and carries the
    // FairPlay/ADI/SAP workers as local symbols, resolved BY NAME (see
    // catalina_symbols.h). Pass the raw MAC to InitializeGlobal() as usual.
    // hardwareID feeds the _get_mac_address shim (only the SAP path needs it;
    // FairPlay/ADI pass the MAC explicitly, so it defaults to empty there).
    static std::unique_ptr<CryptoEngine> CreateFromAMS(
        std::vector<uint8_t> appleMediaServices,
        std::vector<uint8_t> coreFP,
        std::vector<uint8_t> coreFPIcxs,
        std::vector<uint8_t> coreADI,
        std::vector<uint8_t> hardwareID = {});

    ~CryptoEngine();

    // Step 1: initialize global context with raw hardware ID bytes.
    // Returns a uint32 context handle.
    uint32_t InitializeGlobal(std::span<const uint8_t> hardwareID);

    // Step 2: initialize a decryption cryptRef using dpInfo from the download Sinf.
    // Returns a uint64 cryptRef handle.
    uint64_t InitializeSession(uint32_t globalCtx,
                               std::span<const uint8_t> dpInfo);

    // Decrypt one chunk in-place (max kChunkSize bytes).
    void DecryptChunk(uint64_t cryptRef, std::span<uint8_t> data);

    // Close the cryptRef.
    void CloseSession(uint64_t cryptRef);

    // kbsync blob for an account DSID — FairPlayKeybagSyncData, the
    // AMS-agent function behind -[… _kbSyncDataWithDSID:]. Takes the context
    // from InitializeGlobal(); no keybag in "SC Info" is needed.
    std::vector<uint8_t> KBSyncData(uint32_t globalCtx, uint64_t dsid);

    // ── SAP signing (FairPlay domain) ─────────────────────────────────────────
    // Secure Association Protocol handshake, used by SapSigner to sign the
    // store's SAP setup (bag sign-sap-setup → fpinit.itunes.apple.com). The four
    // workers live in the same AMS agent as the FairPlay/ADI ones, so they run on
    // this one engine — no separate emulator instance.
    //   Initialize(hardwareID)                       -> ctx
    //   Exchange(version, hardwareID, ctx, input)    -> (output, result)
    //   Sign(ctx, input)                             -> signature
    //   Teardown(ctx)
    uint64_t              Initialize(std::span<const uint8_t> hardwareID);
    std::pair<std::vector<uint8_t>, int32_t>
                          Exchange(uint32_t version,
                                   std::span<const uint8_t> hardwareID,
                                   uint64_t ctx,
                                   std::span<const uint8_t> input);
    std::vector<uint8_t>  Sign(uint64_t ctx, std::span<const uint8_t> input);
    void                  Teardown(uint64_t ctx);

    // ── ADI (anisette "machine data", 10.9 Mac App Store flavour) ─────────────
    //
    // the agent never calls CoreADI directly: it dlopen()s
    // CoreADI.framework, dlsym()s its two exports (cvu8io98wun, vdfut768ig)
    // and talks to them through a serialising marshaller. The functions below
    // call the agent's own C-ABI wrappers around that marshaller — the same
    // ones -[ADIProvisioningOperation run] and -[ADIController
    // _generateOTPOnCurrentThreadForDSID:withHandler:] use.
    //
    // Server protocol (response header x-apple-md-action / x-apple-md-data):
    //   "RP" → AdiErase(dsid), retry the request without MD headers
    //   "SP" → AdiStartProvisioning(dsid, b64decode(md-data)) → POST
    //          {clientData, kbsync, guid, dsId} to bag md-finish-provisioning
    //          → AdiEndProvisioning(session, settingInfo, transportKey)
    //          → ImportKeyBag(globalCtx, keybag) if the reply carries one
    //   "SM" → AdiSynchronize(dsid, b64decode(md-data)) → POST
    //          {clientData, machineId, dsId} to bag md-sync-machine
    //          → the reply's syncState goes out as X-Apple-MD-S from then on
    //          (-[ADIMachineSyncOperation run], -[ADIController
    //          _mutateURLRequest:onCurrentThreadWithDSID:])
    bool HasADI() const { return adiLoaded_; }

    struct AdiStartResult { std::vector<uint8_t> clientData; uint32_t session = 0; };
    AdiStartResult AdiStartProvisioning(uint64_t dsid, std::span<const uint8_t> serverData);

    void AdiEndProvisioning(uint32_t session,
                            std::span<const uint8_t> settingInfo,
                            std::span<const uint8_t> transportKey);

    // X-Apple-MD-M (machine ID) and X-Apple-MD (one-time password).
    struct AdiOTP { std::vector<uint8_t> machineID; std::vector<uint8_t> otp; };
    // nullopt (with status) when the DSID is not provisioned — the agent
    // then simply omits the MD headers.
    std::optional<AdiOTP> AdiRequestOTP(uint64_t dsid, int32_t* status = nullptr);

    // Drop the provisioning for a DSID (server action "RP"). Returns status.
    int32_t AdiErase(uint64_t dsid);

    // Machine sync (server action "SM"): x-apple-md-data in, the clientData /
    // machineId pair for md-sync-machine out. Throws on a non-zero status.
    struct AdiSyncResult { std::vector<uint8_t> clientData; std::vector<uint8_t> machineId; };
    AdiSyncResult AdiSynchronize(uint64_t dsid, std::span<const uint8_t> serverData);

    // IDMS routing info (X-Apple-I-MD-RINFO). CoreADI persists it to adi.pb, so
    // set it once from the server-provided RINFO and read it back thereafter —
    // no need to hardcode a .gsaid value on the Catalina path.
    //   +[AKADIProxy setIDMSRoutingInfo:forDSID:] → ADISetIDMSRouting(dsid, rinfo)
    //   +[AKADIProxy getIDMSRoutingInfo:forDSID:] → ADIGetIDMSRouting(dsid, &rinfo)
    int32_t  AdiSetIDMSRouting(uint64_t dsid, uint64_t routingInfo);
    uint64_t AdiGetIDMSRouting(uint64_t dsid, int32_t* status = nullptr);

    // syncState from the md-sync-machine reply (sent as X-Apple-MD-S). Kept in
    // the exported ADI state, outside the guest-visible virtual roots.
    std::vector<uint8_t> GetSyncState() const;
    void                 SetSyncState(std::vector<uint8_t> state);

    // FairPlay keybag from a provisioning / authorization reply.
    // Returns the FairPlay status (0 = imported).
    int32_t ImportKeyBag(uint32_t globalCtx, std::span<const uint8_t> keyBag);

    // Opaque ADI state (CoreADI's on-disk database + host UUID). Persist it
    // after every Adi* call and hand it back to the next machine; without it
    // every run starts unprovisioned. Import before the first Adi* call.
    std::vector<uint8_t> ExportAdiState() const;
    void                 ImportAdiState(std::span<const uint8_t> state);

    static constexpr size_t kChunkSize = 0x8000; // 32 KB — matches Go storeAgentChunkSize

private:
    CryptoEngine() = default;

    // ── guest address space ───────────────────────────────────────────────────
    // SAP images share the same layout as in SapMachine
    static constexpr uint64_t kReturnAddr   = 0x0000000100000000ULL;
    static constexpr uint64_t kCoreFPBase   = 0x0000100000000000ULL;
    static constexpr uint64_t kCommerceBase = 0x0000100040000000ULL;
    static constexpr uint64_t kKitBase      = 0x0000100080000000ULL;
    static constexpr uint64_t kAgentBase    = 0x00001000c0000000ULL; // storeAgentBase
    static constexpr uint64_t kCoreADIBase  = 0x0000100100000000ULL;
    static constexpr uint64_t kScratchBase  = 0x0000300000000000ULL;
    static constexpr uint64_t kScratchSize  = uint64_t(32) << 20;
    static constexpr uint64_t kHeapBase     = 0x0000400000000000ULL;
    static constexpr uint64_t kHeapSize     = uint64_t(64) << 20;
    static constexpr uint64_t kStackBase    = 0x0000500000000000ULL;
    static constexpr uint64_t kStackSize    = uint64_t(8)  << 20;
    static constexpr uint64_t kStackEnd     = kStackBase + kStackSize;
    static constexpr uint64_t kPageSize     = 0x1000;

    // ── entry points ─────────────────────────────────────────────────────────
    // Instance members resolved BY NAME from AppleMediaServices in CreateFromAMS
    // (see catalina_symbols.h). Default 0 — a 0 here means CreateFromAMS failed to
    // resolve the symbol (Invoke would fault loudly), never a silent wrong address.
    uint64_t FairPlayInitContext      = 0; // _XtCqEf5X
    uint64_t FairPlayCryptBegin       = 0; // _NOAHabXy
    uint64_t FairPlayDecryptOneSample = 0; // _YHrWZQ6wU
    uint64_t FairPlayCryptEndAll      = 0; // _Hz73b
    // (ctx, dsid, 0, 1, &outPtr, &outLen) -> 0 on success
    uint64_t FairPlayKeybagSyncData   = 0; // _Mt76Vq80ux
    // (globalCtx, keybag, len) — FairPlay keybag import used by
    // -[ADIProvisioningOperation run] ("Imported FP keybag from machine provisioning")
    uint64_t FairPlayImportKeybagData = 0; // _lCUad

    // ADI wrappers, all return int32 status:
    //   start (u64 dsid, u8* spim, u32 len, u8** cpim, u32* cpimLen, u32* session)
    //   end   (u32 session, u8* settingInfo, u32 len, u8* transportKey, u32 len)
    //   otp   (u64 dsid, u8** mid, u32* midLen, u8** otp, u32* otpLen)
    //   erase (u64 dsid)
    //   sync  (u64 dsid, u8* sim, u32 len, u8** machineId, u32* len,
    //          u8** clientData, u32* len)  — 7th argument on the stack
    uint64_t ADIProvisioningStart = 0; // _rsegvyrt87
    uint64_t ADIProvisioningEnd   = 0; // _uv5t6nhkui
    uint64_t ADIOTPRequest        = 0; // _qi864985u0
    uint64_t ADIProvisioningErase = 0; // _p435tmhbla
    uint64_t ADISynchronize       = 0; // _tn46gtiuhw
    uint64_t ADISetIDMSRouting    = 0; // _gJa8aF901k  (dsid, routingInfo)
    uint64_t ADIGetIDMSRouting    = 0; // _jkag7Bg01u  (dsid, uint64* out)
    // Host-side slot for syncState inside the virtual-file map (not under a
    // virtual root, so guest code never sees it).
    static constexpr const char* kSyncStatePath = "/ipatool/adi-sync-state";

    // dlopen() path the agent uses for CoreADI (plain string at 0x10021b310)
    static constexpr const char* kCoreADIPath =
        "/System/Library/PrivateFrameworks/CoreADI.framework/CoreADI";
    // dlopen() path AMS uses for CoreFP (AMS loads CoreFP dynamically too, unlike
    // the Mavericks setup where CoreFP was a statically-linked image).
    static constexpr const char* kCoreFPPath =
        "/System/Library/PrivateFrameworks/CoreFP.framework/CoreFP";
    // Directory trees guest code may create files in (virtual FS roots):
    // CoreADI's adi.pb and FairPlay's keybag store (SC Info.sidb/.sidd/.sidn),
    // which ImportKeyBag() writes after provisioning.
    static constexpr const char* kAdiVirtualRoot    = "/Users/Shared/adi";
    static constexpr const char* kSCInfoVirtualRoot = "/Users/Shared/SC Info";

    // SC Info path expected by the agent (shimmed via open())
    static constexpr const char* kSCInfoPath = "/Users/Shared/SC Info";

    // ── helpers ───────────────────────────────────────────────────────────────
    static std::vector<uint8_t> HardwareBlock(std::span<const uint8_t> id);
    uint64_t Invoke(uint64_t fn, std::initializer_list<uint64_t> args);
    uint64_t Scratch(const void* data, uint64_t len);
    uint64_t Scratch(uint64_t len) { return Scratch(nullptr, len); }
    void     ClearScratch();
    void     BeginCall() { /* scratch reset happens in ClearScratch */ }
    uint64_t GuestRead64(uint64_t addr);
    uint32_t GuestRead32(uint64_t addr);
    std::vector<uint8_t> GuestReadBytes(uint64_t addr, uint32_t len);
    // Read an (out-ptr, out-len) pair written by a SAP worker, then dispose the
    // guest buffer via FairPlayDisposeStorage. Returns the bytes.
    std::vector<uint8_t> ConsumeOutput(uint64_t ptrField, uint64_t lenField);
    void     RequireADI() const;

    uc_engine*                uc_            = nullptr;
    bool                      adiLoaded_     = false;
    std::array<uint8_t, 16>   hostUUID_{};
    std::unique_ptr<SapShims> shims_;
    uint64_t                  scratchCursor_ = 0;
    uint64_t                  FairPlayDisposeStorage     = 0; // _jEHf8Xzsv8K (AMS)

    // SAP signing workers (resolved by name from AMS in CreateFromAMS).
    uint64_t FairPlaySAPInit     = 0; // _cp2g1b9ro
    uint64_t FairPlaySAPExchange = 0; // _Mib5yocT
    uint64_t FairPlaySAPSign     = 0; // _Fc3vhtJDvr
    uint64_t FairPlaySAPTeardown = 0; // _IPaI1oem5iL
};
