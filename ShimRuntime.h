#pragma once
#include "MachImage.h"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <stdexcept>
#include <span>

struct uc_struct;
typedef struct uc_struct uc_engine;
typedef size_t uc_hook;

// ─────────────────────────────────────────────────────────────────────────────
//  SapShims
//
//  Host-side service layer injected into the emulated Apple dylibs.
//  Intercepts all external symbol imports (malloc, pthread, etc.) via a
//  Unicorn code hook over the shim code area, handles them natively, and
//  returns results through the x86-64 SysV ABI (RAX).
//
//  Memory layout (all in the [shimBase, shimBase+shimSize) range):
//    [shimBase            .. shimBase+shimCodeSize)  — RET stubs (one per shim)
//    [shimBase+shimCodeSize .. shimBase+shimSize)    — static guest data
// ─────────────────────────────────────────────────────────────────────────────
class SapShims {
public:
    static constexpr uint64_t kShimBase     = 0x0000200000000000ULL;
    static constexpr uint64_t kShimCodeSize = 0x0000000000080000ULL; // 512 KB
    static constexpr uint64_t kShimSize     = 0x0000000000100000ULL; // 1 MB
    static constexpr uint64_t kSlotSize     = 16;

    // ctor: pass the engine, CoreFP export map, CoreFP.icxs blob.
    SapShims(uc_engine* uc,
             std::unordered_map<std::string, uint64_t> coreFPExports,
             std::vector<uint8_t> icxs,
             std::vector<uint8_t> macAddress = {});
    ~SapShims();

    // Resolve an import name to a shim stub address (or CoreFP real address).
    // Creates a new "unsupported" stub if the name is unknown.
    uint64_t Resolve(std::string_view name);

    // True if the last invocation set a fault.
    bool HasFault() const { return !fault_.empty(); }
    std::string TakeFault() { auto f = fault_; fault_.clear(); return f; }
    void        ResetFault() { fault_.clear(); }

    // Called by the machine before each guest function invocation.
    void BeforeInvoke() { ResetFault(); }

    // ── Extra dylibs reachable through the dlopen/dlsym shims ─────────────────
    // CoreFP stays on the legacy fake handle; every registered dylib gets its
    // own handle so dlsym() resolves against the right export table.
    void RegisterDylib(const std::string& path,
                       std::unordered_map<std::string, uint64_t> exports);

    // ── Virtual filesystem ────────────────────────────────────────────────────
    // Backs open/read/write/stat/mkdir/unlink for guest code that keeps state
    // on disk (CoreADI's provisioning database). CoreFP.icxs is served
    // separately and never appears here.
    using VirtualFiles = std::map<std::string, std::vector<uint8_t>>;
    void SetVirtualFiles(VirtualFiles files, std::set<std::string> dirs = {});
    // Only paths under these prefixes may be created (O_CREAT / mkdir).
    // Everything else keeps the historical behaviour (open → -1), so CoreFP
    // and the SAP/kbsync paths never start writing files they did not before.
    void SetVirtualRoots(std::vector<std::string> prefixes) { vfsRoots_ = std::move(prefixes); }
    const VirtualFiles&          GetVirtualFiles() const { return vfsFiles_; }
    const std::set<std::string>& GetVirtualDirs()  const { return vfsDirs_; }

    // 16-byte value returned by gethostuuid().
    void SetHostUUID(const std::array<uint8_t, 16>& uuid) { hostUUID_ = uuid; }

private:
    // ── shim registration ─────────────────────────────────────────────────────
    using Handler = std::function<void()>;

    uint64_t AddFunction(std::string name, Handler handler);
    uint64_t AddData(std::string name, const void* data, size_t len);
    void     AddAliases(std::initializer_list<const char*> names, Handler h);

    void RegisterMemoryServices();
    void RegisterPlatformServices();
    void RegisterFileServices();

    // ── Unicorn code hook dispatch ─────────────────────────────────────────────
    static void HookCallback(uc_engine*, uint64_t addr, uint32_t, void* user);
    void        Dispatch(uint64_t addr);
    void        Fail(std::string msg);

    // ── ABI helpers ───────────────────────────────────────────────────────────
    uint64_t Arg(int index);               // read argument (reg or stack)
    void     SetResult(uint64_t value);    // write RAX
    void     ReturnZero() { SetResult(0); }

    // ── Guest memory helpers ───────────────────────────────────────────────────
    uint32_t GuestRead32(uint64_t addr);
    uint64_t GuestRead64(uint64_t addr);
    void     GuestWrite32(uint64_t addr, uint32_t v);
    void     GuestWrite64(uint64_t addr, uint64_t v);
    void     GuestRead(uint64_t addr, void* dst, size_t len);
    void     GuestWrite(uint64_t addr, const void* src, size_t len);
    std::string GuestReadCString(uint64_t addr);

    // ── Guest heap (within Unicorn heapBase region, managed by machine) ────────
    // The machine passes a heap helper that SapShims calls.
    // For simplicity we keep a shadow allocator in host memory that mirrors
    // what we write into the emulated heap region.
    struct Alloc { uint64_t guestAddr; size_t size; };

public:
    // Called by CryptoEngine to give us access to the heap region.
    void SetHeap(uint64_t heapBase, uint64_t heapSize);

private:
    uint64_t HeapAlloc(uint64_t size);
    void     HeapFree(uint64_t guestPtr);
    uint64_t HeapRealloc(uint64_t oldPtr, uint64_t newSize);

    // ── state ─────────────────────────────────────────────────────────────────
    uc_engine* uc_      = nullptr;
    uc_hook    hook_    = 0;

    std::unordered_map<std::string, uint64_t> coreExports_;
    std::vector<uint8_t>                      icxs_;
    std::vector<uint8_t>                      macAddress_; // actual machine MAC for _get_mac_address shim
    size_t                                    icxsOffset_ = 0;

    uint64_t codeCursor_ = kShimBase;
    uint64_t dataCursor_ = kShimBase + kShimCodeSize;

    std::unordered_map<uint64_t, std::pair<std::string, Handler>> entries_; // addr→(name,handler)
    std::unordered_map<std::string, uint64_t>                     symbols_; // name→addr

    // errno cell (guest pointer to a uint32)
    uint64_t errnoCell_ = 0;

    // Heap
    uint64_t heapBase_   = 0;
    uint64_t heapEnd_    = 0;
    uint64_t heapSize_   = 0;
    uint64_t heapCursor_ = 0;

    struct FreeBlock  { uint64_t addr; uint64_t size; };
    struct GuestAlloc { uint64_t size; uint64_t reserved; };

    std::vector<FreeBlock>                           freeBlocks_;
    std::unordered_map<uint64_t, GuestAlloc>         allocations_; // guestPtr→{size,reserved}
    void CoalesceFreeBlocks();

    // pthread_once / dispatch_once simulation
    std::unordered_map<uint64_t, bool> onceTokens_;

    // Misc iteration counter (CoreFP internal)
    uint32_t iterator_ = 0;

    // ── extra dylibs (dlopen/dlsym) ───────────────────────────────────────────
    struct Dylib { uint64_t handle; std::unordered_map<std::string, uint64_t> exports; };
    std::unordered_map<std::string, Dylib> dylibs_;      // path → dylib
    uint64_t                               nextDylibHandle_ = 0x7ADE0001;

    // ── virtual filesystem ────────────────────────────────────────────────────
    struct OpenFile { std::string path; uint64_t pos = 0; bool append = false; };
    VirtualFiles                           vfsFiles_;
    std::set<std::string>                  vfsDirs_;
    std::vector<std::string>               vfsRoots_;
    std::unordered_map<uint64_t, OpenFile> openFiles_;   // fd → file
    uint64_t                               nextFd_ = 16;
    std::unordered_map<uint64_t, std::string> fsRefs_;   // FSRef id → path
    uint64_t                               nextFsRef_ = 1;
    std::array<uint8_t, 16>                hostUUID_{};

    void SetErrno(uint32_t e) { GuestWrite32(errnoCell_, e); }
    static std::string NormalizePath(std::string p);
    bool VfsExists(const std::string& p) const { return vfsFiles_.count(p) || IsVfsDir(p); }
    // A directory exists if it was created, or if it is an ancestor of a
    // virtual root ("/Users", "/Users/Shared" for "/Users/Shared/adi").
    bool IsVfsDir(const std::string& p) const {
        if (vfsDirs_.count(p)) return true;
        for (auto& r : vfsRoots_)
            if (r.size() > p.size() && r.compare(0, p.size(), p) == 0 &&
                (p == "/" || r[p.size()] == '/'))
                return true;
        return false;
    }
    bool VfsWritable(const std::string& p) const {
        for (auto& r : vfsRoots_)
            if (!r.empty() && p.compare(0, r.size(), r) == 0 &&
                (r.back() == '/' || p.size() == r.size() || p[r.size()] == '/'))
                return true;
        return false;
    }
    void WriteStat(uint64_t addr, bool isDir, uint64_t size);

    // Optional import trace (env IPATOOL_SHIM_TRACE=1): logs calls into
    // auto-generated zero-return stubs, i.e. imports nobody implemented.
    bool traceUnknown_ = false;

    std::string fault_;
};
