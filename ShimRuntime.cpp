#include "ShimRuntime.h"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include "compat_format.h"
#include "catalina_symbols.h"   // cat::coreadi::Worker / Second
#include <random>
#include <stdexcept>

// UC_X86_REG_* come from <unicorn/x86.h> via <unicorn/unicorn.h> — no local defs needed.
static constexpr int kArgRegs[6] = {
    UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
    UC_X86_REG_RCX, UC_X86_REG_R8,  UC_X86_REG_R9,
};

static inline void UC_CHECK(uc_err err, const char* what) {
    if (err != UC_ERR_OK)
        throw std::runtime_error(ipt::format("{}: {}", what, uc_strerror(err)));
}

static inline uint64_t AlignUp(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

// From the Go source:
//   fakeHandle   = math.MaxUint64
//   coreFPFile   = 3
//   icxsPath     = "./../CoreFP.icxs"
//   coreFPPath   = "/System/Library/PrivateFrameworks/CoreFP.framework/CoreFP"
static constexpr uint64_t kFakeHandle = UINT64_MAX;
static constexpr uint64_t kCoreFPFile = 3;
static const char* kIcxsPath         = "./../CoreFP.icxs";
static const char* kCoreFPDlPath     = "/System/Library/PrivateFrameworks/CoreFP.framework/CoreFP";

// Keys for CFStringCreateWithCString check
static const char* kKeySerial  = "IOPlatformSerialNumber";
static const char* kKeyUUID    = "IOPlatformUUID";
static const char* kKeyBoard   = "board-id";
static const char* kKeyedMsg   = "objectForKey:";

static constexpr uint64_t kMaxGuestTransfer = uint64_t(64) << 20;

// ═══════════════════════════════════════════════════════════════════════════
//  SapShims — construction
// ═══════════════════════════════════════════════════════════════════════════

SapShims::SapShims(uc_engine* uc,
                   std::unordered_map<std::string, uint64_t> coreFPExports,
                   std::vector<uint8_t> icxs,
                   std::vector<uint8_t> macAddress)
    : uc_(uc)
    , coreExports_(std::move(coreFPExports))
    , icxs_(std::move(icxs))
    , macAddress_(std::move(macAddress))
{
    UC_CHECK(uc_mem_map(uc_, kShimBase, kShimSize, UC_PROT_ALL), "map shim region");

    if (const char* t = std::getenv("IPATOOL_SHIM_TRACE"); t && *t && *t != '0')
        traceUnknown_ = true;

    RegisterMemoryServices();
    RegisterPlatformServices();

    UC_CHECK(uc_hook_add(uc_, &hook_, UC_HOOK_CODE,
                         reinterpret_cast<void*>(&SapShims::HookCallback), this,
                         kShimBase, kShimBase + kShimCodeSize - 1),
             "add shim hook");
}

SapShims::~SapShims() {
    if (hook_) uc_hook_del(uc_, hook_);
}

void SapShims::SetHeap(uint64_t heapBase, uint64_t heapSize) {
    heapBase_   = heapBase;
    heapEnd_    = heapBase + heapSize;
    heapSize_   = heapSize;
    heapCursor_ = 0;   // ← cursor starts at 0, actual address = heapBase + cursor
}

// ─── registration helpers ─────────────────────────────────────────────────────

uint64_t SapShims::AddFunction(std::string name, Handler handler) {
    auto it = symbols_.find(name);
    if (it != symbols_.end()) return it->second;

    if (codeCursor_ + kSlotSize > kShimBase + kShimCodeSize)
        throw std::runtime_error(ipt::format("shim code area full (adding {})", name));

    uint64_t addr = codeCursor_;
    codeCursor_  += kSlotSize;

    uint8_t ret = 0xC3;
    UC_CHECK(uc_mem_write(uc_, addr, &ret, 1), "write shim stub");

    entries_[addr] = { name, std::move(handler) };
    symbols_[std::move(name)] = addr;
    return addr;
}

uint64_t SapShims::AddData(std::string name, const void* data, size_t len) {
    auto it = symbols_.find(name);
    if (it != symbols_.end()) return it->second;

    dataCursor_ = AlignUp(dataCursor_, 8);
    size_t reserved = std::max(len, size_t(8));
    if (dataCursor_ + reserved > kShimBase + kShimSize)
        throw std::runtime_error(ipt::format("shim data area full ({})", name));

    uint64_t addr = dataCursor_;
    dataCursor_  += reserved;

    if (data && len)
        UC_CHECK(uc_mem_write(uc_, addr, data, len), "write shim data");

    symbols_[std::move(name)] = addr;
    return addr;
}

void SapShims::AddAliases(std::initializer_list<const char*> names, Handler h) {
    // First name: AddFunction; rest: alias to same address
    uint64_t addr = 0;
    for (const char* n : names) {
        if (!addr) { addr = AddFunction(n, h); }
        else {
            symbols_[n] = addr;
            entries_[addr].first = n; // last name wins for display
        }
    }
}

// ─── dispatch ────────────────────────────────────────────────────────────────

void SapShims::HookCallback(uc_engine*, uint64_t addr, uint32_t, void* user) {
    static_cast<SapShims*>(user)->Dispatch(addr);
}

void SapShims::Dispatch(uint64_t addr) {
    auto it = entries_.find(addr);
    if (it == entries_.end()) {
        Fail(ipt::format("guest entered unknown shim {:#x}", addr));
        return;
    }
    // Trace EVERY shim call (not just unimplemented ones), and print the guest
    // RETURN ADDRESS it was called from — [RSP] holds it right after the guest's
    // `call`, i.e. the instruction just past the call site. Lets us map each shim
    // call back to a function/offset in the disassembly (AMS @ 0x1000c0.., CoreFP
    // @ 0x100000.., CoreADI @ 0x100100..). Gated behind IPATOOL_SHIM_TRACE.
    if (traceUnknown_) {
        uint64_t rsp = 0, ret = 0;
        uc_reg_read(uc_, UC_X86_REG_RSP, &rsp);
        uc_mem_read(uc_, rsp, &ret, 8);
        std::fprintf(stderr, "[call] %-30s <- %#018llx\n",
                     it->second.first.c_str(), (unsigned long long)ret);
    }
    try { it->second.second(); }
    catch (const std::exception& e) { Fail(ipt::format("{}: {}", it->second.first, e.what())); }
}

void SapShims::Fail(std::string msg) {
    if (fault_.empty()) fault_ = std::move(msg);
    uc_emu_stop(uc_);
}

// ─── ABI helpers ──────────────────────────────────────────────────────────────

uint64_t SapShims::Arg(int idx) {
    if (idx >= 0 && idx < 6) {
        uint64_t v = 0;
        UC_CHECK(uc_reg_read(uc_, kArgRegs[idx], &v), "read arg reg");
        return v;
    }
    if (idx < 0) throw std::runtime_error("negative arg index");
    uint64_t rsp = 0;
    UC_CHECK(uc_reg_read(uc_, UC_X86_REG_RSP, &rsp), "read RSP");
    uint64_t v = 0;
    UC_CHECK(uc_mem_read(uc_, rsp + 8 + uint64_t(idx - 6) * 8, &v, 8), "read stack arg");
    return v;
}

void SapShims::SetResult(uint64_t v) {
    UC_CHECK(uc_reg_write(uc_, UC_X86_REG_RAX, &v), "write RAX");
}

// ─── guest memory ─────────────────────────────────────────────────────────────

uint32_t SapShims::GuestRead32(uint64_t a) {
    uint32_t v = 0; UC_CHECK(uc_mem_read(uc_, a, &v, 4), "r32"); return v;
}
uint64_t SapShims::GuestRead64(uint64_t a) {
    uint64_t v = 0; UC_CHECK(uc_mem_read(uc_, a, &v, 8), "r64"); return v;
}
void SapShims::GuestWrite32(uint64_t a, uint32_t v) {
    UC_CHECK(uc_mem_write(uc_, a, &v, 4), "w32");
}
void SapShims::GuestWrite64(uint64_t a, uint64_t v) {
    UC_CHECK(uc_mem_write(uc_, a, &v, 8), "w64");
}
void SapShims::GuestRead(uint64_t a, void* dst, size_t n) {
    UC_CHECK(uc_mem_read(uc_, a, dst, n), "rN");
}
void SapShims::GuestWrite(uint64_t a, const void* src, size_t n) {
    UC_CHECK(uc_mem_write(uc_, a, src, n), "wN");
}
std::string SapShims::GuestReadCString(uint64_t a) {
    std::string s;
    for (size_t i = 0; i < 4096; ++i) {
        char c = 0; UC_CHECK(uc_mem_read(uc_, a + i, &c, 1), "rcs");
        if (!c) return s;
        s += c;
    }
    throw std::runtime_error("guest cstring too long");
}

// ─── heap (exact port of Go allocate/release/coalesceFreeBlocks) ─────────────

uint64_t SapShims::HeapAlloc(uint64_t size) {
    if (size > kMaxGuestTransfer)
        throw std::runtime_error(ipt::format("allocation {} exceeds limit", size));

    uint64_t reserved = AlignUp(std::max(size, uint64_t(1)), 16);

    // Check free list — use first block that fits, split if larger
    for (size_t i = 0; i < freeBlocks_.size(); ++i) {
        auto& blk = freeBlocks_[i];
        if (blk.size < reserved) continue;

        uint64_t addr = blk.addr;
        if (blk.size == reserved) {
            freeBlocks_.erase(freeBlocks_.begin() + i);
        } else {
            blk.addr += reserved;
            blk.size -= reserved;
        }
        allocations_[addr] = { size, reserved };
        return addr;
    }

    // Bump allocate — heapCursor is OFFSET from heapBase_
    if (heapCursor_ > heapSize_ || reserved > heapSize_ - heapCursor_)
        throw std::runtime_error("guest heap exhausted");

    uint64_t addr = heapBase_ + heapCursor_;
    heapCursor_  += reserved;
    allocations_[addr] = { size, reserved };
    return addr;
}

void SapShims::HeapFree(uint64_t ptr) {
    if (!ptr) return;
    auto it = allocations_.find(ptr);
    if (it == allocations_.end())
        throw std::runtime_error(ipt::format("free unknown pointer {:#x}", ptr));

    uint64_t reserved = it->second.reserved;

    // Zero the freed region (matches Go behaviour)
    std::vector<uint8_t> zeros(reserved, 0);
    uc_mem_write(uc_, ptr, zeros.data(), reserved);

    allocations_.erase(it);
    freeBlocks_.push_back({ ptr, reserved });
    CoalesceFreeBlocks();
}

uint64_t SapShims::HeapRealloc(uint64_t oldPtr, uint64_t newSize) {
    if (!oldPtr) return HeapAlloc(newSize);

    auto it = allocations_.find(oldPtr);
    if (it == allocations_.end())
        throw std::runtime_error(ipt::format("realloc unknown pointer {:#x}", oldPtr));

    // If new size fits in existing reservation — update in place
    if (newSize <= it->second.reserved) {
        it->second.size = newSize;
        return oldPtr;
    }

    // Allocate new, copy, free old. Read the size first: HeapAlloc inserts
    // into allocations_, which can rehash and invalidate `it`.
    const size_t oldSize = static_cast<size_t>(it->second.size);
    uint64_t newPtr = HeapAlloc(newSize);
    std::vector<uint8_t> buf(oldSize);
    GuestRead(oldPtr, buf.data(), buf.size());
    GuestWrite(newPtr, buf.data(), buf.size());
    HeapFree(oldPtr);
    return newPtr;
}

void SapShims::CoalesceFreeBlocks() {
    // Sort by address
    std::sort(freeBlocks_.begin(), freeBlocks_.end(),
              [](const FreeBlock& a, const FreeBlock& b) { return a.addr < b.addr; });

    // Merge adjacent
    std::vector<FreeBlock> merged;
    for (auto& blk : freeBlocks_) {
        if (!merged.empty() && merged.back().addr + merged.back().size == blk.addr)
            merged.back().size += blk.size;
        else
            merged.push_back(blk);
    }
    freeBlocks_ = std::move(merged);

    // Trim trailing free blocks back into heapCursor
    while (!freeBlocks_.empty()) {
        auto& last = freeBlocks_.back();
        if (last.addr + last.size != heapBase_ + heapCursor_) break;
        heapCursor_ -= last.size;
        freeBlocks_.pop_back();
    }
}

// ─── Resolve ──────────────────────────────────────────────────────────────────

uint64_t SapShims::Resolve(std::string_view name) {
    std::string key(name);
    auto it = symbols_.find(key);
    if (it != symbols_.end()) return it->second;

    // CoreFP real exports
    auto ce = coreExports_.find(key);
    if (ce != coreExports_.end()) { symbols_[key] = ce->second; return ce->second; }

    // Unknown → zero-return stub
    return AddFunction(key, [this, key]() {
        if (traceUnknown_)
            std::fprintf(stderr, "[shim] unimplemented import %s -> 0\n", key.c_str());
        SetResult(0);
    });
}

// ─── extra dylibs ─────────────────────────────────────────────────────────────

void SapShims::RegisterDylib(const std::string& path,
                             std::unordered_map<std::string, uint64_t> exports) {
    auto it = dylibs_.find(path);
    if (it != dylibs_.end()) { it->second.exports = std::move(exports); return; }
    dylibs_[path] = Dylib{ nextDylibHandle_++, std::move(exports) };
}

// ─── virtual filesystem helpers ───────────────────────────────────────────────

void SapShims::SetVirtualFiles(VirtualFiles files, std::set<std::string> dirs) {
    vfsFiles_.clear();
    vfsDirs_.clear();
    for (auto& [p, d] : files) vfsFiles_[NormalizePath(p)] = std::move(d);
    for (auto& p : dirs)       vfsDirs_.insert(NormalizePath(p));
    openFiles_.clear();
    fsRefs_.clear();
}

/*static*/ std::string SapShims::NormalizePath(std::string p) {
    // Collapse "//" and "/./", drop a trailing '/'. Guest paths are absolute
    // and never contain "..", so no further canonicalisation is needed.
    std::string out;
    out.reserve(p.size());
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i] == '/' && !out.empty() && out.back() == '/') continue;
        if (p[i] == '.' && !out.empty() && out.back() == '/' &&
            (i + 1 == p.size() || p[i + 1] == '/')) { ++i; continue; }
        out += p[i];
    }
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
}

void SapShims::WriteStat(uint64_t addr, bool isDir, uint64_t size) {
    // Darwin x86-64 struct stat (_DARWIN_FEATURE_64_BIT_INODE), 144 bytes:
    //   +0 dev(i32) +4 mode(u16) +6 nlink(u16) +8 ino(u64) +16 uid +20 gid
    //   +24 rdev  +32/+48/+64/+80 a/m/c/birth timespec  +96 size(i64)
    //   +104 blocks(i64) +112 blksize(i32) +116 flags +120 gen ...
    uint8_t st[144] = {};
    uint32_t dev   = 0x01000004;
    uint16_t mode  = isDir ? 0040755 : 0100644;
    uint16_t nlink = 1;
    uint64_t ino   = 0x1000 + (std::hash<uint64_t>{}(size) & 0xFFFF);
    uint32_t uid   = 501, gid = 20;
    int64_t  now   = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch()).count());
    int64_t  sz    = isDir ? 102 : static_cast<int64_t>(size);
    int64_t  blocks = (sz + 511) / 512;
    int32_t  blksize = 4096;
    std::memcpy(st + 0,  &dev,   4);
    std::memcpy(st + 4,  &mode,  2);
    std::memcpy(st + 6,  &nlink, 2);
    std::memcpy(st + 8,  &ino,   8);
    std::memcpy(st + 16, &uid,   4);
    std::memcpy(st + 20, &gid,   4);
    for (int off : {32, 48, 64, 80}) std::memcpy(st + off, &now, 8);
    std::memcpy(st + 96,  &sz,      8);
    std::memcpy(st + 104, &blocks,  8);
    std::memcpy(st + 112, &blksize, 4);
    GuestWrite(addr, st, sizeof st);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Memory services (exact port of shim_memory.go)
// ═══════════════════════════════════════════════════════════════════════════

void SapShims::RegisterMemoryServices() {
    // NOTE: All Apple dylib exports begin with '_' — this is the Mach-O convention.
    AddFunction("_malloc", [this]() {
        SetResult(HeapAlloc(Arg(0)));
    });
    AddFunction("_malloc_good_size", [this]() {
        uint64_t sz = Arg(0);
        SetResult(AlignUp(std::max(sz, uint64_t(1)), 16));
    });
    AddFunction("_malloc_size", [this]() {
        auto it = allocations_.find(Arg(0));
        SetResult(it != allocations_.end() ? it->second.reserved : 0);
    });
    AddFunction("_calloc", [this]() {
        uint64_t count = Arg(0), size = Arg(1);
        uint64_t total = count * size;
        uint64_t addr  = HeapAlloc(total);
        if (total) {
            std::vector<uint8_t> z(total, 0);
            GuestWrite(addr, z.data(), total);
        }
        SetResult(addr);
    });
    AddAliases({"_realloc", "_reallocf"}, [this]() {
        SetResult(HeapRealloc(Arg(0), Arg(1)));
    });
    AddFunction("_free", [this]() {
        uint64_t ptr = Arg(0);
        if (ptr) HeapFree(ptr);
        SetResult(0);
    });

    // memcpy / memmove — identical behaviour for us (single-threaded, no overlap issues)
    AddAliases({"_memcpy", "_memmove"}, [this]() {
        uint64_t dst = Arg(0), src = Arg(1), n = Arg(2);
        if (n) {
            std::vector<uint8_t> buf(n);
            GuestRead(src, buf.data(), n);
            GuestWrite(dst, buf.data(), n);
        }
        SetResult(dst);
    });
    AddFunction("_memset", [this]() {
        uint64_t dst = Arg(0); uint8_t c = static_cast<uint8_t>(Arg(1)); uint64_t n = Arg(2);
        if (n) { std::vector<uint8_t> buf(n, c); GuestWrite(dst, buf.data(), n); }
        SetResult(dst);
    });
    AddFunction("___bzero", [this]() {  // triple underscore (Darwin mangling)
        uint64_t dst = Arg(0), n = Arg(1);
        if (n) { std::vector<uint8_t> z(n, 0); GuestWrite(dst, z.data(), n); }
        SetResult(dst);
    });
    // __memcpy_chk(dst, src, len, dstlen) — check len <= dstlen, then copy
    AddFunction("___memcpy_chk", [this]() {
        uint64_t dst = Arg(0), src = Arg(1), len = Arg(2), cap = Arg(3);
        if (len > cap) throw std::runtime_error("___memcpy_chk: len > cap");
        if (len) { std::vector<uint8_t> buf(len); GuestRead(src, buf.data(), len); GuestWrite(dst, buf.data(), len); }
        SetResult(dst);
    });
    // __memset_chk(dst, c, len, dstlen)
    AddFunction("___memset_chk", [this]() {
        uint64_t dst = Arg(0); uint8_t c = static_cast<uint8_t>(Arg(1));
        uint64_t len = Arg(2), cap = Arg(3);
        if (len > cap) throw std::runtime_error("___memset_chk: len > cap");
        if (len) { std::vector<uint8_t> buf(len, c); GuestWrite(dst, buf.data(), len); }
        SetResult(dst);
    });
    AddFunction("_memcmp", [this]() {
        uint64_t a = Arg(0), b = Arg(1), n = Arg(2);
        if (!n) { SetResult(0); return; }
        std::vector<uint8_t> ba(n), bb(n);
        GuestRead(a, ba.data(), n); GuestRead(b, bb.data(), n);
        SetResult(static_cast<uint64_t>(static_cast<int64_t>(
            std::memcmp(ba.data(), bb.data(), n))));
    });
    AddFunction("_strcmp", [this]() {
        std::string a = GuestReadCString(Arg(0));
        std::string b = GuestReadCString(Arg(1));
        SetResult(static_cast<uint64_t>(static_cast<int64_t>(
            std::memcmp(a.data(), b.data(), std::min(a.size(), b.size()) + 1))));
    });
    AddFunction("_strncmp", [this]() {
        uint64_t la = Arg(0), lb = Arg(1), n = Arg(2);
        // Page-safe comparison matching Go implementation
        for (uint64_t off = 0; off < n; ) {
            uint64_t chunk = std::min({n - off,
                                        uint64_t(0x1000) - (la + off) % 0x1000,
                                        uint64_t(0x1000) - (lb + off) % 0x1000});
            std::vector<uint8_t> a(chunk), b(chunk);
            GuestRead(la + off, a.data(), chunk);
            GuestRead(lb + off, b.data(), chunk);
            for (size_t i = 0; i < chunk; ++i) {
                if (a[i] != b[i]) { SetResult(uint64_t(int64_t(int(a[i]) - int(b[i])))); return; }
                if (a[i] == 0)    { SetResult(0); return; }
            }
            off += chunk;
        }
        SetResult(0);
    });
    AddFunction("_strlen", [this]() {
        SetResult(GuestReadCString(Arg(0)).size());
    });
}

// ═══════════════════════════════════════════════════════════════════════════
//  Platform services (exact port of shim_platform.go)
// ═══════════════════════════════════════════════════════════════════════════

void SapShims::RegisterPlatformServices() {
    // ── returnZero group ──────────────────────────────────────────────────────
    AddAliases({
        "_CFBundleGetMainBundle", "_CFDataGetBytePtr", "_CFDataGetLength",
        "_CFStringGetLength", "_CFStringGetMaximumSizeForEncoding",
        "_CFUUIDCreateString", "_IORegistryEntryFromPath",
        "_IORegistryEntrySearchCFProperty", "_IOServiceMatching",
        "_getenv", "_pthread_self",
        "_getuid",                            // 0 = root (matches Majd's returnZero)
        "_CFBundleCopyResourcesDirectoryURL", // NULL URL → CoreFP falls back to ./CoreFP.icxs
        // CoreADI /Users/Shared/adi setup: permissions + Time-Machine exclusion.
        // All no-ops in our VFS (Majd returnZero's these).
        "_umask", "_chmod", "_fchmod",
        "_CSBackupSetItemExcluded", "_CSBackupIsItemExcluded",
        "_CFURLCopyResourcePropertyForKey", "_CFURLSetResourcePropertyForKey",
    }, [this]() { SetResult(0); });

    // ── returnFakeHandle group ────────────────────────────────────────────────
    AddAliases({
        "_CFDictionaryGetValue", "_DADiskCopyDescription",
        "_DADiskCreateFromBSDName", "_DASessionCreate",
        "_IORegistryEntryCreateCFProperty",
        // Catalina CoreFP looks up its own bundle during GlobalInit; hand back a
        // non-NULL handle so it takes the "bundle found" path and reveals which
        // bundle method it calls next (instead of silently skipping it on NULL).
        "_CFBundleGetBundleWithIdentifier",
        // CoreADI builds a CFURL for /Users/Shared/adi; it uses the handle opaquely
        // (actual file I/O goes through raw-path stat/open). Non-NULL = Majd's path.
        "_CFURLCreateFromFileSystemRepresentation",
    }, [this]() { SetResult(kFakeHandle); });

    // ── returnZero (release/mutex) group ──────────────────────────────────────
    AddAliases({
        "_CFRelease", "_IOObjectRelease",
        "_pthread_mutex_lock", "_pthread_mutex_unlock",
        "_pthread_rwlock_init",   "_pthread_rwlock_init$UNIX2003",
        "_pthread_rwlock_destroy","_pthread_rwlock_destroy$UNIX2003",
        "_pthread_rwlock_rdlock", "_pthread_rwlock_rdlock$UNIX2003",
        "_pthread_rwlock_unlock", "_pthread_rwlock_unlock$UNIX2003",
        "_pthread_rwlock_wrlock", "_pthread_rwlock_wrlock$UNIX2003",
    }, [this]() { SetResult(0); });

    // ── returnMinusOne group ───────────────────────────────────────────────────
    AddAliases({
        "_fcntl", "_fcntl$UNIX2003",
        "_statfs", "_statfs$INODE64",
    }, [this]() { SetResult(UINT64_MAX); });

    // ── abort group ───────────────────────────────────────────────────────────
    AddAliases({"_abort", "___stack_chk_fail", "dyld_stub_binder"},
               []() { throw std::runtime_error("guest aborted"); });

    // ── __chkstk_darwin — stack probe ──────────────────────────────────────────
    // Modern clang (Catalina+ toolchain) emits a call to ____chkstk_darwin in the
    // prologue of functions with large stack frames. The ABI is non-standard:
    //     mov  $frame_size, %eax
    //     call ____chkstk_darwin   ; probes the frame's pages, PRESERVES %rax
    //     sub  %rax, %rsp          ; caller subtracts the frame size afterwards
    // The default "unimplemented import" handler does SetResult(0), which zeroes
    // %rax → the caller then does `sub $0, %rsp`, the frame collapses to nothing,
    // locals overwrite the caller's frame/return address, and FairPlay's
    // GlobalInit comes back -42076. The 10.9 binaries predate __chkstk_darwin, so
    // this only bites on the Catalina (AMS/CoreFP) asset set.
    //
    // Our guest stack is fully pre-mapped (kStackBase..kStackEnd, UC_PROT_ALL) —
    // no guard page, no lazy growth — so there is nothing to probe. The only
    // requirement is to return WITHOUT touching any register. An empty handler
    // does exactly that: no SetResult → %rax (and everything else) is preserved.
    AddAliases({"____chkstk_darwin", "___chkstk_darwin"}, []() { /* no-op: preserve %rax */ });

    // ── CFString ──────────────────────────────────────────────────────────────
    AddFunction("_CFStringCreateWithCString", [this]() {
        std::string val = GuestReadCString(Arg(1)); // arg0=allocator, arg1=cstr
        if (val == kKeySerial || val == kKeyUUID || val == kKeyBoard)
            SetResult(kFakeHandle);
        else
            SetResult(0);
    });
    // Return the input C-string pointer itself as the CFString "handle", so a
    // later CFStringGetCString can read the original string back. Returning NULL
    // here (the old behaviour) drops the string FairPlay round-trips through a
    // NoCopy CFString during GlobalInit → the readback is empty → -42408.
    AddFunction("_CFStringCreateWithCStringNoCopy", [this]() { SetResult(Arg(1)); });
    AddFunction("_CFStringGetCString", [this]() {
        uint64_t handle = Arg(0), buf = Arg(1), cap = Arg(2);
        if (!buf || !cap) { SetResult(0); return; }
        // The handle is the char* pointer handed back by …NoCopy above; read the
        // original string from it (NULL / sentinel handle → empty string).
        std::string value;
        if (handle != 0 && handle != kFakeHandle)
            value = GuestReadCString(handle);
        std::string enc = value;
        enc.push_back('\0');
        if (enc.size() > cap) { SetResult(0); return; }
        GuestWrite(buf, enc.data(), enc.size());
        SetResult(1);
    });

    // ── IOKit iterator simulation ─────────────────────────────────────────────
    AddFunction("_IOIteratorNext", [this]() {
        ++iterator_;
        SetResult(iterator_ % 2);
    });
    AddFunction("_IORegistryEntryGetParentEntry", [this]() {
        uint64_t parent = Arg(2);
        if (!parent) throw std::runtime_error("parent output is null");
        GuestWrite32(parent, UINT32_MAX);
        SetResult(0);
    });
    AddFunction("_IOServiceGetMatchingServices", [this]() {
        uint64_t iter = Arg(2);
        if (!iter) throw std::runtime_error("iterator output is null");
        iterator_ = 0;
        GuestWrite32(iter, UINT32_MAX);
        SetResult(0);
    });
    AddFunction("_IOServiceGetMatchingService", [this]() {
        SetResult(UINT32_MAX);
    });

    // ── OSAtomic ─────────────────────────────────────────────────────────────
    AddFunction("_OSAtomicCompareAndSwap32Barrier", [this]() {
        uint32_t oldVal = static_cast<uint32_t>(Arg(0));
        uint32_t newVal = static_cast<uint32_t>(Arg(1));
        uint64_t addr   = Arg(2);
        uint32_t cur    = GuestRead32(addr);
        if (cur != oldVal) { SetResult(0); return; }
        GuestWrite32(addr, newVal);
        SetResult(1);
    });

    // ── errno ─────────────────────────────────────────────────────────────────
    // errno cell: 8 bytes (matches Go: make([]byte, 8))
    std::vector<uint8_t> errnoZero(8, 0);
    errnoCell_ = AddData("guest.errno", errnoZero.data(), 8);
    AddFunction("___error", [this]() { SetResult(errnoCell_); });

    // ── stack guard ───────────────────────────────────────────────────────────
    static const uint8_t kGuard[8] = {0xA5, 0x71, 0x3C, 0xD9, 0x86, 0x42, 0xEF, 0x10};
    AddData("___stack_chk_guard", kGuard, 8);

    // ── CF constant data cells (8 bytes each) ─────────────────────────────────
    uint8_t z8[8] = {};
    AddData("_kCFAllocatorDefault",          z8, 8);
    AddData("_kCFAllocatorNull",             z8, 8);
    AddData("_kDADiskDescriptionVolumeUUIDKey", z8, 8);
    AddData("_kIOMasterPortDefault",         z8, 8);

    // ── arc4random ────────────────────────────────────────────────────────────
    AddFunction("_arc4random", [this]() {
        uint32_t v = 0;
        // Use cryptographic random matching Go's crypto/rand.Read
        std::random_device rd;
        v = rd();
        SetResult(v);
    });

    // ── dlopen / dlsym ────────────────────────────────────────────────────────
    AddFunction("_dlopen", [this]() {
        std::string path = GuestReadCString(Arg(0));
        uint64_t    handle;
        const char* how;
        if (path == kCoreFPDlPath) {
            // CoreFP uses a sentinel handle; its symbols resolve via coreExports_
            // (the dlsym fallback), NOT via a registered dylib.
            handle = kFakeHandle; how = "CoreFP-sentinel";
        } else {
            auto it = dylibs_.find(path);
            handle = (it != dylibs_.end()) ? it->second.handle : 0;
            how    = (it != dylibs_.end()) ? "dylib" : "NULL";
        }
        if (traceUnknown_)
            std::fprintf(stderr, "[dlopen] %s -> %#llx (%s)\n",
                         path.c_str(), (unsigned long long)handle, how);
        SetResult(handle);
    });
    AddFunction("_dlsym", [this]() {
        // arg0=handle, arg1=name — prepend '_' (Mach-O symbol convention)
        uint64_t    handle = Arg(0);
        std::string name   = "_" + GuestReadCString(Arg(1));
        uint64_t    addr   = 0;
        const char* src    = "NULL";
        bool        matched = false;
        for (auto& [path, lib] : dylibs_) {
            if (lib.handle != handle) continue;
            matched = true;
            auto e = lib.exports.find(name);
            if (e != lib.exports.end()) { addr = e->second; src = "dylib"; }
            else                        { src = "dylib-miss"; }
            break;
        }
        if (!matched) {
            auto it = coreExports_.find(name);
            if (it != coreExports_.end()) { addr = it->second; src = "coreExports"; }
        }
        if (traceUnknown_)
            std::fprintf(stderr, "[dlsym] h=%#llx %s -> %#llx (%s)\n",
                         (unsigned long long)handle, name.c_str(),
                         (unsigned long long)addr, src);
        SetResult(addr);
    });

    // ── gettimeofday ──────────────────────────────────────────────────────────
    AddFunction("_gettimeofday", [this]() {
        uint64_t tvAddr = Arg(0), tzAddr = Arg(1);
        auto now = std::chrono::system_clock::now();
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
        auto usecs = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count() % 1'000'000;
        // TEST HOOK: pin wall-clock to IPATOOL_FAKE_EPOCH (unix seconds) if set.
        // Lets us check whether Catalina CoreFP's init rejects an expired
        // certificate/credential (2019 assets run in 2026) without a rebuild.
        if (const char* fe = std::getenv("IPATOOL_FAKE_EPOCH"); fe && *fe) {
            secs  = static_cast<long long>(std::strtoll(fe, nullptr, 10));
            usecs = 0;
            if (traceUnknown_)
                std::fprintf(stderr, "[time] gettimeofday pinned to epoch %lld\n", (long long)secs);
        }
        if (tvAddr) {
            uint8_t tv[16] = {};
            uint64_t s64 = static_cast<uint64_t>(secs);
            uint32_t u32 = static_cast<uint32_t>(usecs);
            std::memcpy(tv,     &s64, 8);
            std::memcpy(tv + 8, &u32, 4);
            GuestWrite(tvAddr, tv, 16);
        }
        if (tzAddr) {
            uint8_t tz[8] = {};
            GuestWrite(tzAddr, tz, 8);
        }
        SetResult(0);
    });

    // ── objc_msgSend ──────────────────────────────────────────────────────────
    AddFunction("_objc_msgSend", [this]() {
        std::string sel = GuestReadCString(Arg(1));
        SetResult(sel == kKeyedMsg ? kFakeHandle : 0);
    });

    // ── open / read / write / stat … (CoreFP.icxs + virtual filesystem) ──────
    RegisterFileServices();

    // ── pthread_once ─────────────────────────────────────────────────────────
    // When control != 0: mark done, push initializer as fake return address
    // so when this shim's RET fires, execution goes to initializer.
    // Trampoline: forces EAX=0 then returns to the real caller. pthread_once must
    // return 0 to its caller regardless of what the initializer leaves in EAX;
    // without this, the initializer's last result leaks out and callers that do
    // `test eax,eax` after pthread_once (e.g. AMS _XtCqEf5X) wrongly see failure.
    uint64_t onceRet0 = AddFunction("$pthread_once_ret0", [this]() { SetResult(0); });

    AddFunction("_pthread_once", [this, onceRet0]() {
        uint64_t control     = Arg(0);
        uint64_t initializer = Arg(1);

        uint64_t value = GuestRead64(control);
        if (value == 0) { SetResult(0); return; }   // already initialized

        GuestWrite64(control, 0);  // mark as done

        // Guest did `call pthread_once`, so [rsp] = real caller. Build a stack so
        // control flows: this stub's RET → initializer → (its RET) → onceRet0
        // trampoline (sets EAX=0) → (its RET) → real caller.
        uint64_t rsp = 0;
        UC_CHECK(uc_reg_read(uc_, UC_X86_REG_RSP, &rsp), "read RSP");
        // caller already sits at [rsp]; after rsp-=16 it lands at [rsp+16].
        rsp -= 16;
        GuestWrite64(rsp,     initializer);  // RET here first
        GuestWrite64(rsp + 8, onceRet0);     // then the EAX=0 trampoline
        UC_CHECK(uc_reg_write(uc_, UC_X86_REG_RSP, &rsp), "write RSP");

        SetResult(0);
    });

    // ── _get_mac_address — returns actual machine MAC, NOT CommerceCore's IOKit impl ──
    AddFunction("_get_mac_address", [this]() {
        if (macAddress_.empty()) {
            SetResult(0);
            return;
        }
        // Format MAC for debug output
        char macStr[32] = {};
        for (size_t i = 0; i < macAddress_.size() && i < 6; ++i)
            snprintf(macStr + i*3, 4, "%02X%s",
                     macAddress_[i], i < macAddress_.size()-1 ? ":" : "");

        uint64_t bufAddr = HeapAlloc(macAddress_.size() + 1);
        GuestWrite(bufAddr, macAddress_.data(), macAddress_.size());
        uint8_t nul = 0;
        GuestWrite(bufAddr + macAddress_.size(), &nul, 1);
        SetResult(bufAddr);
    });

    // ── Gestalt(OSType selector, SInt32* response) ────────────────────────────
    // CoreFP asks for the OS version while importing a keybag. Answer as the
    // OS X 10.9.5 the emulated binaries come from.
    AddFunction("_Gestalt", [this]() {
        uint32_t sel   = static_cast<uint32_t>(Arg(0));
        uint64_t resp  = Arg(1);
        int32_t  value = 0;
        bool     known = true;
        switch (sel) {
            case 0x73797376: value = 0x1095; break;   // 'sysv' — BCD 10.9.5
            case 0x73797331: value = 10;     break;   // 'sys1' — major
            case 0x73797332: value = 9;      break;   // 'sys2' — minor
            case 0x73797333: value = 5;      break;   // 'sys3' — bugfix
            default:         known = false;  break;
        }
        if (traceUnknown_)
            std::fprintf(stderr, "[shim] Gestalt('%c%c%c%c')%s\n",
                         char(sel >> 24), char(sel >> 16), char(sel >> 8), char(sel),
                         known ? "" : " -> gestaltUndefSelectorErr");
        if (resp) GuestWrite32(resp, static_cast<uint32_t>(value));
        // gestaltUndefSelectorErr = -5551
        SetResult(known ? 0 : static_cast<uint64_t>(static_cast<int64_t>(-5551)));
    });

    // ── sysctl / sysctlbyname ─────────────────────────────────────────────────
    AddFunction("_sysctl",       [this]() { SetResult(UINT64_MAX); });
    AddFunction("_sysctlbyname", [this]() {
        uint64_t lenAddr = Arg(2);
        if (lenAddr) GuestWrite64(lenAddr, 0);
        SetResult(0);
    });

    // ── sysconf ────────────────────────────────────────────────────────────────
    // Catalina CoreFP queries the page size (to round mmap lengths) before
    // allocating scratch buffers. Returning 0 (the default stub) breaks that math.
    AddFunction("_sysconf", [this]() {
        switch (static_cast<int>(Arg(0))) {
            case 29: SetResult(0x1000);  return;  // _SC_PAGESIZE / _SC_PAGE_SIZE
            case 57: case 58: SetResult(1); return; // _SC_NPROCESSORS_CONF/_ONLN
            default: SetResult(0); return;
        }
    });

    // ── mmap / munmap ───────────────────────────────────────────────────────────
    // Catalina CoreFP mmap()s its scratch/working buffers instead of malloc()ing
    // them (then memset_chk's the region). The default stub returned 0, so the
    // memset wrote through a null pointer → UC_ERR_WRITE_UNMAPPED. Back the
    // mapping with the guest heap: HeapAlloc hands out zero-filled, already-mapped
    // RW memory, which satisfies MAP_ANON's zero-fill contract for free. A
    // file-backed mapping (fd == CoreFP.icxs) is materialised by copying the blob.
    //   mmap(addr, len, prot, flags, fd, offset)
    AddAliases({"_mmap", "_mmap$UNIX2003"}, [this]() {
        uint64_t len = Arg(1);
        int      fd  = static_cast<int>(static_cast<int32_t>(Arg(4)));
        uint64_t off = Arg(5);
        if (len == 0 || len > kMaxGuestTransfer) { SetResult(UINT64_MAX); return; } // MAP_FAILED
        uint64_t addr = HeapAlloc(len);
        if (fd == static_cast<int>(kCoreFPFile) && !icxs_.empty()) {
            size_t avail = off < icxs_.size() ? icxs_.size() - static_cast<size_t>(off) : 0;
            size_t n     = std::min<size_t>(avail, static_cast<size_t>(len));
            if (n) GuestWrite(addr, icxs_.data() + static_cast<size_t>(off), n);
        }
        SetResult(addr);
    });
    // Free only exact mmap() allocations; tolerate partial/unknown unmaps so a
    // sub-range munmap can't throw "free unknown pointer".
    AddAliases({"_munmap", "_munmap$UNIX2003"}, [this]() {
        uint64_t addr = Arg(0);
        if (allocations_.count(addr)) HeapFree(addr);
        SetResult(0);
    });

    // ── NSVersionOfRunTimeLibrary ───────────────────────────────────────────────
    // Returns a dylib's Mach-O current_version (major<<16|minor<<8|patch), or -1 if
    // not loaded. AMS version-gates on it (e.g. cmp eax, 0x04E40000 == 1252.0.0).
    // Log which library is queried so we can decide what version to report; return
    // 0 for now (conservative "old" branch — kbsync works on it).
    AddFunction("_NSVersionOfRunTimeLibrary", [this]() {
        std::string name = GuestReadCString(Arg(0));
        // DELIBERATELY report 0 (old), NOT the real Catalina libSystem 1281.100.1.
        // AMS gates on "System" >= 0x04E40000 (1252 ≈ 10.13): the modern branch
        // talks to a daemon via Mach IPC (mig_get_reply_port / voucher_mach_msg_set
        // / mach_msg), which we don't emulate off-device. Reporting an old version
        // forces the in-process path — the one on which kbsync/SAP actually work.
        if (traceUnknown_)
            std::fprintf(stderr, "[nsver] NSVersionOfRunTimeLibrary(\"%s\") -> 0 (force in-process)\n",
                         name.c_str());
        SetResult(0);
    });
}

// ═══════════════════════════════════════════════════════════════════════════
//  File services — CoreFP.icxs (read-only, fd 3) + in-memory virtual FS
// ═══════════════════════════════════════════════════════════════════════════

void SapShims::RegisterFileServices() {
    // Darwin <fcntl.h> / <errno.h> values
    static constexpr uint32_t kOAccMode = 0x0003, kOAppend = 0x0008,
                              kOCreat   = 0x0200, kOTrunc  = 0x0400, kOExcl = 0x0800;
    static constexpr uint32_t kENOENT = 2, kEBADF = 9, kEEXIST = 17,
                              kENOTDIR = 20, kEISDIR = 21, kEINVAL = 22;
    static constexpr int16_t  kFnfErr = -43;   // Carbon "file not found"

    AddAliases({"_open", "_open$UNIX2003", "_open$NOCANCEL$UNIX2003"}, [this]() {
        std::string raw  = GuestReadCString(Arg(0));
        uint32_t    flag = static_cast<uint32_t>(Arg(1));

        // Serve the CoreFP.icxs credential blob regardless of the relative path
        // the loader uses: 10.9 CoreFP opens "./../CoreFP.icxs", Catalina CoreFP
        // opens "./CoreFP.icxs". Match on the basename so both hit the in-memory
        // blob (fd = kCoreFPFile) instead of falling through to the VFS → ENOENT.
        auto isIcxs = [](const std::string& s) {
            static const std::string suf = "CoreFP.icxs";
            return s.size() >= suf.size() &&
                   s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
        };
        if (raw == kIcxsPath || isIcxs(raw)) {
            icxsOffset_ = 0;
            if (traceUnknown_)
                std::fprintf(stderr, "[icxs] open(%s) -> fd %llu, blob %zu bytes\n",
                             raw.c_str(), (unsigned long long)kCoreFPFile, icxs_.size());
            SetResult(kCoreFPFile);
            return;
        }

        std::string path = NormalizePath(raw);
        if (traceUnknown_)
            std::fprintf(stderr, "[shim] open(%s, %#x)%s\n", path.c_str(), flag,
                         VfsExists(path) ? "" : VfsWritable(path) ? " [new]" : " [outside vfs]");
        if (IsVfsDir(path)) {
            if ((flag & kOAccMode) != 0) { SetErrno(kEISDIR); SetResult(UINT64_MAX); return; }
        } else if (!vfsFiles_.count(path)) {
            if (!(flag & kOCreat) || !VfsWritable(path)) { SetErrno(kENOENT); SetResult(UINT64_MAX); return; }
            vfsFiles_[path] = {};
        } else if ((flag & kOCreat) && (flag & kOExcl)) {
            SetErrno(kEEXIST); SetResult(UINT64_MAX); return;
        }
        if ((flag & kOTrunc) && (flag & kOAccMode) != 0) vfsFiles_[path].clear();

        uint64_t fd = nextFd_++;
        openFiles_[fd] = OpenFile{ path, 0, (flag & kOAppend) != 0 };
        SetResult(fd);
    });

    AddAliases({"_read", "_read$UNIX2003", "_read$NOCANCEL$UNIX2003"}, [this]() {
        uint64_t fd = Arg(0), buf = Arg(1), req = Arg(2);
        if (fd == kCoreFPFile) {
            size_t rem   = icxs_.size() - icxsOffset_;
            size_t nread = std::min(rem, static_cast<size_t>(req));
            if (nread) GuestWrite(buf, icxs_.data() + icxsOffset_, nread);
            if (traceUnknown_)
                std::fprintf(stderr, "[icxs] read req=%llu off=%zu -> %zu (rem now %zu)\n",
                             (unsigned long long)req, icxsOffset_, nread, rem - nread);
            icxsOffset_ += nread;
            SetResult(nread);
            return;
        }
        auto it = openFiles_.find(fd);
        if (it == openFiles_.end()) { SetErrno(kEBADF); SetResult(UINT64_MAX); return; }
        auto& data = vfsFiles_[it->second.path];
        uint64_t pos = std::min<uint64_t>(it->second.pos, data.size());
        uint64_t n   = std::min<uint64_t>(req, data.size() - pos);
        if (n > kMaxGuestTransfer) throw std::runtime_error("read: transfer too large");
        if (n) GuestWrite(buf, data.data() + pos, n);
        it->second.pos = pos + n;
        SetResult(n);
    });

    AddAliases({"_write", "_write$UNIX2003", "_write$NOCANCEL$UNIX2003"}, [this]() {
        uint64_t fd = Arg(0), buf = Arg(1), len = Arg(2);
        auto it = openFiles_.find(fd);
        if (it == openFiles_.end()) {
            // stdout/stderr and anything else: swallow silently
            SetResult(fd <= 2 ? len : UINT64_MAX);
            if (fd > 2) SetErrno(kEBADF);
            return;
        }
        if (len > kMaxGuestTransfer) throw std::runtime_error("write: transfer too large");
        auto& data = vfsFiles_[it->second.path];
        uint64_t pos = it->second.append ? data.size() : it->second.pos;
        if (data.size() < pos + len) data.resize(pos + len);
        if (len) GuestRead(buf, data.data() + pos, len);
        it->second.pos = pos + len;
        SetResult(len);
    });

    AddFunction("_lseek", [this]() {
        uint64_t fd = Arg(0); int64_t off = static_cast<int64_t>(Arg(1));
        int whence  = static_cast<int>(Arg(2));
        auto it = openFiles_.find(fd);
        if (it == openFiles_.end()) { SetErrno(kEBADF); SetResult(UINT64_MAX); return; }
        int64_t base = whence == 0 ? 0
                     : whence == 1 ? static_cast<int64_t>(it->second.pos)
                     : whence == 2 ? static_cast<int64_t>(vfsFiles_[it->second.path].size())
                     : -1;
        if (base < 0 || base + off < 0) { SetErrno(kEINVAL); SetResult(UINT64_MAX); return; }
        it->second.pos = static_cast<uint64_t>(base + off);
        SetResult(it->second.pos);
    });

    AddFunction("_ftruncate", [this]() {
        auto it = openFiles_.find(Arg(0));
        if (it == openFiles_.end()) { SetErrno(kEBADF); SetResult(UINT64_MAX); return; }
        vfsFiles_[it->second.path].resize(Arg(1));
        SetResult(0);
    });

    AddAliases({"_close", "_close$UNIX2003", "_close$NOCANCEL$UNIX2003"}, [this]() {
        openFiles_.erase(Arg(0));   // fd 3 (icxs) and unknown fds: plain success
        SetResult(0);
    });

    AddAliases({"_fsync", "_fsync$UNIX2003"}, [this]() { SetResult(0); });
    // Single-threaded guest: every advisory lock is granted immediately
    // (FairPlay takes one on "SC Info/.sid.lockFile" around keybag writes).
    AddAliases({"_lockf", "_lockf$UNIX2003", "_flock"}, [this]() { SetResult(0); });

    AddAliases({"_fstat$INODE64", "_fstat"}, [this]() {
        uint64_t fd = Arg(0), st = Arg(1);
        auto it = openFiles_.find(fd);
        if (it == openFiles_.end()) { SetErrno(kEBADF); SetResult(UINT64_MAX); return; }
        bool dir = IsVfsDir(it->second.path) != 0;
        WriteStat(st, dir, dir ? 0 : vfsFiles_[it->second.path].size());
        SetResult(0);
    });

    AddAliases({"_lstat$INODE64", "_stat$INODE64", "_lstat", "_stat"}, [this]() {
        std::string path = NormalizePath(GuestReadCString(Arg(0)));
        uint64_t st = Arg(1);
        if (traceUnknown_)
            std::fprintf(stderr, "[shim] stat(%s)%s\n", path.c_str(), VfsExists(path) ? "" : " -> ENOENT");
        if (IsVfsDir(path))       { WriteStat(st, true, 0); SetResult(0); return; }
        auto it = vfsFiles_.find(path);
        if (it != vfsFiles_.end())      { WriteStat(st, false, it->second.size()); SetResult(0); return; }
        SetErrno(kENOENT);
        SetResult(UINT64_MAX);
    });

    AddFunction("_mkdir", [this]() {
        std::string path = NormalizePath(GuestReadCString(Arg(0)));
        if (traceUnknown_) std::fprintf(stderr, "[shim] mkdir(%s)\n", path.c_str());
        if (VfsExists(path))    { SetErrno(kEEXIST); SetResult(UINT64_MAX); return; }
        if (!VfsWritable(path)) { SetErrno(kENOENT); SetResult(UINT64_MAX); return; }
        vfsDirs_.insert(path);
        SetResult(0);
    });

    AddFunction("_rmdir", [this]() {
        std::string path = NormalizePath(GuestReadCString(Arg(0)));
        if (!vfsDirs_.erase(path)) { SetErrno(kENOENT); SetResult(UINT64_MAX); return; }
        SetResult(0);
    });

    AddFunction("_unlink", [this]() {
        std::string path = NormalizePath(GuestReadCString(Arg(0)));
        if (IsVfsDir(path))   { SetErrno(kEISDIR); SetResult(UINT64_MAX); return; }
        if (!vfsFiles_.erase(path)) { SetErrno(kENOENT); SetResult(UINT64_MAX); return; }
        SetResult(0);
    });

    AddFunction("_rename", [this]() {
        std::string from = NormalizePath(GuestReadCString(Arg(0)));
        std::string to   = NormalizePath(GuestReadCString(Arg(1)));
        auto it = vfsFiles_.find(from);
        if (it == vfsFiles_.end()) { SetErrno(kENOENT); SetResult(UINT64_MAX); return; }
        if (IsVfsDir(to))    { SetErrno(kENOTDIR); SetResult(UINT64_MAX); return; }
        auto data = std::move(it->second);
        vfsFiles_.erase(it);
        vfsFiles_[to] = std::move(data);
        for (auto& [fd, f] : openFiles_) if (f.path == from) f.path = to;
        SetResult(0);
    });

    // ── gethostuuid(uuid_t out, const struct timespec* wait) ──────────────────
    AddFunction("_gethostuuid", [this]() {
        uint64_t out = Arg(0);
        if (!out) { SetErrno(kEINVAL); SetResult(UINT64_MAX); return; }
        GuestWrite(out, hostUUID_.data(), hostUUID_.size());
        SetResult(0);
    });

    // ── Carbon File Manager (CoreServices) ────────────────────────────────────
    // FSPathMakeRef(const UInt8* path, FSRef* ref, Boolean* isDirectory)
    AddFunction("_FSPathMakeRef", [this]() {
        std::string path = NormalizePath(GuestReadCString(Arg(0)));
        uint64_t ref = Arg(1), isDir = Arg(2);
        if (!VfsExists(path)) { SetResult(static_cast<uint64_t>(static_cast<int64_t>(kFnfErr))); return; }
        uint64_t id = nextFsRef_++;
        fsRefs_[id] = path;
        if (ref) {
            uint8_t fsref[80] = {};          // FSRef is an opaque 80-byte blob
            std::memcpy(fsref, &id, 8);
            GuestWrite(ref, fsref, sizeof fsref);
        }
        if (isDir) { uint8_t d = IsVfsDir(path) ? 1 : 0; GuestWrite(isDir, &d, 1); }
        SetResult(0);
    });
    // Catalog info (Finder flags / dates) carries nothing CoreADI needs back;
    // report success and leave the caller's buffers untouched.
    AddAliases({"_FSGetCatalogInfo", "_FSSetCatalogInfo"}, [this]() { SetResult(0); });
}

