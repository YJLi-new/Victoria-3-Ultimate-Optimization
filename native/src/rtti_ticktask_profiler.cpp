#include "v3opt.h"
#include <cstdio>
#include <cstring>
#include <string>

namespace v3opt {

namespace {
// MSVC x64 RTTI structures (signature == 1 uses 32-bit image-base-relative RVAs)
struct TypeDescriptor {
    uint64_t pVFTable;
    uint64_t spare;
    char name[1];
};

struct CompleteObjectLocator {
    uint32_t signature;
    uint32_t offset;
    uint32_t cdOffset;
    int32_t pTypeDescriptor;
    int32_t pClassDescriptor;
    int32_t pSelf;
};

struct SectionSpan {
    uint32_t rva = 0;
    size_t size = 0;
};

bool FindSectionInImage(
    const uint8_t* base, size_t image_size, const char* sec_name, SectionSpan& out_span) {
    if (!base || image_size < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const size_t lfanew = static_cast<size_t>(dos->e_lfanew);
    if (lfanew + sizeof(IMAGE_NT_HEADERS64) > image_size) return false;

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const WORD num_sec = nt->FileHeader.NumberOfSections;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const auto* sec_end = reinterpret_cast<const uint8_t*>(sec + num_sec);
    if (sec_end > base + image_size) return false;

    for (WORD i = 0; i < num_sec; ++i, ++sec) {
        if (std::strncmp(reinterpret_cast<const char*>(sec->Name), sec_name, 8) == 0) {
            const uint32_t rva = sec->VirtualAddress;
            const size_t sz = static_cast<size_t>(sec->Misc.VirtualSize);
            if (rva >= image_size || sz > image_size - rva) return false;
            out_span = SectionSpan{rva, sz};
            return true;
        }
    }
    return false;
}

bool IsDirectTickTaskRttiName(const char* name) {
    if (!name) return false;
    // Exclude lambdas, std::_Func_impl wrappers, and registry/reflection wrappers while preserving
    // concrete non-template and template-parameterized TickTask classes (e.g., CTickTask_MoveFormations<...>).
    if (std::strstr(name, "lambda") != nullptr ||
        std::strstr(name, "_Func_impl") != nullptr ||
        std::strstr(name, "RegistryHelper") != nullptr ||
        std::strstr(name, "SAnyType") != nullptr) {
        return false;
    }
    if (std::strncmp(name, ".?AVCTickTask_", 14) == 0 ||
        std::strncmp(name, ".?AUCTickTask_", 14) == 0 ||
        std::strncmp(name, ".?AV?$CTickTask_", 16) == 0 ||
        std::strncmp(name, ".?AU?$CTickTask_", 16) == 0) {
        return true;
    }
    if ((std::strncmp(name, ".?AV", 4) == 0 || std::strncmp(name, ".?AU", 4) == 0) &&
        std::strstr(name, "@NTickTasks@@") != nullptr &&
        std::strstr(name, "?$") == nullptr) {
        return true;
    }
    return false;
}
} // namespace

std::vector<DiscoveredTickTask> DiscoverTickTaskVtablesFromImage(const uint8_t* base, size_t image_size) {
    std::vector<DiscoveredTickTask> out;
    if (!base || image_size < sizeof(IMAGE_DOS_HEADER)) return out;

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return out;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image_size) return out;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return out;
    }

    const uint64_t runtime_base = reinterpret_cast<uint64_t>(base);
    const uint64_t preferred_base = nt->OptionalHeader.ImageBase;

    SectionSpan text_span{}, rdata_span{}, data_span{};
    if (!FindSectionInImage(base, image_size, ".text", text_span) ||
        !FindSectionInImage(base, image_size, ".rdata", rdata_span) ||
        !FindSectionInImage(base, image_size, ".data", data_span)) {
        return out;
    }

    auto resolve_rva = [&](uint64_t raw_ptr, uint64_t& rva_out) -> bool {
        if (raw_ptr >= runtime_base && raw_ptr - runtime_base < image_size) {
            rva_out = raw_ptr - runtime_base;
            return true;
        }
        if (raw_ptr >= preferred_base && raw_ptr - preferred_base < image_size) {
            rva_out = raw_ptr - preferred_base;
            return true;
        }
        return false;
    };
    auto in_span = [](const SectionSpan& sp, uint64_t rva, size_t need) -> bool {
        return rva >= sp.rva && rva <= sp.rva + sp.size && need <= (sp.rva + sp.size - rva);
    };

    const auto* slots = reinterpret_cast<const uint64_t*>(base + rdata_span.rva);
    const size_t num_slots = rdata_span.size / sizeof(uint64_t);
    for (size_t i = 0; i + 3 <= num_slots; ++i) {
        uint64_t col_rva = 0;
        if (!resolve_rva(slots[i], col_rva)) continue;
        if (!in_span(rdata_span, col_rva, sizeof(CompleteObjectLocator))) continue;

        auto* col = reinterpret_cast<const CompleteObjectLocator*>(base + col_rva);
        if (col->signature != 1 || col->offset != 0) continue;
        if (col->pSelf <= 0 || static_cast<uint64_t>(col->pSelf) != col_rva) continue;
        if (col->pTypeDescriptor <= 0) continue;

        // Verify vtable slot[0] points to executable code inside .text
        uint64_t slot0_rva = 0;
        if (!resolve_rva(slots[i + 1], slot0_rva) || !in_span(text_span, slot0_rva, 1)) continue;

        const uint64_t td_rva = static_cast<uint64_t>(col->pTypeDescriptor);
        if (!in_span(data_span, td_rva, sizeof(TypeDescriptor))) continue;
        auto* td = reinterpret_cast<const TypeDescriptor*>(base + td_rva);

        // Bounded NUL-terminator check inside .data (prevents unbounded reads past section end)
        const uint64_t name_rva = td_rva + offsetof(TypeDescriptor, name);
        const size_t max_name_len = static_cast<size_t>((data_span.rva + data_span.size) - name_rva);
        const size_t cap = max_name_len < 512 ? max_name_len : 512;
        const size_t nlen = strnlen(td->name, cap);
        if (nlen == 0 || nlen == cap) continue;

        if (IsDirectTickTaskRttiName(td->name)) {
            const uint32_t vt_rva = rdata_span.rva + static_cast<uint32_t>((i + 1) * sizeof(uint64_t));
            out.push_back(DiscoveredTickTask{std::string(td->name, nlen), vt_rva, slots[i + 1], slots[i + 2]});
        }
    }
    return out;
}

std::vector<DiscoveredTickTask> DiscoverTickTaskVtables(HMODULE game_module) {
    if (!game_module) return {};
    auto* base = reinterpret_cast<const uint8_t*>(game_module);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        return {};
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return {};
    }
    return DiscoverTickTaskVtablesFromImage(base, static_cast<size_t>(nt->OptionalHeader.SizeOfImage));
}

bool DumpDiscoveredTickTasksCsv(const char* output_path, const std::vector<DiscoveredTickTask>& tasks) {
    if (!output_path) return false;
    FILE* f = nullptr;
    if (fopen_s(&f, output_path, "w") != 0 || !f) return false;
    std::fprintf(f, "index,mangled_rtti_name,vtable_rva,slot0_va,slot1_va\n");
    for (size_t i = 0; i < tasks.size(); ++i) {
        std::fprintf(
            f, "%zu,\"%s\",0x%08X,0x%016llX,0x%016llX\n",
            i,
            tasks[i].mangled_name.c_str(),
            tasks[i].vtable_rva,
            static_cast<unsigned long long>(tasks[i].slot0_va),
            static_cast<unsigned long long>(tasks[i].slot1_va));
    }
    std::fclose(f);
    return true;
}

} // namespace v3opt
