// V3Infra Isolated In-Memory Prototype Launcher
// Launches a single isolated child process (CREATE_SUSPENDED, NORMAL_PRIORITY_CLASS),
// binds it to a Windows Job Object with a hard process-memory ceiling (default 14,500 MiB)
// and KILL_ON_JOB_CLOSE, injects a DLL from the launcher's directory tree purely in memory
// via CreateRemoteThread(LoadLibraryW), resumes execution, and monitors host free RAM/Commit.
// NEVER modifies files inside the Victoria 3 installation directory.

#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <string>
#include <vector>

namespace {

std::wstring ToLower(std::wstring s) {
    for (auto& ch : s) {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    return s;
}

bool GetCanonicalPath(const std::wstring& in_path, std::wstring& out_path) {
    DWORD need = GetFullPathNameW(in_path.c_str(), 0, nullptr, nullptr);
    if (need == 0) return false;
    std::wstring buf(need, L'\0');
    DWORD got = GetFullPathNameW(in_path.c_str(), need, buf.data(), nullptr);
    if (got == 0 || got >= need) return false;
    buf.resize(got);
    out_path = std::move(buf);
    return true;
}

std::wstring QuoteArg(const std::wstring& arg) {
    if (arg.empty()) return L"\"\"";
    bool need_quotes = false;
    for (wchar_t c : arg) {
        if (c == L' ' || c == L'\t' || c == L'"') {
            need_quotes = true;
            break;
        }
    }
    if (!need_quotes) return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(c);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

bool VerifyRemoteModuleLoaded(DWORD pid, const std::wstring& dll_full_lower) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            std::wstring mod_full;
            if (GetCanonicalPath(me.szExePath, mod_full)) {
                if (ToLower(mod_full) == dll_full_lower) {
                    found = true;
                    break;
                }
            } else if (ToLower(me.szExePath) == dll_full_lower) {
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool QueryHostMemoryMb(double& avail_ram_mb, double& avail_commit_mb) {
    MEMORYSTATUSEX st{};
    st.dwLength = sizeof(st);
    if (!GlobalMemoryStatusEx(&st)) return false;
    avail_ram_mb = static_cast<double>(st.ullAvailPhys) / (1024.0 * 1024.0);
    avail_commit_mb = static_cast<double>(st.ullAvailPageFile) / (1024.0 * 1024.0);
    return true;
}

void PrintUsage() {
    std::fprintf(stderr,
        "Usage: v3_mem_launcher.exe --exe <path> --dll <path> "
        "[--play-mode] [--work-dir <dir>] "
        "[--mem-limit-mb 14500] [--min-ram-mb 2048] [--min-commit-mb 3072] "
        "[--timeout-s 300] [--require-lock] [--allow-any-dll-dir] -- [child args...]\n");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring exe_path;
    std::wstring dll_path;
    std::wstring work_dir_arg;
    uint64_t mem_limit_mb = 14500;
    double min_ram_mb = 2048.0;
    double min_commit_mb = 3072.0;
    int timeout_s = 300;
    bool require_lock = false;
    bool allow_any_dll_dir = false;
    bool play_mode = false;
    std::vector<std::wstring> child_args;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--") {
            for (int j = i + 1; j < argc; ++j) child_args.emplace_back(argv[j]);
            break;
        } else if (a == L"--exe" && i + 1 < argc) {
            exe_path = argv[++i];
        } else if (a == L"--dll" && i + 1 < argc) {
            dll_path = argv[++i];
        } else if (a == L"--work-dir" && i + 1 < argc) {
            work_dir_arg = argv[++i];
        } else if (a == L"--play-mode") {
            play_mode = true;
        } else if (a == L"--mem-limit-mb" && i + 1 < argc) {
            mem_limit_mb = std::wcstoull(argv[++i], nullptr, 10);
        } else if (a == L"--min-ram-mb" && i + 1 < argc) {
            min_ram_mb = std::wcstod(argv[++i], nullptr);
        } else if (a == L"--min-commit-mb" && i + 1 < argc) {
            min_commit_mb = std::wcstod(argv[++i], nullptr);
        } else if (a == L"--timeout-s" && i + 1 < argc) {
            timeout_s = static_cast<int>(std::wcstol(argv[++i], nullptr, 10));
        } else if (a == L"--require-lock") {
            require_lock = true;
        } else if (a == L"--allow-any-dll-dir") {
            allow_any_dll_dir = true;
        } else {
            std::fwprintf(stderr, L"[v3_mem_launcher] Unknown argument: %ls\n", a.c_str());
            PrintUsage();
            return 2;
        }
    }

    if (exe_path.empty() || dll_path.empty() || mem_limit_mb < 64 || timeout_s <= 0) {
        PrintUsage();
        return 2;
    }

    std::wstring exe_full, dll_full;
    if (!GetCanonicalPath(exe_path, exe_full) || GetFileAttributesW(exe_full.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::fwprintf(stderr, L"[v3_mem_launcher] Target exe not found: %ls\n", exe_path.c_str());
        return 3;
    }
    if (!GetCanonicalPath(dll_path, dll_full) || GetFileAttributesW(dll_full.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::fwprintf(stderr, L"[v3_mem_launcher] Prototype DLL not found: %ls\n", dll_path.c_str());
        return 3;
    }

    wchar_t self_exe[MAX_PATH]{};
    std::wstring self_dir_lower;
    if (GetModuleFileNameW(nullptr, self_exe, MAX_PATH) > 0) {
        std::wstring self_full;
        if (GetCanonicalPath(self_exe, self_full)) {
            const size_t sep = self_full.find_last_of(L"\\/");
            if (sep != std::wstring::npos) {
                self_dir_lower = ToLower(self_full.substr(0, sep + 1));
            }
        }
    }

    const std::wstring dll_lower = ToLower(dll_full);
    if (!allow_any_dll_dir && !self_dir_lower.empty() && dll_lower.rfind(self_dir_lower, 0) != 0) {
        std::fwprintf(stderr,
            L"[v3_mem_launcher] SAFETY REFUSAL: --dll must reside under launcher directory %ls (got %ls; pass --allow-any-dll-dir to override).\n",
            self_dir_lower.c_str(), dll_full.c_str());
        return 4;
    }

    if (require_lock) {
        const std::wstring lock_path = self_dir_lower.empty() ? L"VIC3_RUNNING.lock" : (self_dir_lower + L"VIC3_RUNNING.lock");
        if (GetFileAttributesW(lock_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr,
                L"[v3_mem_launcher] SAFETY REFUSAL: --require-lock set, but %ls does not exist.\n",
                lock_path.c_str());
            return 5;
        }
    }

    std::wstring work_dir_full;
    if (!work_dir_arg.empty()) {
        if (!GetCanonicalPath(work_dir_arg, work_dir_full) ||
            GetFileAttributesW(work_dir_full.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr, L"[v3_mem_launcher] Working directory not found: %ls\n", work_dir_arg.c_str());
            return 3;
        }
    } else if (play_mode) {
        const size_t sep = exe_full.find_last_of(L"\\/");
        if (sep != std::wstring::npos) {
            work_dir_full = exe_full.substr(0, sep);
        }
    }

    HANDLE job = nullptr;
    if (!play_mode) {
        double ram_mb = 0.0, commit_mb = 0.0;
        if (!QueryHostMemoryMb(ram_mb, commit_mb)) {
            std::fprintf(stderr, "[v3_mem_launcher] SAFETY REFUSAL: GlobalMemoryStatusEx failed.\n");
            return 6;
        }
        if (ram_mb < min_ram_mb || commit_mb < min_commit_mb) {
            std::fprintf(stderr,
                "[v3_mem_launcher] SAFETY REFUSAL: insufficient memory before launch (RAM=%.0f MB < %.0f MB or Commit=%.0f MB < %.0f MB).\n",
                ram_mb, min_ram_mb, commit_mb, min_commit_mb);
            return 6;
        }

        job = CreateJobObjectW(nullptr, nullptr);
        if (!job) {
            std::fprintf(stderr, "[v3_mem_launcher] CreateJobObjectW failed (err=%lu).\n", GetLastError());
            return 7;
        }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        jeli.ProcessMemoryLimit = static_cast<SIZE_T>(mem_limit_mb) * 1024ULL * 1024ULL;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
            std::fprintf(stderr, "[v3_mem_launcher] SetInformationJobObject failed (err=%lu).\n", GetLastError());
            CloseHandle(job);
            return 7;
        }
    }

    std::wstring cmdline = QuoteArg(exe_full);
    for (const auto& ca : child_args) {
        cmdline.push_back(L' ');
        cmdline.append(QuoteArg(ca));
    }
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    const DWORD create_flags = CREATE_SUSPENDED | NORMAL_PRIORITY_CLASS;
    if (!CreateProcessW(
            exe_full.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            create_flags,
            nullptr,
            work_dir_full.empty() ? nullptr : work_dir_full.c_str(),
            &si,
            &pi)) {
        std::fprintf(stderr, "[v3_mem_launcher] CreateProcessW failed (err=%lu).\n", GetLastError());
        if (job) CloseHandle(job);
        return 8;
    }

    auto cleanup_abort = [&](int code) -> int {
        if (job) TerminateJobObject(job, static_cast<UINT>(code));
        TerminateProcess(pi.hProcess, static_cast<UINT>(code));
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (job) CloseHandle(job);
        return code;
    };

    if (job && !AssignProcessToJobObject(job, pi.hProcess)) {
        std::fprintf(stderr, "[v3_mem_launcher] AssignProcessToJobObject failed (err=%lu).\n", GetLastError());
        return cleanup_abort(9);
    }

    const size_t bytes_to_write = (dll_full.size() + 1) * sizeof(wchar_t);
    void* remote_buf = VirtualAllocEx(pi.hProcess, nullptr, bytes_to_write, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_buf) {
        std::fprintf(stderr, "[v3_mem_launcher] VirtualAllocEx failed (err=%lu).\n", GetLastError());
        return cleanup_abort(10);
    }
    SIZE_T written = 0;
    if (!WriteProcessMemory(pi.hProcess, remote_buf, dll_full.c_str(), bytes_to_write, &written) ||
        written != bytes_to_write) {
        std::fprintf(stderr, "[v3_mem_launcher] WriteProcessMemory failed (err=%lu).\n", GetLastError());
        VirtualFreeEx(pi.hProcess, remote_buf, 0, MEM_RELEASE);
        return cleanup_abort(11);
    }

    HMODULE h_k32 = GetModuleHandleW(L"kernel32.dll");
    auto* p_load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        h_k32 ? GetProcAddress(h_k32, "LoadLibraryW") : nullptr);
    if (!p_load_lib) {
        std::fprintf(stderr, "[v3_mem_launcher] Failed to resolve kernel32!LoadLibraryW.\n");
        VirtualFreeEx(pi.hProcess, remote_buf, 0, MEM_RELEASE);
        return cleanup_abort(12);
    }

    HANDLE h_rt = CreateRemoteThread(pi.hProcess, nullptr, 0, p_load_lib, remote_buf, 0, nullptr);
    if (!h_rt) {
        std::fprintf(stderr, "[v3_mem_launcher] CreateRemoteThread(LoadLibraryW) failed (err=%lu).\n", GetLastError());
        VirtualFreeEx(pi.hProcess, remote_buf, 0, MEM_RELEASE);
        return cleanup_abort(13);
    }

    const DWORD wait_rt = WaitForSingleObject(h_rt, 15000);
    DWORD rt_exit = 0;
    GetExitCodeThread(h_rt, &rt_exit);
    CloseHandle(h_rt);
    VirtualFreeEx(pi.hProcess, remote_buf, 0, MEM_RELEASE);

    if (wait_rt != WAIT_OBJECT_0) {
        std::fprintf(stderr, "[v3_mem_launcher] Remote LoadLibraryW timed out or failed (wait=%lu).\n", wait_rt);
        return cleanup_abort(14);
    }
    if (!VerifyRemoteModuleLoaded(pi.dwProcessId, dll_lower)) {
        std::fprintf(stderr,
            "[v3_mem_launcher] Remote LoadLibraryW returned 0x%08lX and module was not found in child pid=%lu.\n",
            rt_exit, pi.dwProcessId);
        return cleanup_abort(15);
    }

    if (play_mode) {
        std::printf("[v3_mem_launcher] Play mode: injected pid=%lu; resuming and detaching...\n",
            pi.dwProcessId);
        std::fflush(stdout);
        if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
            std::fprintf(stderr, "[v3_mem_launcher] ResumeThread failed (err=%lu).\n", GetLastError());
            return cleanup_abort(16);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }

    std::printf("[v3_mem_launcher] In-memory injected pid=%lu (Job limit=%llu MiB); resuming child...\n",
        pi.dwProcessId, static_cast<unsigned long long>(mem_limit_mb));
    std::fflush(stdout);

    if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        std::fprintf(stderr, "[v3_mem_launcher] ResumeThread failed (err=%lu).\n", GetLastError());
        return cleanup_abort(16);
    }

    const auto t_start = std::chrono::steady_clock::now();
    DWORD child_exit = 0;
    while (true) {
        const DWORD wr = WaitForSingleObject(pi.hProcess, 500);
        if (wr == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &child_exit);
            break;
        }
        const auto elapsed_s = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - t_start).count();
        if (elapsed_s >= timeout_s) {
            std::fprintf(stderr, "[v3_mem_launcher] TIMEOUT after %llds -- terminating Job Object.\n", elapsed_s);
            return cleanup_abort(124);
        }
        double cur_ram = 0.0, cur_commit = 0.0;
        if (QueryHostMemoryMb(cur_ram, cur_commit)) {
            if (cur_ram < min_ram_mb || cur_commit < min_commit_mb) {
                std::fprintf(stderr,
                    "[v3_mem_launcher] SAFETY MEMORY ABORT: RAM=%.0f MB (< %.0f MB) or Commit=%.0f MB (< %.0f MB) -- terminating Job Object.\n",
                    cur_ram, min_ram_mb, cur_commit, min_commit_mb);
                return cleanup_abort(137);
            }
        }
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    std::printf("[v3_mem_launcher] Child exited cleanly with rc=%lu.\n", child_exit);
    return static_cast<int>(child_exit);
}
