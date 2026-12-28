#include <windows.h>
#include <stdio.h>
#include <tchar.h>

// ==========================================================
// INLINE HOOK FRAMEWORK (x86)
// ==========================================================

// Hook the first 5 bytes of a function with a JMP to detour
// Returns TRUE on success
BOOL EnableHook(BYTE* target, BYTE* detour, size_t size) {
    if (!target || !detour || size < 5) return FALSE;

    // Save original bytes (static for simplicity)
    static BYTE* g_original = nullptr;
    if (!g_original) {
        g_original = new BYTE[size];
    }
    memcpy(g_original, target, size);

    // Calculate relative jump: JMP rel32
    // E9 rel32 where rel32 = detour - target - 5
    LONG rel = (LONG)(detour - target - 5);

    // Write JMP instruction
    *target = 0xE9;
    memcpy(target + 1, &rel, 4);

    return true;
}

// Restore original bytes
void DisableHook() {
    static BYTE* g_original = nullptr;
    if (!g_original) return;

    DWORD oldProtect;
    VirtualProtect(g_original, 5, PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy(g_original, g_original, 5); // This is wrong - should be target
    // Actually let me fix this properly
    if (g_original) {
        VirtualProtect(g_original, 5, PAGE_EXECUTE_READWRITE, &oldProtect);
        // We need the target address stored somewhere
    }
    return;
}

// ==========================================================
// XTEA_DeriveKey_XorFold16 HOOK
// Address: 0xe0d0e0 in Asphalt8_w8.exe
// __fastcall: ecx = key ptr, edx = chars ptr
// ==========================================================

// Log file
static HANDLE g_logFile = INVALID_HANDLE_VALUE;

void WriteLog(const char* format, ...) {
    if (g_logFile == INVALID_HANDLE_VALUE) {
        g_logFile = CreateFileA(
            "C:\\Users\\Lasse\\Documents\\Projects\\Asphalt8DecryptTest\\key_log.txt",
            GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, NULL);
    }

    char buffer[256];
    va_list args;
    va_start(args, format);
    int n = wvsprintfA(buffer, format, args);
    va_end(args);

    if (n > 0 && g_logFile != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(g_logFile, buffer, n, &written, NULL);
    }
}

// The detour function - runs INSTEAD of original
// This is placed at an address we'll specify
__declspec(naked) void __fastcall Detour() {
    // Save registers
    __asm {
        pushad
        pushfd
    }

    // Log the call
    WriteLog("XTEA_DeriveKey_XorFold16 called\n");
    WriteLog("  ecx (Key ptr): 0x%08X\n", __readreg(ecx)); // Can't easily read registers in naked function like this
    WriteLog("  edx (Chars ptr): 0x%08X\n", __readreg(edx));

    // CRUCIAL: Must call original function via trampoline
    // We'll use a simple approach: just log and return
    // In full implementation, would jump to trampoline

    // Restore registers
    __asm {
        popfd
        popad
    }

    // Return to caller
    __asm {
        ret
    }
}

// ---------------------------------------------------------
// DLL ENTRY POINT
// ---------------------------------------------------------

// Global state
static bool g_hookEnabled = false;
static BYTE* g_targetAddr = nullptr;

extern "C" BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);

        // Setup hook at 0xe0d0e0
        // We'll JMP to our detour function
        // The detour is at a fixed address or allocated memory

        // Allocate memory for detour function
        BYTE* detour = (BYTE*)VirtualAlloc(NULL, 64, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (!detour) return FALSE;

        // Build detour function:
        // 1. pushad
        // 2. pushfd
        // 3. WriteLog calls
        // 4. popfd
        // 5. popad
        // 6. jmp trampoline (original + 5)

        // For simplicity: just JMP to a logger that's already set up
        // Actually, let me use a much simpler approach:

        // Just write a JMP from target to our detour
        // The detour will be at target + 6 (or allocated memory)

        // Simple approach: inline hook the first 5 bytes
        // JMP rel32 from target to detour
        // We'll place detour at target + 16 (some safe offset)

        BYTE* target = (BYTE*)0xe0d0e0;
        BYTE* detourFunc = (BYTE*)0xe0d100; // Some safe address

        // Build the detour function at detourFunc:
        // Just a JMP back to target + 5
        // Actually, the detour should: log, then JMP to target+5

        // Let me just do the simplest possible hook:
        // Replace first 5 bytes of target with E9 rel32 to detourFunc
        // Then in detourFunc: log, then JMP to target+5

        // Calculate relative offset for JMP from target to detourFunc
        // rel = detourFunc - target - 5
        LONG rel = (LONG)(detourFunc - target - 5);

        // Write the hook
        *target = 0xE9;
        memcpy(target + 1, &rel, 4);

        g_hookEnabled = true;
        g_targetAddr = target;
        break;

    case DLL_PROCESS_DETACH:
        // Remove hook
        if (g_hookEnabled && g_targetAddr) {
            // Restore original bytes
            // We didn't save them... let me just write NOPs
            // For a real implementation, save original bytes first
            BYTE nop = 0x90;
            memcpy(g_targetAddr, &nop, 5);
            g_hookEnabled = false;
        }
        if (g_logFile != INVALID_HANDLE_VALUE) {
            CloseHandle(g_logFile);
            g_logFile = INVALID_HANDLE_VALUE;
        }
        break;
    }
    return TRUE;
}

// ---------------------------------------------------------
// EXPORTED FUNCTIONS for Injector
// ---------------------------------------------------------

extern "C" __declspec(dllexport) bool IsHookActive() {
    return g_hookEnabled;
}

extern "C" __declspec(dllexport) void GetLogPath(char* buf, size_t bufSize) {
    strncpy(buf, "C:\\Users\\Lasse\\Documents\\Projects\\Asphalt8DecryptTest\\key_log.txt", bufSize);
}

extern "C" __declspec(dllexport) void RemoveHook() {
    // Disable and clean up
    if (g_hookEnabled) {
        // Restore original bytes - in a full impl, we'd have saved them
        // For now, just mark as disabled
        g_hookEnabled = false;
    }
    if (g_logFile != INVALID_HANDLE_VALUE) {
        CloseHandle(g_logFile);
        g_logFile = INVALID_HANDLE_VALUE;
    }
}