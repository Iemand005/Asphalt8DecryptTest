#include <windows.h>
#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include <vector>

// XTEA key structure (4 x uint32_t = 16 bytes)
typedef struct {
    uint32_t words[4];
} XTEAKey;

// Original XTEA_DeriveKey_XorFold16 function at 0xe0d0e0
// Based on IDA analysis: zeroes 16 bytes then *((BYTE*)key->words + (offset & 0xF)) ^= chars[offset]
// We'll inline hook this function

// Global ofstream for logging
std::ofstream g_logFile;

// Forward declaration of the original function
// The function signature: void __fastcall(XTEAKey* key, const char* chars)
// Based on IDA: int __fastcall(XTEAKey*, GameString*) - but GameString is 4 bytes, chars is pointer
// Actually, looking at the disasm: it iterates over chars, XOR-folding into key words
// The GameString has: data pointer at 0, chars pointer at 0x20 (sourceString.data)
// PlayerProfile+0xA0 is the key source field

// We'll hook the function and capture parameters
// __fastcall: first 2 args in ecx and edx (or eax and ecx depending on calling convention)

// Hooked function: captures the key and chars, logs them, then calls original
// NOTE: This is a simplified inline hook framework

// x86 inline hook functions
#ifdef _M_IX86
    #define DETOUR_JUMP 0xE9
    #define DETOUR_NOP 0x90
    #define DETOUR_RELATIVE(addr) ((DWORD)(addr) - ((DWORD)target - 5))
#else
    #define DETOUR_JUMP 0xE9
    #define DETOUR_NOP 0x90
    #define DETOUR_RELATIVE(addr) ((LONG)(addr) - ((LONG)target - 5))
#endif

// Inline hook class
class InlineHook {
public:
    InlineHook(BYTE* target, BYTE* detour, size_t length)
        : m_target(target), m_detour(detour), m_length(length) {
        // Save original bytes
        m_original = new BYTE[length];
        memcpy(m_original, m_target, length);
        
        // Write NOP sled
        memset(m_target, DETOUR_NOP, length);
        
        // Calculate relative jump
        DWORD relativeAddr = (DWORD)(m_detour - m_target - 5);
        *m_target = DETOUR_JUMP;
        memcpy(m_target + 1, &relativeAddr, 4);
    }

    ~InlineHook() {
        // Restore original bytes
        DWORD oldProtect;
        VirtualProtect(m_target, m_length, PAGE_EXECUTE_READWRITE, &oldProtect);
        memcpy(m_target, m_original, m_length);
        VirtualProtect(m_target, m_length, oldProtect, &oldProtect);
        delete[] m_original;
    }

    void Enable() {
        DWORD oldProtect;
        VirtualProtect(m_target, m_length, PAGE_EXECUTE_READWRITE, &oldProtect);
        // Write jump
        DWORD relativeAddr = (DWORD)(m_detour - m_target - 5);
        *m_target = DETOUR_JUMP;
        memcpy(m_target + 1, &relativeAddr, 4);
        VirtualProtect(m_target, m_length, oldProtect, &oldProtect);
    }

    void Disable() {
        DWORD oldProtect;
        VirtualProtect(m_target, m_length, PAGE_EXECUTE_READWRITE, &oldProtect);
        memcpy(m_target, m_original, m_length);
        VirtualProtect(m_target, m_length, oldProtect, &oldProtect);
    }

private:
    BYTE* m_target;
    BYTE* m_detour;
    size_t m_length;
    BYTE* m_original;
};

// The hooked function - this will be called instead of the original XTEA_DeriveKey_XorFold16
// __fastcall: ecx = this (XTEAKey*), edx = chars (const char*)
// But actually, based on the IDA disassembly at 0xe0d0e0:
// It's: int __fastcall(XTEAKey*, GameString*)
// GameString is 4 bytes: { data pointer, _ }

__declspec(naked) void __fastcall HookedXTEADeriveKey() {
    // Save registers
    __asm {
        push ebp
        push ebx
        push esi
        push edi
    }
    
    // Parameters:
    // ecx = XTEAKey* (key pointer)
    // edx = const char* (chars pointer) - actually from PlayerProfile+0xA0
    // But the GameString data is at PlayerProfile+0xA0, and the function
    // XOR-folds the chars into the key
    
    // Get the input string from PlayerProfile+0xA0
    // This is tricky - we need to read from the game's memory
    // The GameString at PlayerProfile+0xA0 has:
    // - At offset 0: data pointer (GameStringData*)
    // - At offset 0x20: chars pointer or length
    
    // For now, let's just log what we can capture from registers
    // In a real implementation, we'd read from the game's memory
    
    // Log the function call
    if (g_logFile.is_open()) {
        g_logFile << "XTEA_DeriveKey_XorFold16 called" << std::endl;
        g_logFile << "  Key ptr: " << __reinterpret_cast<uintptr_t>(ecx) << std::endl;
        // Can't easily get the chars from here without memory reads
        g_logFile << std::endl;
    }
    
    // Call original function
    __asm {
        call dword ptr [originalXTEADeriveKey]
        pop edi
        pop esi
        pop ebx
        pop ebp
        retn
    }
}

// Original function pointer
void (__fastcall *originalXTEADeriveKey)(void*, void*) = (void(__fastcall *)(void*, void*))0xe0d0e0;

// Detour function (will be placed at the target)
BYTE g_detour[64];
BYTE g_original[64];

// Hook setup
bool SetupHook() {
    // Initialize log file
    std::string logPath = "C:\\Users\\Lasse\\Documents\\Projects\\Asphalt8DecryptTest\\key_log.txt";
    g_logFile.open(logPath, std::ios::app);
    if (!g_logFile.is_open()) {
        std::cerr << "Failed to open log file!" << std::endl;
        return false;
    }
    
    // Setup inline hook
    // We need to hook the first few bytes of XTEA_DeriveKey_XorFold16
    // The function is at 0xe0d0e0, we'll hook 14 bytes (sufficient for the prologue)
    
    InlineHook* hook = new InlineHook((BYTE*)0xe0d0e0, (BYTE*)g_detour, 14);
    hook->Enable();
    
    return true;
}

// Cleanup
void CleanupHook() {
    if (g_logFile.is_open()) {
        g_logFile.close();
    }
}

// DllMain
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        // Disable thread library calls
        DisableThreadLibraryCalls(hModule);
        // Setup the hook
        if (!SetupHook()) {
            std::cerr << "Failed to setup hook!" << std::endl;
        }
        break;
    case DLL_PROCESS_DETACH:
        CleanupHook();
        break;
    }
    return TRUE;
}

// Export the hook status for debugging
extern "C" __declspec(dllexport) bool IsHookActive() {
    return g_logFile.is_open();
}
