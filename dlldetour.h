#pragma once

// Inline hook framework for x86
// Hook first 5 bytes of target function with JMP

// Enable inline hook at target address
// detourFunc: function to call instead
// Returns TRUE on success, FALSE on failure
BOOL EnableInlineHook(BYTE* targetFunc, BYTE* detourFunc, size_t hookSize);

// Disable inline hook and restore original bytes
VOID DisableInlineHook(BYTE* targetFunc);

// Get address of imported function by name
FARPROC GetImportsAddress(HMODULE hModule, const char* lpModuleName, const char* lpFunctionName);
