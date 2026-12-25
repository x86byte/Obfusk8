#define STEALTH_API_MAIN

#include "../Instrumentation/materialization/state/Obfusk8Core.hpp"
#include <cstdio>
#include <iostream>
#include <memory>

using namespace std;

void
REG_CALLE(RegistryAPI* api)
{
    auto valName = OBFUSCATE_STRING("Obfusk8");
    auto valData = OBFUSCATE_STRING("_Obfusk8");
    HKEY key;
    LSTATUS status = api->pRegCreateKeyExA(
        HKEY_CURRENT_USER, OBFUSCATE_STRING("Software\\Obfusk8").c_str(),
        0, nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE,
        nullptr, &key, nullptr
    );
    if (status != ERROR_SUCCESS) {
        cerr << "RegCreateKeyExA failed: " << status << endl;
        return;
    }

    status = api->pRegSetValueExA(key, valName.c_str(), 0, REG_SZ,
        reinterpret_cast<const BYTE*>(valData.c_str()), static_cast<DWORD>(valData.size() + 1));
    if (status == ERROR_SUCCESS) {
        BYTE buffer[256];
        DWORD size = sizeof(buffer);
        status = api->pRegQueryValueExA(key, valName.c_str(), nullptr, nullptr, buffer, &size);
    }
    api->pRegCloseKey(key);
    if (status != ERROR_SUCCESS)
        cerr << "Registry value access failed: " << status << endl;
}

void
Net_CALLE(NetworkingAPI* api)
{
    auto host = OBFUSCATE_STRING("127.0.0.1");
    HINTERNET session = api->pInternetOpenA(
        OBFUSCATE_STRING("StealthClient/1.0").c_str(),
        INTERNET_OPEN_TYPE_DIRECT, nullptr, nullptr, 0
    );
    if (!session) {
        cerr << "InternetOpenA failed" << endl;
        return;
    }

    HINTERNET connection = api->pInternetConnectA(
        session, host.c_str(), INTERNET_DEFAULT_HTTP_PORT,
        nullptr, nullptr, INTERNET_SERVICE_HTTP, 0, 0
    );
    if (connection)
        api->pInternetCloseHandle(connection);
    api->pInternetCloseHandle(session);
    if (!connection)
        cerr << "InternetConnectA failed" << endl;
}

void
Cryp_CALLE(CryptographyAPI* api)
{
    struct CryptoHandles {
        CryptographyAPI* api;
        HCRYPTPROV provider = 0;
        HCRYPTHASH hash = 0;
        HCRYPTKEY key = 0;

        explicit CryptoHandles(CryptographyAPI* api) : api(api) {}
        CryptoHandles(const CryptoHandles&) = delete;
        CryptoHandles& operator=(const CryptoHandles&) = delete;

        ~CryptoHandles() {
            if (key) api->pCryptDestroyKey(key);
            if (hash) api->pCryptDestroyHash(hash);
            if (provider) api->pCryptReleaseContext(provider, 0);
        }
    } handles{api};

    auto password = OBFUSCATE_STRING("Obfusk8!");
    if (!api->pCryptAcquireContextA(&handles.provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ||
        !api->pCryptCreateHash(handles.provider, CALG_SHA_256, 0, 0, &handles.hash) ||
        !api->pCryptHashData(handles.hash, reinterpret_cast<const BYTE*>(password.data()),
                             static_cast<DWORD>(password.size()), 0) ||
        !api->pCryptDeriveKey(handles.provider, CALG_AES_128, handles.hash, 0, &handles.key)) {
        const DWORD error = GetLastError();
        cerr << "CryptoAPI key setup failed: " << error << endl;
        return;
    }

    auto text = OBFUSCATE_STRING("Obfusk8 C++17");
    DWORD len = static_cast<DWORD>(text.size() + 1);
    DWORD capacity = len;
    if (!api->pCryptEncrypt(handles.key, 0, TRUE, 0, nullptr, &capacity, 0)) {
        cerr << "CryptEncrypt size query failed" << endl;
        return;
    }

    vector<BYTE> data(capacity);
    memcpy(data.data(), text.c_str(), len);
    if (!api->pCryptEncrypt(handles.key, 0, TRUE, 0, data.data(), &len, capacity)) {
        cerr << "CryptEncrypt failed" << endl;
        return;
    }
    if (!api->pCryptDecrypt(handles.key, 0, TRUE, 0, data.data(), &len)) {
        cerr << "CryptDecrypt failed" << endl;
        return;
    }
    if (len != text.size() + 1 || memcmp(data.data(), text.c_str(), len) != 0)
        cerr << "Decrypted text differs from input" << endl;
}

void
ProcMan_CALLE(ProcessAPI* api)
{
    DWORD pid = api->pGetCurrentProcessId();
    cout << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - INFO] Current Process ID: ") << pid << endl;

    const DWORD access = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    unique_ptr<void, decltype(&CloseHandle)> process(api->pOpenProcess(access, FALSE, pid), CloseHandle);
    if (!process) {
        const DWORD error = GetLastError();
        cerr << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - ERROR] OpenProcess failed with error: ") << error << endl;
        return;
    }
    cout << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - INFO] Successfully opened current process.") << endl;

    auto release = [&process](void* address) { VirtualFreeEx(process.get(), address, 0, MEM_RELEASE); };
    char buffer[1024] = {};
    unique_ptr<void, decltype(release)> memory(
        api->pVirtualAllocEx(process.get(), nullptr, sizeof(buffer), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE),
        release);
    if (!memory) {
        const DWORD error = GetLastError();
        cerr << "VirtualAllocEx failed with error: " << error << endl;
        return;
    }
    cout << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - INFO] Memory allocated at address: ") << memory.get() << endl;

    auto text = OBFUSCATE_STRING("Obfusk8 C++17");
    SIZE_T bytesWritten = 0;
    if (!api->pWriteProcessMemory(process.get(), memory.get(), text.c_str(), text.size() + 1, &bytesWritten)) {
        const DWORD error = GetLastError();
        cerr << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - ERROR] WriteProcessMemory failed with error: ") << error << endl;
        return;
    }
    cout << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - INFO] Wrote ") << bytesWritten << OBFUSCATE_STRING(" bytes to allocated memory.") << endl;

    SIZE_T bytesRead = 0;
    if (!api->pReadProcessMemory(process.get(), memory.get(), buffer, bytesWritten, &bytesRead)) {
        const DWORD error = GetLastError();
        cerr << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - ERROR] ReadProcessMemory failed with error: ") << error << endl;
        return;
    }
    cout << OBFUSCATE_STRING("-> [ProcessManipulationAPIs - INFO] Read ") << bytesRead
         << OBFUSCATE_STRING(" bytes from allocated memory: ") << buffer << endl;
}

void
CALLEE()
{
    ProcessAPI process;
    if (process.IsInitialized())
        ProcMan_CALLE(&process);
    else
        cerr << "ProcessAPI initialization failed" << endl;

    CryptographyAPI crypto;
    if (crypto.IsInitialized())
        Cryp_CALLE(&crypto);
    else
        cerr << "CryptographyAPI initialization failed" << endl;

    NetworkingAPI network;
    if (network.IsInitialized())
        Net_CALLE(&network);
    else
        cerr << "NetworkingAPI initialization failed" << endl;

    RegistryAPI registry;
    if (registry.IsInitialized())
        REG_CALLE(&registry);
    else
        cerr << "RegistryAPI initialization failed" << endl;
}

_main({
          using LoadLibraryA_t = HMODULE(WINAPI*)(LPCSTR);
          using MsgBoxA_t = int(WINAPI*)(HWND, LPCSTR, LPCSTR, UINT);

          auto pLoadLibraryA = reinterpret_cast<LoadLibraryA_t>(
                  STEALTH_API_OBFSTR("kernel32.dll", "LoadLibraryA")
          );

          HMODULE hUser32 = pLoadLibraryA ? pLoadLibraryA(OBFUSCATE_STRING("user32.dll").c_str()) : nullptr;
          auto pMsgBoxA = hUser32 ? reinterpret_cast<MsgBoxA_t>(
                  STEALTH_API_OBFSTR("user32.dll", "MessageBoxA")
          ) : nullptr;

          if (pMsgBoxA)
              pMsgBoxA(nullptr, OBFUSCATE_STRING("Obfusk8 Library Ready to use :3\n").c_str(), OBFUSCATE_STRING("Ready").c_str(), 0);

          if (hUser32)
              FreeLibrary(hUser32);

          CALLEE();

          cout << OBFUSCATE_STRING("\n-> [SYSCALL - INFO] K8 Syscall : Initializing...").c_str() << endl;

          DWORD pid = GetCurrentProcessId();
          cout << OBFUSCATE_STRING("-> [SYSCALL - INFO] Current PID: ").c_str() << pid << endl;

          CLIENT_ID_K8 cid;
          cid.UniqueProcess = (HANDLE)(uintptr_t)pid;
          cid.UniqueThread = 0;

          OBJECT_ATTRIBUTES_K8 oa;
          memset(&oa, 0, sizeof(oa));
          oa.Length = sizeof(oa);

          HANDLE hProcess = NULL;

          NTSTATUS status = K8_SYSCALL(
                  "ZwOpenProcess",
                  &hProcess,
                  PROCESS_ALL_ACCESS,
                  &oa,
                  &cid
          );

          if (!status) {
              cout << OBFUSCATE_STRING("-> [SYSCALL - INFO] SUCCESS: ZwOpenProcess handle: ").c_str() << hProcess << endl;
              K8_SYSCALL("ZwClose", hProcess);
          }
         else
                cout << OBFUSCATE_STRING("-> [SYSCALL - INFO] FAILED: ZwOpenProcess status: 0x").c_str() << hex << status << endl;
    })
    /*

    to hide the main use :
        _main({})

    to Obfuscte ur apis use :
        STEALTH_API_OBFSTR

    to Obfuscate STRINGS use :
        OBFUSCATE_STRING
    */
