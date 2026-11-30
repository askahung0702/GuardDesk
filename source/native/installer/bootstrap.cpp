// The managed, signed PE carries the entire release. No program path or code
// bytes come from the requesting account. Only the enrollment data path and
// the one-use diagnostics pipe cross this boundary.
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include <filesystem>
#include <cstdio>
#include <stdexcept>
#include <vector>
#include "cohort.hpp"
#include "payload.hpp"

namespace fs = std::filesystem;
static void require(bool ok, const char* why) { if (!ok) throw std::runtime_error(why); }
struct Handle {
    HANDLE value;
    explicit Handle(HANDLE h) : value(h) {}
    Handle(const Handle&) = delete;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};

static fs::path known_folder(REFKNOWNFOLDERID folder) {
    PWSTR buffer = nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(folder, 0, nullptr, &buffer)), "system folder");
    fs::path value(buffer);
    CoTaskMemFree(buffer);
    return value;
}

static void signed_image(const fs::path& path) {
    Handle image(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    require(image.value != INVALID_HANDLE_VALUE, "open signed image");
    remote::check_program_file(image.value);
    WINTRUST_FILE_INFO file{sizeof(file), path.c_str(), image.value, nullptr};
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const HWND no_ui = reinterpret_cast<HWND>(INVALID_HANDLE_VALUE);
    LONG status = WinVerifyTrust(no_ui, &action, &data);
    BYTE digest[32]{};
    DWORD size = sizeof(digest);
    auto provider = status == ERROR_SUCCESS ? WTHelperProvDataFromStateData(data.hWVTStateData) : nullptr;
    auto signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    auto cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    bool match = cert && cert->pCert && CertGetCertificateContextProperty(cert->pCert,
        CERT_SHA256_HASH_PROP_ID, digest, &size) && size == sizeof(digest) &&
        memcmp(digest, publisher_digest, sizeof(digest)) == 0;
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(no_ui, &action, &data);
    require(match, "release publisher");
}

static void check_location(const fs::path& directory) {
    const auto pf = known_folder(FOLDERID_ProgramFiles);
    auto ancestor = directory.root_path();
    remote::check_program_directory(ancestor, true);
    for (const auto& part : directory.relative_path()) {
        ancestor /= part;
        remote::check_program_directory(ancestor, ancestor == pf || pf.wstring().find(ancestor.wstring() + L"\\") == 0);
    }
    wchar_t own[32768]{};
    DWORD count = GetModuleFileNameW(nullptr, own, ARRAYSIZE(own));
    require(count && count < ARRAYSIZE(own) && CompareStringOrdinal(own, -1,
        (directory / L"GuardDeskSetup.exe").c_str(), -1, TRUE) == CSTR_EQUAL, "bootstrap location");
    auto policy = pf / L"GuardDesk Setup" / L"publisher.sha256";
    Handle pin(CreateFileW(policy.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    require(pin.value != INVALID_HANDLE_VALUE, "publisher policy");
    remote::check_program_file(pin.value);
    char bytes[67]{}; DWORD read = 0;
    require(ReadFile(pin.value, bytes, sizeof(bytes), &read, nullptr) && read >= 64 && read <= 66 &&
        (read == 64 || (read == 65 && bytes[64] == '\n') || (read == 66 && bytes[64] == '\r' && bytes[65] == '\n')) &&
        _strnicmp(bytes, publisher_hex, 64) == 0, "publisher policy mismatch");
    signed_image(own);
}

struct PrivateSecurity {
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    PrivateSecurity() {
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)", SDDL_REVISION_1, &sd, nullptr) != FALSE, "stage ACL");
        attributes.lpSecurityDescriptor = sd;
    }
    ~PrivateSecurity() { LocalFree(sd); }
};

struct Stage {
    PrivateSecurity security;
    fs::path root;
    std::vector<fs::path> files, directories;
    explicit Stage(const fs::path& parent) {
        GUID id{};
        require(SUCCEEDED(CoCreateGuid(&id)), "stage identity");
        wchar_t buffer[39]{};
        require(StringFromGUID2(id, buffer, ARRAYSIZE(buffer)) == 39, "stage name");
        std::wstring name = L"stage-";
        for (wchar_t c : std::wstring(buffer)) if (iswxdigit(c)) name += static_cast<wchar_t>(towlower(c));
        root = parent / name;
        require(CreateDirectoryW(root.c_str(), &security.attributes) != FALSE, "exclusive stage");
    }
    void directory(const fs::path& path) {
        if (path == root || fs::is_directory(path)) return;
        directory(path.parent_path());
        require(CreateDirectoryW(path.c_str(), &security.attributes) != FALSE, "stage directory");
        directories.push_back(path);
    }
    void extract() {
        for (const auto& item : payload_files) {
            const fs::path path = root / L"app" / item.name;
            directory(path.parent_path());
            auto resource = item.size ? FindResourceW(nullptr, MAKEINTRESOURCEW(item.id), RT_RCDATA) : nullptr;
            require(!item.size || resource != nullptr, "payload resource");
            DWORD length = resource ? SizeofResource(nullptr, resource) : 0, written = 0;
            require(length == item.size, "payload length");
            auto block = resource ? LoadResource(nullptr, resource) : nullptr;
            Handle target(CreateFileW(path.c_str(), GENERIC_WRITE, 0, &security.attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            require(target.value != INVALID_HANDLE_VALUE, "create staged file");
            files.push_back(path);
            if (length) require(block && WriteFile(target.value, LockResource(block), length, &written, nullptr) && written == length, "write payload");
        }
    }
    void verify_images() const {
        for (const auto& item : payload_files) if (item.signed_image) signed_image(root / L"app" / item.name);
    }
    ~Stage() {
        // Remove only names created in this private transaction. Unexpected or
        // still-open files remain for MIS inspection after an interrupted run.
        for (auto& path : files) DeleteFileW(path.c_str());
        for (auto it = directories.rbegin(); it != directories.rend(); ++it) RemoveDirectoryW(it->c_str());
        RemoveDirectoryW(root.c_str());
    }
};

static DWORD execute(const Stage& stage, int argc, wchar_t** argv) {
    const auto app = stage.root / L"app";
    const auto image = app / child_name;
    std::wstring command = L"\"" + image.wstring() + L"\"";
    // The grammar rejects quotes and trailing backslashes in all inputs.
    for (int i = 1; i < argc; ++i) command += L" \"" + std::wstring(argv[i]) + L"\"";
    wchar_t windows[MAX_PATH]{}, system[MAX_PATH]{};
    UINT wn = GetSystemWindowsDirectoryW(windows, ARRAYSIZE(windows)), sn = GetSystemDirectoryW(system, ARRAYSIZE(system));
    require(wn && wn < ARRAYSIZE(windows) && sn && sn < ARRAYSIZE(system), "system directory");
    const auto temp = (stage.root / L"temp").wstring();
    std::wstring env;
    for (const auto& entry : std::vector<std::wstring>{
        L"ComSpec=" + (fs::path(system) / L"cmd.exe").wstring(), L"PATH=" + std::wstring(system),
        L"ProgramData=" + known_folder(FOLDERID_ProgramData).wstring(), L"ProgramFiles=" + known_folder(FOLDERID_ProgramFiles).wstring(),
        L"SystemDrive=" + fs::path(windows).root_name().wstring(), L"SystemRoot=" + std::wstring(windows),
        L"TEMP=" + temp, L"TMP=" + temp, L"windir=" + std::wstring(windows)}) {
        env += entry; env += L'\0';
    }
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    require(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT,
        env.data(), app.c_str(), &si, &pi) != FALSE, "start trusted installer");
    Handle process(pi.hProcess), thread(pi.hThread);
    DWORD code = 1;
    require(WaitForSingleObject(process.value, INFINITE) == WAIT_OBJECT_0 && GetExitCodeProcess(process.value, &code), "installer result");
    return code;
}

int wmain(int argc, wchar_t** argv) {
    int failure = 64;
    try {
        require(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != FALSE, "system libraries");
        require(IsUserAnAdmin() && (argc == 8 || argc == 9), "elevated setup arguments");
        const std::wstring config = argv[3], action = argv[5], pipe = argv[7];
        require(std::wstring(argv[1]) == L"endpoint-native-install" && std::wstring(argv[2]) == L"--config" &&
            std::wstring(argv[4]) == L"--action" && std::wstring(argv[6]) == L"--diagnostic-pipe" &&
            (action == L"Install" || action == L"Uninstall" || action == L"Status") &&
            (argc == 8 || std::wstring(argv[8]) == L"--lab01-remote-test"), "setup operation");
        require(config.size() < 2048 && config.size() > 3 && iswalpha(config[0]) && config.substr(1,2) == L":\\" &&
            config.find_first_of(L"\"/\r\n:<>|?*", 2) == std::wstring::npos &&
            fs::path(config).filename() == L"config.json" && fs::path(config).lexically_normal() == fs::path(config), "local config");
        const std::wstring prefix = LR"(\\.\pipe\GuardDesk-Install-)";
        require(pipe.size() == prefix.size() + 32 && pipe.compare(0, prefix.size(), prefix) == 0 &&
            pipe.find_first_not_of(L"0123456789abcdef", prefix.size()) == std::wstring::npos, "diagnostic pipe");
        failure = 65;
        auto directory = known_folder(FOLDERID_ProgramFiles) / L"GuardDesk Setup" / release_profile / release_version;
        check_location(directory);
        failure = 66;
        Stage stage(directory);
        stage.extract();
        stage.directory(stage.root / L"temp");
        failure = 65;
        stage.verify_images();
        failure = 67;
        return static_cast<int>(execute(stage, argc, argv));
    } catch (const std::exception& exc) {
        std::fprintf(stderr, "GuardDesk setup stopped: %s\n", exc.what());
        return failure;
    }
}
