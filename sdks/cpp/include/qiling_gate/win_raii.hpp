#pragma once
// RAII wrappers for Windows CNG & pooled WinHTTP handles — eliminates constructor-throw handle leaks.
#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <winhttp.h>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>

namespace qiling_gate::win {

class UniqueHInternet {
public:
    UniqueHInternet() noexcept = default;
    explicit UniqueHInternet(HINTERNET h) noexcept : h_(h) {}
    ~UniqueHInternet() noexcept { reset(); }
    UniqueHInternet(const UniqueHInternet&) = delete;
    UniqueHInternet& operator=(const UniqueHInternet&) = delete;
    UniqueHInternet(UniqueHInternet&& o) noexcept : h_(std::exchange(o.h_, nullptr)) {}
    UniqueHInternet& operator=(UniqueHInternet&& o) noexcept {
        if (this != &o) { reset(); h_ = std::exchange(o.h_, nullptr); }
        return *this;
    }
    void reset(HINTERNET next = nullptr) noexcept {
        if (h_) WinHttpCloseHandle(h_);
        h_ = next;
    }
    [[nodiscard]] HINTERNET get() const noexcept { return h_; }
    [[nodiscard]] explicit operator bool() const noexcept { return h_ != nullptr; }
private:
    HINTERNET h_{nullptr};
};

class UniqueBcryptAlg {
public:
    UniqueBcryptAlg() noexcept = default;
    explicit UniqueBcryptAlg(BCRYPT_ALG_HANDLE h) noexcept : h_(h) {}
    ~UniqueBcryptAlg() noexcept { reset(); }
    UniqueBcryptAlg(const UniqueBcryptAlg&) = delete;
    UniqueBcryptAlg& operator=(const UniqueBcryptAlg&) = delete;
    UniqueBcryptAlg(UniqueBcryptAlg&& o) noexcept : h_(std::exchange(o.h_, nullptr)) {}
    void reset(BCRYPT_ALG_HANDLE next = nullptr) noexcept {
        if (h_) BCryptCloseAlgorithmProvider(h_, 0);
        h_ = next;
    }
    [[nodiscard]] BCRYPT_ALG_HANDLE* put() noexcept { reset(); return &h_; }
    [[nodiscard]] BCRYPT_ALG_HANDLE get() const noexcept { return h_; }
private:
    BCRYPT_ALG_HANDLE h_{nullptr};
};

class UniqueNcryptProv {
public:
    UniqueNcryptProv() noexcept = default;
    ~UniqueNcryptProv() noexcept { reset(); }
    UniqueNcryptProv(const UniqueNcryptProv&) = delete;
    UniqueNcryptProv& operator=(const UniqueNcryptProv&) = delete;
    void reset(NCRYPT_PROV_HANDLE next = 0) noexcept {
        if (h_) NCryptFreeObject(h_);
        h_ = next;
    }
    [[nodiscard]] NCRYPT_PROV_HANDLE* put() noexcept { reset(); return &h_; }
    [[nodiscard]] NCRYPT_PROV_HANDLE get() const noexcept { return h_; }
private:
    NCRYPT_PROV_HANDLE h_{0};
};

class UniqueNcryptKey {
public:
    UniqueNcryptKey() noexcept = default;
    ~UniqueNcryptKey() noexcept { reset(); }
    UniqueNcryptKey(const UniqueNcryptKey&) = delete;
    UniqueNcryptKey& operator=(const UniqueNcryptKey&) = delete;
    void reset(NCRYPT_KEY_HANDLE next = 0) noexcept {
        if (h_) NCryptFreeObject(h_);
        h_ = next;
    }
    [[nodiscard]] NCRYPT_KEY_HANDLE* put() noexcept { reset(); return &h_; }
    [[nodiscard]] NCRYPT_KEY_HANDLE get() const noexcept { return h_; }
private:
    NCRYPT_KEY_HANDLE h_{0};
};

// Retries MoveFileExW when Windows endpoint security / antivirus scanners
// briefly hold a sharing or access lock on freshly written state files.
inline void atomic_replace_file_with_retry(
    const std::filesystem::path& temp_path,
    const std::filesystem::path& target_path,
    int max_attempts = 10) {
    DWORD last_error = ERROR_SUCCESS;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        if (MoveFileExW(
                temp_path.c_str(),
                target_path.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return;
        }
        last_error = GetLastError();
        if (last_error != ERROR_ACCESS_DENIED &&
            last_error != ERROR_SHARING_VIOLATION &&
            last_error != ERROR_LOCK_VIOLATION) {
            break;
        }
        Sleep(static_cast<DWORD>(15 * (attempt + 1)));
    }
    DeleteFileW(temp_path.c_str());
    throw std::runtime_error(
        "Atomic file replacement failed (Win32 error " + std::to_string(last_error) + ")");
}

} // namespace qiling_gate::win
#endif
