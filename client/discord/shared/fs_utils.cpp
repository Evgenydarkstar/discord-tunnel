#include "discord/shared/fs_utils.h"

#include <Windows.h>
#include <shlobj.h>

#include <algorithm>
#include <system_error>

namespace discord_client {

std::filesystem::path current_module_path() {
    wchar_t buffer[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    return std::filesystem::path(std::wstring(buffer, length));
}

std::filesystem::path default_discord_root() {
    const auto has_discord = [](const std::filesystem::path& root) {
        const auto app_dirs = find_discord_app_dirs(root);
        return std::any_of(app_dirs.begin(), app_dirs.end(), [](const auto& app_dir) {
            std::error_code ec;
            return std::filesystem::is_regular_file(app_dir / L"Discord.exe", ec);
        });
    };

    wchar_t buffer[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, buffer))) {
        const std::filesystem::path base(buffer);
        if (base.is_absolute() && has_discord(base / L"Discord")) {
            return base / L"Discord";
        }
    }

    const DWORD size = GetEnvironmentVariableW(L"LOCALAPPDATA", nullptr, 0);
    if (size > 0) {
        std::wstring local_app_data(size, L'\0');
        const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data.data(), size);
        if (length > 0 && length < size) {
            local_app_data.resize(length);
            const std::filesystem::path base(local_app_data);
            if (base.is_absolute() && has_discord(base / L"Discord")) {
                return base / L"Discord";
            }
        }
    }
    return {};
}

std::vector<std::filesystem::path> find_discord_app_dirs(const std::filesystem::path& root) {
    std::vector<std::filesystem::path> results;
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec)) {
        return results;
    }
    const std::filesystem::directory_iterator end;
    for (std::filesystem::directory_iterator it(root, ec); !ec && it != end; it.increment(ec)) {
        const auto& entry = *it;
        std::error_code entry_error;
        if (!entry.is_directory(entry_error)) {
            continue;
        }
        const auto name = entry.path().filename().wstring();
        if (name.rfind(L"app-", 0) == 0) {
            results.push_back(entry.path());
        }
    }
    std::sort(results.begin(), results.end());
    return results;
}

std::wstring join_lines(const std::vector<std::wstring>& lines) {
    std::wstring out;
    for (size_t i = 0; i < lines.size(); ++i) {
        out += lines[i];
        if (i + 1 < lines.size()) {
            out += L"\r\n";
        }
    }
    return out;
}

bool copy_file_overwrite(const std::filesystem::path& from, const std::filesystem::path& to) {
    std::error_code ec;
    std::filesystem::create_directories(to.parent_path(), ec);
    std::filesystem::copy_file(from, to, std::filesystem::copy_options::overwrite_existing, ec);
    return !ec;
}

bool remove_if_exists(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        return true;
    }
    return std::filesystem::remove(path, ec);
}

std::filesystem::path config_path_for_app_dir(const std::filesystem::path& app_dir) {
    return app_dir / L"discord-tunnel.ini";
}

std::filesystem::path helper_path_for_app_dir(const std::filesystem::path& app_dir) {
    return app_dir / L"discord-tunnel.exe";
}

std::filesystem::path dll_path_for_app_dir(const std::filesystem::path& app_dir) {
    return app_dir / L"version.dll";
}

std::filesystem::path log_path_for_app_dir(const std::filesystem::path& app_dir) {
    return app_dir / L"discord-tunnel.log";
}

}  // namespace discord_client
