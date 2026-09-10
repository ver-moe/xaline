#pragma once

#include <filesystem>
#include "Handle.h"
#include "FileModes.h"
#include "FileOperation.h"
#include "IoContext.h"

namespace xaline::coro {

    class FileBase {
    protected:
        win32::Handle mHandle;

        FileBase(win32::Handle handle) noexcept : mHandle(std::move(handle)) {}

        template <typename T>
        static constexpr bool hasFileMode(T modes, T mode) noexcept {
            return (modes & mode) == mode;
        }

        static Expected<win32::Handle, std::error_code> open(
            IoContext                   &ctx,
            const std::filesystem::path &path,
            FileAccessMode               accessMode,
            FileCreationDisposition      creationDisposition,
            FileShareMode                shareMode,
            FileBufferingMode            bufferingMode
        ) {
            DWORD dwAccess = 0;
            if (hasFileMode(accessMode, FileAccessMode::Read)) dwAccess |= GENERIC_READ;
            if (hasFileMode(accessMode, FileAccessMode::Write)) dwAccess |= GENERIC_WRITE;

            DWORD dwShareMode = 0;
            if (hasFileMode(shareMode, FileShareMode::Read)) dwShareMode |= FILE_SHARE_READ;
            if (hasFileMode(shareMode, FileShareMode::Write)) dwShareMode |= FILE_SHARE_WRITE;
            if (hasFileMode(shareMode, FileShareMode::Delete)) dwShareMode |= FILE_SHARE_DELETE;

            DWORD dwCreationDisposition = OPEN_EXISTING;
            switch (creationDisposition) {
            case FileCreationDisposition::OpenExisting: dwCreationDisposition = OPEN_EXISTING; break;
            case FileCreationDisposition::CreateAlways: dwCreationDisposition = CREATE_ALWAYS; break;
            case FileCreationDisposition::CreateNew: dwCreationDisposition = CREATE_NEW; break;
            case FileCreationDisposition::OpenOrCreate: dwCreationDisposition = OPEN_ALWAYS; break;
            case FileCreationDisposition::TruncateExisting: dwCreationDisposition = TRUNCATE_EXISTING; break;
            default: break;
            }

            DWORD dwFlags = FILE_FLAG_OVERLAPPED;
            if (hasFileMode(bufferingMode, FileBufferingMode::Sequential)) dwShareMode |= FILE_FLAG_SEQUENTIAL_SCAN;
            if (hasFileMode(bufferingMode, FileBufferingMode::Unbuffered)) dwShareMode |= FILE_FLAG_NO_BUFFERING;
            if (hasFileMode(bufferingMode, FileBufferingMode::WriteThrough)) dwShareMode |= FILE_FLAG_WRITE_THROUGH;
            if (hasFileMode(bufferingMode, FileBufferingMode::Temporary)) dwShareMode |= FILE_ATTRIBUTE_TEMPORARY;

            win32::Handle h =
                CreateFileW(path.c_str(), dwAccess, dwShareMode, nullptr, dwCreationDisposition, dwFlags, nullptr);

            if (!h.isValid()) return {unexpected, (int)GetLastError(), std::system_category()};
            if (!ctx.attach(h.get())) return {unexpected, GetLastError(), std::system_category()};

            const UCHAR flags = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE;
            if (!SetFileCompletionNotificationModes(h.get(), flags))
                return {unexpected, GetLastError(), std::system_category()};

            return h;
        }

        struct ReadOperation : FileOperation {
            using FileOperation::FileOperation;

            bool await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                bool ok = ReadFile(mFileHandle, mBuffer, mBufferSize, &mBytesTransferred, this);
                return handleIoResult(ok);
            }

            Expected<size_t, std::error_code> await_resume() noexcept {
                if (mErrorCode == ERROR_HANDLE_EOF) return 0;
                if (mErrorCode != ERROR_SUCCESS) {
                    return {unexpected, static_cast<int>(mErrorCode), std::system_category()};
                }
                return mBytesTransferred;
            }
        };

        struct WriteOperation : FileOperation {
            using FileOperation::FileOperation;

            bool await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                bool ok = WriteFile(mFileHandle, mBuffer, mBufferSize, &mBytesTransferred, this);
                return handleIoResult(ok);
            }
        };

    public:
        FileBase(const FileBase &) = delete;
        FileBase &operator=(const FileBase &) = delete;

        FileBase(FileBase &&other) = default;
        FileBase &operator=(FileBase &&other) = default;

        void close() noexcept { mHandle.close(); }

        Expected<uint64_t, std::error_code> size() const noexcept {
            LARGE_INTEGER size;
            bool          ok = GetFileSizeEx(mHandle.get(), &size);
            if (!ok) { return {unexpected, static_cast<int>(GetLastError()), std::system_category()}; }
            return size.QuadPart;
        }

        const win32::Handle &getHandle() const noexcept { return mHandle; }
    };

} // namespace xaline::coro