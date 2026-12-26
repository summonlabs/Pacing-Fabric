// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "process.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace pf_proc {
namespace {

#if defined(_WIN32)
// Quotes one argument the way the C runtime of the child takes it apart again.
std::string quoted(const std::string& argument) {
  std::string out = "\"";
  std::size_t backslashes = 0;
  for (const char c : argument) {
    if (c == '\\') {
      ++backslashes;
      continue;
    }
    out.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
    backslashes = 0;
    out.push_back(c);
  }
  out.append(backslashes * 2, '\\');
  out.push_back('"');
  return out;
}

unsigned long own_pid() { return ::GetCurrentProcessId(); }
#else
unsigned long own_pid() { return static_cast<unsigned long>(::getpid()); }
#endif

std::string whole_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream buffer;
  buffer << in.rdbuf();
  std::string text = buffer.str();
  std::string out;
  for (const char c : text) {
    if (c != '\r') out.push_back(c);
  }
  return out;
}

}  // namespace

Child::~Child() {
  // A helper process that outlives its owner would keep the executable locked
  // and leak a coordinator into the next run.
  if (valid()) {
    (void)kill_hard();
    int exit_code = 0;
    (void)wait(exit_code);
  }
  close_handles();
}

Child::Child(Child&& other) noexcept { *this = std::move(other); }

Child& Child::operator=(Child&& other) noexcept {
  if (this != &other) {
    close_handles();
#if defined(_WIN32)
    process_ = other.process_;
    other.process_ = nullptr;
#else
    ended_ = other.ended_;
    status_ = other.status_;
    other.ended_ = false;
#endif
    pid_ = other.pid_;
    other.pid_ = 0;
  }
  return *this;
}

void Child::close_handles() {
#if defined(_WIN32)
  if (process_ != nullptr) {
    ::CloseHandle(static_cast<HANDLE>(process_));
    process_ = nullptr;
  }
#else
  ended_ = false;
#endif
  pid_ = 0;
}

void Child::release() { close_handles(); }

bool Child::spawn(const std::string& executable, const std::vector<std::string>& arguments,
                  Child& out) {
#if defined(_WIN32)
  std::string command_line = quoted(executable);
  for (const auto& argument : arguments) {
    command_line += " " + quoted(argument);
  }
  std::vector<char> mutable_line(command_line.begin(), command_line.end());
  mutable_line.push_back('\0');

  STARTUPINFOA startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION info{};
  const BOOL created =
      ::CreateProcessA(nullptr, mutable_line.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup, &info);
  if (created == FALSE) return false;
  ::CloseHandle(info.hThread);
  out.release();
  out.process_ = static_cast<void*>(info.hProcess);
  out.pid_ = static_cast<unsigned long>(info.dwProcessId);
  return true;
#else
  std::vector<char*> argv;
  argv.push_back(const_cast<char*>(executable.c_str()));
  for (const auto& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
  argv.push_back(nullptr);
  const pid_t child = ::fork();
  if (child < 0) return false;
  if (child == 0) {
    ::execv(executable.c_str(), argv.data());
    ::_exit(127);
  }
  out.release();
  out.pid_ = static_cast<unsigned long>(child);
  return true;
#endif
}

bool Child::running() const {
#if defined(_WIN32)
  if (process_ == nullptr) return false;
  return ::WaitForSingleObject(static_cast<HANDLE>(process_), 0) == WAIT_TIMEOUT;
#else
  if (pid_ == 0) return false;
  if (!ended_ && ::waitpid(static_cast<pid_t>(pid_), &status_, WNOHANG) != 0) ended_ = true;
  return !ended_;
#endif
}

bool Child::kill_hard() {
#if defined(_WIN32)
  if (process_ == nullptr) return false;
  return ::TerminateProcess(static_cast<HANDLE>(process_), 0xDEADu) != FALSE;
#else
  return running() && ::kill(static_cast<pid_t>(pid_), SIGKILL) == 0;
#endif
}

bool Child::wait(int& exit_code) {
#if defined(_WIN32)
  if (process_ == nullptr) return false;
  const DWORD waited = ::WaitForSingleObject(static_cast<HANDLE>(process_), INFINITE);
  if (waited != WAIT_OBJECT_0) return false;
  DWORD code = 0;
  if (::GetExitCodeProcess(static_cast<HANDLE>(process_), &code) == FALSE) return false;
  exit_code = static_cast<int>(code);
  close_handles();
  return true;
#else
  if (pid_ == 0) return false;
  if (!ended_ && ::waitpid(static_cast<pid_t>(pid_), &status_, 0) < 0) return false;
  exit_code = WIFEXITED(status_) ? WEXITSTATUS(status_) : 128 + WTERMSIG(status_);
  close_handles();
  return true;
#endif
}

bool run(const std::string& executable, const std::vector<std::string>& arguments, int& exit_code,
         std::string& output, std::string& errors) {
  static std::atomic<unsigned> sequence{0};
  const std::string stem = (std::filesystem::temp_directory_path() /
                            ("pacing_fabric_run_" + std::to_string(own_pid()) + "_" +
                             std::to_string(sequence.fetch_add(1))))
                               .string();
  const std::string out_path = stem + ".out";
  const std::string err_path = stem + ".err";
  bool finished = false;
#if defined(_WIN32)
  SECURITY_ATTRIBUTES inherit{};
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  HANDLE out_file = ::CreateFileA(out_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit,
                                  CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  HANDLE err_file = ::CreateFileA(err_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit,
                                  CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  std::string command_line = quoted(executable);
  for (const auto& argument : arguments) command_line += " " + quoted(argument);
  STARTUPINFOA startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = out_file;
  startup.hStdError = err_file;
  PROCESS_INFORMATION info{};
  if (::CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                       nullptr, &startup, &info) != FALSE) {
    (void)::WaitForSingleObject(info.hProcess, INFINITE);
    DWORD code = 0;
    finished = ::GetExitCodeProcess(info.hProcess, &code) != FALSE;
    exit_code = static_cast<int>(code);
    ::CloseHandle(info.hThread);
    ::CloseHandle(info.hProcess);
  }
  ::CloseHandle(out_file);
  ::CloseHandle(err_file);
#else
  std::vector<char*> argv;
  argv.push_back(const_cast<char*>(executable.c_str()));
  for (const auto& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
  argv.push_back(nullptr);
  const pid_t child = ::fork();
  if (child == 0) {
    const int out_file = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    const int err_file = ::open(err_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (::dup2(out_file, 1) < 0 || ::dup2(err_file, 2) < 0) ::_exit(126);
    ::execv(executable.c_str(), argv.data());
    ::_exit(127);
  }
  int status = 0;
  if (child > 0 && ::waitpid(child, &status, 0) == child) {
    finished = true;
    exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  }
#endif
  output = whole_file(out_path);
  errors = whole_file(err_path);
  std::error_code ec;
  std::filesystem::remove(out_path, ec);
  std::filesystem::remove(err_path, ec);
  return finished;
}

std::uint16_t pick_free_loopback_port() {
#if defined(_WIN32)
  WSADATA data{};
  const bool started = ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
  SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    if (started) ::WSACleanup();
    return 0;
  }
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  if (::bind(s, reinterpret_cast<sockaddr*>(&address), static_cast<int>(sizeof(address))) != 0) {
    ::closesocket(s);
    if (started) ::WSACleanup();
    return 0;
  }
  int length = static_cast<int>(sizeof(address));
  if (::getsockname(s, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    ::closesocket(s);
    if (started) ::WSACleanup();
    return 0;
  }
  const std::uint16_t port = ntohs(address.sin_port);
  ::closesocket(s);
  if (started) ::WSACleanup();
  return port;
#else
  const int s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s < 0) return 0;
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  std::uint16_t port = 0;
  if (::bind(s, reinterpret_cast<sockaddr*>(&address), length) == 0 &&
      ::getsockname(s, reinterpret_cast<sockaddr*>(&address), &length) == 0) {
    port = ntohs(address.sin_port);
  }
  ::close(s);
  return port;
#endif
}

bool wait_for_file(const std::string& path, unsigned attempts, unsigned delay_ms) {
  for (unsigned attempt = 0; attempt < attempts; ++attempt) {
    std::ifstream probe(path);
    if (probe.good()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
  }
  return false;
}

bool read_text_file(const std::string& path, std::string& out) {
  std::ifstream in(path);
  if (!in.good()) return false;
  std::ostringstream buffer;
  buffer << in.rdbuf();
  out = buffer.str();
  while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
    out.pop_back();
  }
  return true;
}

}  // namespace pf_proc
