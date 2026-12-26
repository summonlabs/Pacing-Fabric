// The promises of the command line programs, the benchmark and the bundled
// backend. The programs run as real processes against a coordinator that this
// test hosts itself, so nothing here depends on how long a step takes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "framework.hpp"
#include "pacing/pacing.hpp"
#include "process.hpp"
#include "support.hpp"

using namespace pacing;

namespace {

ApplyRequest request_for(u64 attempt, u64 envelope, u64 epoch, u64 rate_bps) {
  ApplyRequest request{};
  request.attempt = AttemptId::from(attempt);
  request.envelope = EnvelopeRef{EnvelopeId::from(envelope), Generation::first()};
  request.flow = FlowId::from(100);
  request.authority.epoch = Epoch::from(epoch);
  request.cadence.rate_bps = rate_bps;
  request.cadence.quantum_bytes = 1500;
  request.cadence.interval_ns = 12'000;
  request.cadence.burst_bytes = 1500;
  return request;
}

BackendRef synthetic_ref() { return BackendRef{BackendId::from(9), Generation::first()}; }

}  // namespace

PF_TEST(contract_tools, a_request_of_a_discarded_epoch_is_refused) {
  SyntheticPacingBackend backend(synthetic_ref(), "synthetic");
  ApplyAck ack{};
  PF_CHECK_OK(backend.apply(request_for(1, 1, 1, 1'000'000), ack));
  PF_CHECK(ack.accepted);

  u64 discarded = 0;
  PF_CHECK_OK(backend.rebind_epoch(Epoch::from(2), discarded));
  PF_CHECK_EQ(discarded, 1ull);

  // This request was under way while the epoch advanced.
  const Status late = backend.apply(request_for(2, 1, 1, 1'000'000), ack);
  PF_CHECK(!late.ok() || !ack.accepted);
  PF_CHECK_EQ(backend.installed_count(), std::size_t{0});

  PF_CHECK_OK(backend.apply(request_for(3, 2, 2, 1'000'000), ack));
  PF_CHECK(ack.accepted);
  PF_CHECK_EQ(backend.stats().applies_accepted, 2ull);
  PF_CHECK_EQ(backend.stats().epoch_discards, 1ull);
}

PF_TEST(contract_tools, evidence_belongs_to_the_request_that_installed_it) {
  SyntheticPacingBackend backend(synthetic_ref(), "synthetic");
  ApplyAck ack{};
  const ApplyRequest installed = request_for(1, 1, 1, 1'000'000);
  PF_CHECK_OK(backend.apply(installed, ack));

  ReadbackEvidence evidence{};
  PF_CHECK_OK(backend.readback(installed, evidence));
  PF_CHECK(evidence.present);
  PF_CHECK_EQ(evidence.observed_rate_bps, 1'000'000ull);

  PF_CHECK_OK(backend.readback(request_for(1, 1, 2, 1'000'000), evidence));
  PF_CHECK(!evidence.present);
  PF_CHECK_OK(backend.readback(request_for(1, 5, 1, 1'000'000), evidence));
  PF_CHECK(!evidence.present);
}

PF_TEST(contract_tools, the_bundled_backend_keeps_the_limits_it_describes) {
  SyntheticPacingBackend backend(synthetic_ref(), "synthetic");
  const BackendDescriptor described = backend.describe();
  ApplyAck ack{};
  PF_CHECK_OK(backend.apply(request_for(1, 1, 1, described.max_rate_bps), ack));
  PF_CHECK(ack.accepted);
  PF_CHECK_OK(backend.apply(request_for(2, 1, 1, described.max_rate_bps + 1), ack));
  PF_CHECK(!ack.accepted);
  ApplyRequest burst = request_for(3, 1, 1, 1'000'000);
  burst.cadence.burst_bytes = described.max_burst_bytes + 1;
  PF_CHECK_OK(backend.apply(burst, ack));
  PF_CHECK(!ack.accepted);
}

#if defined(PF_CTL_EXE) || defined(PF_BENCH_EXE)
namespace {

struct Ran {
  int code{-1};
  std::string output{};
  std::string errors{};
};

Ran run_program(const std::string& program, const std::vector<std::string>& arguments) {
  Ran ran{};
  PF_CHECK(pf_proc::run(program, arguments, ran.code, ran.output, ran.errors));
  return ran;
}

// Runs a program whose standard output accepts nothing.
int run_without_output(const std::string& program, const std::vector<std::string>& arguments) {
#if defined(_WIN32)
  SECURITY_ATTRIBUTES inherit{};
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  // Opened for reading only: every write to it fails.
  const HANDLE closed = ::CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit,
                                      OPEN_EXISTING, 0, nullptr);
  const HANDLE silent = ::CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit,
                                      OPEN_EXISTING, 0, nullptr);
  std::string line = "\"" + program + "\"";
  for (const auto& argument : arguments) line += " " + argument;
  STARTUPINFOA startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = closed;
  startup.hStdError = silent;
  PROCESS_INFORMATION info{};
  DWORD code = 0;
  const bool started = ::CreateProcessA(nullptr, line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                        nullptr, nullptr, &startup, &info) != FALSE;
  if (started) {
    (void)::WaitForSingleObject(info.hProcess, INFINITE);
    (void)::GetExitCodeProcess(info.hProcess, &code);
    ::CloseHandle(info.hThread);
    ::CloseHandle(info.hProcess);
  }
  ::CloseHandle(closed);
  ::CloseHandle(silent);
  PF_CHECK(started);
  return static_cast<int>(code);
#else
  std::vector<char*> argv;
  argv.push_back(const_cast<char*>(program.c_str()));
  for (const auto& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
  argv.push_back(nullptr);
  const pid_t child = ::fork();
  if (child == 0) {
    const int closed = ::open("/dev/null", O_RDONLY);
    if (::dup2(closed, 1) < 0) ::_exit(0);
    ::execv(program.c_str(), argv.data());
    ::_exit(0);
  }
  int status = 0;
  PF_CHECK(child > 0 && ::waitpid(child, &status, 0) == child);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
#endif
}

}  // namespace
#endif

#if defined(PF_CTL_EXE)
namespace {

// Calls a function once, when the first envelope has been derived and before
// the caller hears about it.
class FirstEnvelope final : public IEventSink {
 public:
  void on_event(const FabricEvent& event) noexcept override {
    if (event.kind == EventKind::EnvelopeDerived && action && !done_.exchange(true)) action();
  }
  std::function<void()> action{};

 private:
  std::atomic<bool> done_{false};
};

// A coordinator behind a real loopback port. Its clock stands still, so no
// envelope expires between two programs.
class Coordinator {
 public:
  explicit Coordinator(BackendPtr backend = std::make_shared<SyntheticPacingBackend>(synthetic_ref(),
                                                                                     "synthetic"))
      : fabric_(FabricConfig{}, authority_, clock_), server_(ControlServer::Config{}, fabric_) {
    RateGrant grant{};
    grant.ref = GrantRef{GrantId::from(1), Generation::first()};
    grant.resource = ResourceId::from(1);
    grant.ceiling_bps = 10'000'000'000ull;
    grant.authoritative = true;
    authority_.install(grant);
    fabric_.set_event_sink(&first_envelope);
    PF_CHECK_OK(fabric_.initialize());
    PF_CHECK_OK(fabric_.register_backend(std::move(backend)));
    PF_CHECK_OK(server_.start(port_));
    thread_ = std::thread([this] { (void)server_.run(); });
  }
  ~Coordinator() {
    server_.stop();
    if (thread_.joinable()) thread_.join();
    (void)fabric_.shutdown();
  }
  Coordinator(const Coordinator&) = delete;
  Coordinator& operator=(const Coordinator&) = delete;

  void configure() {
    FlowBinding binding{};
    binding.flow = FlowId::from(100);
    binding.resource = ResourceRef{ResourceId::from(1), Generation::first()};
    binding.path = pacing::PathRef{pacing::PathId::from(1), Generation::first()};
    PF_CHECK_OK(fabric_.bind_flow(binding));
    PacingPolicy policy{};
    policy.ref.id = PolicyId::from(1);
    policy.resource = ResourceId::from(1);
    policy.path = binding.path;
    policy.rate_bps = 1'000'000'000ull;
    policy.quantum_bytes = 1500;
    policy.window_ns = 1'000'000;
    PF_CHECK_STATUS_OK(fabric_.publish_policy(policy));
  }

  // Runs pacingctl against this coordinator.
  Ran ctl(std::vector<std::string> arguments) {
    arguments.insert(arguments.begin(), {"--port", port()});
    return run_program(PF_CTL_EXE, arguments);
  }
  // Runs pacing-agent against this coordinator.
  Ran agent(std::vector<std::string> arguments) {
    arguments.insert(arguments.begin(), {"--port", port()});
    return run_program(PF_AGENT_EXE, arguments);
  }

  [[nodiscard]] std::string port() const { return std::to_string(port_); }
  [[nodiscard]] PacingFabric& fabric() noexcept { return fabric_; }
  [[nodiscard]] ControlServer& server() noexcept { return server_; }

  FirstEnvelope first_envelope{};

 private:
  pf_test::ManualClock clock_{1'000'000};
  StaticRateAuthority authority_{};
  PacingFabric fabric_;
  ControlServer server_;
  u16 port_{0};
  std::thread thread_{};
};

std::vector<std::string> publish_with(const std::vector<std::string>& more) {
  std::vector<std::string> arguments{"publish-policy", "--policy",    "1",      "--resource", "1",
                                     "--quantum",      "1500", "--window-ns", "1000000"};
  arguments.insert(arguments.end(), more.begin(), more.end());
  return arguments;
}

// A daemon of its own, for what only the real program can show.
class Daemon {
 public:
  explicit Daemon(std::vector<std::string> arguments) {
    port_file_ = (std::filesystem::path(directory_.path()) / "port.txt").string();
    arguments.insert(arguments.end(), {"--port", "0", "--port-file", port_file_, "--quiet"});
    PF_CHECK(pf_proc::Child::spawn(PF_DAEMON_EXE, arguments, child_));
    std::string text;
    while (!pf_proc::read_text_file(port_file_, text) || text.empty()) {
      PF_CHECK(child_.running());
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    const u16 port = static_cast<u16>(std::strtoul(text.c_str(), nullptr, 10));
    PF_CHECK_OK(client.connect_loopback(port, 400, 25));
    PF_CHECK_OK(client.handshake("contract"));
  }

  int stop() {
    int code = -1;
    PF_CHECK_RESPONSE(client.stop(), ErrorCode::Ok);
    PF_CHECK(child_.wait(code));
    return code;
  }

  ControlClient client{};

 private:
  pf_test::TempDir directory_{"contract_daemon"};
  std::string port_file_{};
  pf_proc::Child child_{};
};

}  // namespace

PF_TEST(contract_tools, a_wrong_number_publishes_no_policy) {
  Coordinator coordinator;
  for (const char* const text : {"1x", "-1", "+1", " 1", "", "18446744073709551616"}) {
    const Ran ran = coordinator.ctl(publish_with({"--rate-bps", text}));
    PF_CHECK_EQ(ran.code, 2);
    PF_CHECK(!ran.errors.empty());
    PF_CHECK(!coordinator.fabric().policy(PolicyId::from(1)));
  }
  PF_CHECK_EQ(coordinator.ctl(publish_with({"--rate-bps", "1000000"})).code, 0);
  const auto published = coordinator.fabric().policy(PolicyId::from(1));
  PF_CHECK(published.ok() && published.value().rate_bps == 1'000'000);
}

PF_TEST(contract_tools, an_unknown_or_repeated_option_publishes_no_policy) {
  Coordinator coordinator;
  const std::vector<std::vector<std::string>> wrong{
      {"--rate-bsp", "1000000"},
      {"--rate-bps", "1000000", "--rate-bps", "2000000"},
      {"--flow", "100"},
      {"--port", coordinator.port()}};
  for (const auto& more : wrong) {
    const Ran ran = coordinator.ctl(publish_with(more));
    PF_CHECK_EQ(ran.code, 2);
    PF_CHECK(!ran.errors.empty());
    PF_CHECK(!coordinator.fabric().policy(PolicyId::from(1)));
  }
}

PF_TEST(contract_tools, the_operator_sees_the_result_of_every_command) {
  Coordinator coordinator;
  const auto ctl = [&coordinator](std::vector<std::string> arguments) {
    const Ran ran = coordinator.ctl(std::move(arguments));
    PF_CHECK_EQ(ran.code, 0);
    return ran.output;
  };
  const auto has = [](const std::string& text, const char* part) {
    return text.find(part) != std::string::npos;
  };
  PF_CHECK_EQ(ctl({"bind-flow", "--flow", "100", "--resource", "1"}),
              std::string("flow=100 generation=1\n"));
  PF_CHECK_EQ(ctl(publish_with({"--shape", "uniform"})), std::string("policy=1 generation=1\n"));
  PF_CHECK(has(ctl({"derive", "--flow", "100"}), "authority flow=100@1"));
  PF_CHECK_EQ(ctl({"apply", "--envelope", "1", "--backend", "9"}), std::string("attempt=1\n"));
  PF_CHECK(has(ctl({"verify", "--attempt", "1"}), "state=APPLIED effect=SYNTHETIC_VERIFIED"));
  PF_CHECK(has(ctl({"explain", "--flow", "100"}), "SYNTHETIC_VERIFIED"));
  PF_CHECK(has(ctl({"stats"}), "envelopes_derived=1\n"));
  PF_CHECK(has(ctl({"backends"}), "nature=SYNTHETIC"));
  PF_CHECK(has(ctl({"recover"}), "performed=false\n"));
  PF_CHECK_EQ(ctl({"revoke", "--envelope", "1"}), std::string("ok\n"));
  PF_CHECK_EQ(ctl({"advance-epoch"}), std::string("epoch=2\n"));
  PF_CHECK(has(ctl({"epoch"}), "epoch=2 "));
  PF_CHECK_EQ(ctl({"stop"}), std::string("ok\n"));
}

PF_TEST(contract_tools, verify_succeeds_only_for_a_verified_effect) {
  pf_test::LoopbackBackend::Options blind{};
  blind.drop_readback = true;
  Coordinator coordinator(std::make_shared<pf_test::LoopbackBackend>(synthetic_ref(), blind));
  coordinator.configure();
  PF_CHECK_EQ(coordinator.ctl({"derive", "--flow", "100"}).code, 0);
  PF_CHECK_EQ(coordinator.ctl({"apply", "--envelope", "1", "--backend", "9"}).code, 0);
  PF_CHECK_EQ(coordinator.ctl({"verify", "--attempt", "1"}).code, 1);
}

PF_TEST(contract_tools, unwritten_output_of_the_control_tool_is_no_success) {
  Coordinator coordinator;
  PF_CHECK_EQ(coordinator.ctl({"epoch"}).code, 0);
  PF_CHECK_NE(run_without_output(PF_CTL_EXE, {"--port", coordinator.port(), "epoch"}), 0);
}

PF_TEST(contract_tools, unwritten_output_of_the_agent_is_no_success) {
  Coordinator coordinator;
  coordinator.configure();
  PF_CHECK_EQ(coordinator.agent({}).code, 0);
  PF_CHECK_NE(run_without_output(PF_AGENT_EXE, {"--port", coordinator.port()}), 0);
}

PF_TEST(contract_tools, a_fenced_agent_stops_and_reports_it) {
  Coordinator coordinator;
  coordinator.configure();
  coordinator.first_envelope.action = [&coordinator] { (void)coordinator.fabric().advance_epoch(); };
  const Ran ran = coordinator.agent({"--iterations", "50"});
  PF_CHECK_NE(ran.code, 0);
  PF_CHECK(!ran.errors.empty());
  // One derivation, one refused application, and nothing after it.
  PF_CHECK_EQ(coordinator.server().dispatcher().requests_served(), 2ull);
}

PF_TEST(contract_tools, an_agent_that_lost_its_coordinator_reports_it) {
  Coordinator coordinator;
  coordinator.configure();
  coordinator.first_envelope.action = [&coordinator] { coordinator.server().stop(); };
  const Ran ran = coordinator.agent({"--iterations", "50"});
  PF_CHECK_NE(ran.code, 0);
  PF_CHECK(!ran.errors.empty());
}

PF_TEST(contract_tools, an_agent_whose_work_was_refused_reports_it) {
  Coordinator coordinator;
  coordinator.configure();
  PF_CHECK_EQ(coordinator.agent({"--iterations", "3"}).code, 0);
  const Ran ran = coordinator.agent({"--flow", "7", "--iterations", "3"});
  PF_CHECK_NE(ran.code, 0);
  PF_CHECK(ran.output.find("iteration 2 derive refused") != std::string::npos);
}

PF_TEST(contract_tools, the_agent_refuses_wrong_options) {
  Coordinator coordinator;
  coordinator.configure();
  const std::vector<std::vector<std::string>> wrong{
      {"--pause-ms", "-1"},
      {"--pause-ms", "18446744073709551615"},
      {"--backend", "18446744073709551616"},
      {"--iterations", "1", "--iterations", "2"},
      {"--ready-file", ""}};
  for (const auto& arguments : wrong) PF_CHECK_EQ(coordinator.agent(arguments).code, 2);
  PF_CHECK_EQ(coordinator.server().dispatcher().requests_served(), 0ull);
}

PF_TEST(contract_tools, the_daemon_refuses_wrong_options) {
  // The port is taken, so that no wrong command line can leave a daemon behind.
  FrameListener holder;
  u16 taken = 0;
  PF_CHECK_OK(holder.listen_loopback(0, taken));
  const std::string port = std::to_string(taken);
  const std::vector<std::vector<std::string>> wrong{
      {"--durable", ""},
      {"--port-file", "--quiet"},
      {"--ceiling-bps", "-1"},
      {"--ceiling-bps", "18446744073709551616"},
      {"--resource", "0"},
      {"--resource", "1", "--resource", "2"},
      {"--name", std::string(65, 'n')}};
  for (auto arguments : wrong) {
    arguments.insert(arguments.end(), {"--port", port});
    const Ran ran = run_program(PF_DAEMON_EXE, arguments);
    PF_CHECK_EQ(ran.code, 2);
    PF_CHECK(ran.errors.find("usage:") != std::string::npos);
  }
}

PF_TEST(contract_tools, a_start_on_a_taken_port_costs_no_epoch) {
  const pf_test::TempDir untouched("contract_epoch");
  const pf_test::TempDir refused("contract_epoch");
  FrameListener holder;
  u16 taken = 0;
  PF_CHECK_OK(holder.listen_loopback(0, taken));
  const Ran ran =
      run_program(PF_DAEMON_EXE, {"--port", std::to_string(taken), "--durable", refused.path()});
  PF_CHECK_NE(ran.code, 0);
  PF_CHECK(ran.errors.find("listen failed") != std::string::npos);

  Daemon first({"--durable", untouched.path()});
  Daemon second({"--durable", refused.path()});
  PF_CHECK_EQ(second.client.stamp().epoch, first.client.stamp().epoch);
  PF_CHECK_EQ(second.stop(), 0);
  PF_CHECK_EQ(first.stop(), 0);
}

PF_TEST(contract_tools, the_port_file_is_replaced_in_one_step) {
  const pf_test::TempDir directory("contract_port");
  const std::string port_file = (std::filesystem::path(directory.path()) / "port.txt").string();
  const std::string earlier = (std::filesystem::path(directory.path()) / "earlier.txt").string();
  {
    std::ofstream out(port_file);
    out << "1\n";
  }
  // A second name for the earlier file: it changes only when that file itself
  // is emptied and written again, which is what a reader could observe.
  std::error_code ec;
  std::filesystem::create_hard_link(port_file, earlier, ec);
  PF_CHECK(!ec);

  pf_proc::Child child;
  PF_CHECK(pf_proc::Child::spawn(PF_DAEMON_EXE, {"--port", "0", "--port-file", port_file, "--quiet"}, child));
  std::string text;
  while (!pf_proc::read_text_file(port_file, text) || text.empty() || text == "1") {
    PF_CHECK(child.running());
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::string kept;
  PF_CHECK(pf_proc::read_text_file(earlier, kept));
  PF_CHECK_EQ(kept, std::string("1"));

  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(static_cast<u16>(std::strtoul(text.c_str(), nullptr, 10)), 400, 25));
  PF_CHECK_OK(client.handshake("contract"));
  PF_CHECK_RESPONSE(client.stop(), ErrorCode::Ok);
  int code = -1;
  PF_CHECK(child.wait(code));
  PF_CHECK_EQ(code, 0);
}

PF_TEST(contract_tools, the_configured_grant_generation_reaches_the_envelope) {
  Daemon daemon({"--grant-generation", "7"});
  FlowBinding binding{};
  binding.flow = FlowId::from(100);
  binding.resource = ResourceRef{ResourceId::from(1), Generation::first()};
  binding.path = pacing::PathRef{pacing::PathId::from(1), Generation::first()};
  PF_CHECK_RESPONSE(daemon.client.bind_flow(binding), ErrorCode::Ok);
  PacingPolicy policy{};
  policy.ref.id = PolicyId::from(1);
  policy.resource = ResourceId::from(1);
  policy.path = binding.path;
  policy.quantum_bytes = 1500;
  policy.window_ns = 1'000'000;
  PF_CHECK_RESPONSE(daemon.client.publish_policy(policy), ErrorCode::Ok);
  const ControlResponse derived = daemon.client.derive_envelope(FlowId::from(100));
  PF_CHECK_RESPONSE(derived, ErrorCode::Ok);
  ByteReader reader(std::span<const u8>(derived.payload.data(), derived.payload.size()));
  PacingEnvelope envelope{};
  PF_CHECK_OK(decode_envelope_payload(reader, Limits{}, envelope));
  PF_CHECK_EQ(envelope.authority.rate_grant.generation.value(), 7ull);
  PF_CHECK_EQ(daemon.stop(), 0);
}
#endif

#if defined(PF_BENCH_EXE)
namespace {

// The number behind a label of the benchmark report.
u64 reported(const std::string& report, const std::string& label) {
  const std::size_t at = report.find(label);
  PF_CHECK(at != std::string::npos);
  const std::size_t colon = report.find(':', at);
  PF_CHECK(colon != std::string::npos);
  return std::strtoull(report.c_str() + colon + 1, nullptr, 10);
}

void set_variable(const char* name, const std::string& value) {
#if defined(_WIN32)
  (void)::_putenv_s(name, value.c_str());
#else
  (void)::setenv(name, value.c_str(), 1);
#endif
}

}  // namespace

PF_TEST(contract_tools, the_benchmark_does_not_report_refused_work_as_success) {
  for (int round = 0; round < 5; ++round) {
    const Ran ran = run_program(PF_BENCH_EXE, {"--flows", "2000", "--iterations", "2", "--threads", "8"});
    PF_CHECK(ran.output.find("SYNTHETIC") != std::string::npos);
    const bool complete =
        reported(ran.output, "effects verified") == 4000 && reported(ran.output, "refusals") == 0;
    PF_CHECK_EQ(ran.code == 0, complete);
  }
}

PF_TEST(contract_tools, the_benchmark_refuses_wrong_options) {
  const std::vector<std::vector<std::string>> wrong{
      {"--flows", "1x"},
      {"--flows", "10", "--flows", "20"},
      {"--flows", "10", "--threads", "100000"},
      {"--flows", "18446744073709551615"},
      {"--iterations"}};
  for (const auto& arguments : wrong) {
    const Ran ran = run_program(PF_BENCH_EXE, arguments);
    PF_CHECK_EQ(ran.code, 2);
    PF_CHECK(ran.errors.find("usage:") != std::string::npos);
  }
}

PF_TEST(contract_tools, a_durable_benchmark_leaves_other_directories_alone) {
  const pf_test::TempDir directory("contract_bench");
  const std::filesystem::path other = std::filesystem::path(directory.path()) / "pacing_fabric_bench";
  std::filesystem::create_directories(other);
  {
    std::ofstream out(other / "keep.txt");
    out << "keep\n";
  }
#if defined(_WIN32)
  const std::vector<const char*> names{"TMP", "TEMP"};
#else
  const std::vector<const char*> names{"TMPDIR"};
#endif
  const std::string before = std::filesystem::temp_directory_path().string();
  for (const char* const name : names) set_variable(name, directory.path());
  int code = -1;
  std::string output;
  std::string errors;
  const bool finished = pf_proc::run(
      PF_BENCH_EXE, {"--flows", "5", "--iterations", "1", "--threads", "1", "--durable"}, code, output, errors);
  for (const char* const name : names) set_variable(name, before);
  PF_CHECK(finished);
  PF_CHECK_EQ(code, 0);
  PF_CHECK(std::filesystem::exists(other / "keep.txt"));
  std::size_t entries = 0;
  for (const auto& entry : std::filesystem::directory_iterator(directory.path())) {
    (void)entry;
    ++entries;
  }
  PF_CHECK_EQ(entries, std::size_t{1});
}

PF_TEST(contract_tools, unwritten_output_of_the_benchmark_is_no_success) {
  const std::vector<std::string> arguments{"--flows", "5", "--iterations", "1", "--threads", "1"};
  PF_CHECK_EQ(run_program(PF_BENCH_EXE, arguments).code, 0);
  PF_CHECK_NE(run_without_output(PF_BENCH_EXE, arguments), 0);
}
#endif
