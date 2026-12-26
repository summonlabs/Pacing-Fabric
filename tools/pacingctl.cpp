// pacingctl - operator command line for a running Pacing Fabric coordinator.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "pacing/pacing.hpp"

namespace {

void usage() {
  std::fprintf(stderr,
               "usage: pacingctl --port N <command> [options]\n"
               "commands:\n"
               "  epoch\n"
               "  stats\n"
               "  backends\n"
               "  recover\n"
               "  advance-epoch\n"
               "  stop\n"
               "  bind-flow    --flow N --resource N [--resource-gen N] [--path N] [--path-gen N]\n"
               "               [--service-class N] [--burst-bytes N] [--burst-packets N]\n"
               "  publish-policy --policy N --resource N [--path N] --quantum N --window-ns N\n"
               "               [--rate-bps N] [--rate-share-ppm N] [--min-rate-bps N] [--burst-bytes N]\n"
               "               [--burst-packets N] [--path-gen N] [--shape uniform|windowed|token-bucket]\n"
               "  derive       --flow N\n"
               "  apply        --envelope N --backend N [--attempt N]\n"
               "  verify       --attempt N\n"
               "  cancel       --attempt N [--reason TEXT]\n"
               "  revoke       --envelope N [--reason TEXT]\n"
               "  revalidate   --attempt N\n"
               "  explain      --flow N\n");
}

// Digits only, the whole text, and nothing that does not fit: a sign, a blank
// or a value above the type is refused instead of becoming another number.
bool parse_u64(const char* text, pacing::u64& out) {
  if (text == nullptr) return false;
  const char* const end = text + std::strlen(text);
  pacing::u64 value = 0;
  const auto parsed = std::from_chars(text, end, value);
  if (parsed.ec != std::errc{} || parsed.ptr != end) return false;
  out = value;
  return true;
}

int fail(const std::string& message) {
  std::fprintf(stderr, "pacingctl: %s\n", message.c_str());
  return 2;
}

// What each command reads. Anything else is refused before the coordinator is
// asked: a dropped option or a number that falls back to its default would
// change pacing in a way nobody asked for.
struct Command {
  std::string name;
  std::vector<std::string> required;
  std::vector<std::string> optional;
};

const std::vector<Command>& commands() {
  static const std::vector<Command> known{
      {"epoch", {}, {}},
      {"stats", {}, {}},
      {"backends", {}, {}},
      {"recover", {}, {}},
      {"advance-epoch", {}, {}},
      {"stop", {}, {}},
      {"bind-flow",
       {"flow", "resource"},
       {"resource-gen", "path", "path-gen", "service-class", "burst-bytes", "burst-packets"}},
      {"publish-policy",
       {"policy", "resource"},
       {"path", "path-gen", "quantum", "window-ns", "rate-bps", "rate-share-ppm", "min-rate-bps",
        "burst-bytes", "burst-packets", "shape"}},
      {"derive", {"flow"}, {}},
      {"apply", {"envelope", "backend"}, {"attempt"}},
      {"verify", {"attempt"}, {}},
      {"cancel", {"attempt"}, {"reason"}},
      {"revoke", {"envelope"}, {"reason"}},
      {"revalidate", {"attempt"}, {}},
      {"explain", {"flow"}, {}}};
  return known;
}

bool contains(const std::vector<std::string>& names, const std::string& name) {
  return std::find(names.begin(), names.end(), name) != names.end();
}

int refused(const pacing::ControlResponse& response) {
  std::printf("%s: %s\n", std::string(pacing::to_string(response.code)).c_str(),
              response.detail.c_str());
  return 1;
}

unsigned long long wide(pacing::u64 value) { return static_cast<unsigned long long>(value); }

const char* yes_no(bool value) { return value ? "true" : "false"; }

// The counters in the order in which the coordinator sends them.
bool print_stats(pacing::ByteReader& reader) {
  static const char* const names[] = {
      "envelopes_derived", "envelopes_refused",  "applies_requested",
      "applies_reserved",  "applies_committed",  "applies_unverified",
      "applies_mismatched", "applies_refused",   "duplicate_applies",
      "late_completions_discarded", "cancellations", "revocations",
      "fences",            "stale_rejections",   "revalidations",
      "readback_unavailable", "events_emitted",  "journal_appends",
      "checkpoints",       "envelopes_evicted",  "attempts_evicted",
      "requests_served",   "requests_refused",   "requests_stale"};
  const pacing::u32 count = reader.u32v();
  for (pacing::u32 i = 0; i < count && reader.ok(); ++i) {
    const pacing::u64 value = reader.u64v();
    if (!reader.ok()) break;
    if (i < sizeof(names) / sizeof(names[0])) {
      std::printf("%s=%llu\n", names[i], wide(value));
    } else {
      std::printf("counter_%u=%llu\n", static_cast<unsigned>(i), wide(value));
    }
  }
  return reader.ok();
}

bool print_backends(pacing::ByteReader& reader, const pacing::Limits& limits) {
  const pacing::u32 count = reader.u32v();
  if (reader.ok() && count == 0) std::printf("no backend is registered\n");
  for (pacing::u32 i = 0; i < count && reader.ok(); ++i) {
    pacing::BackendDescriptor backend{};
    if (!pacing::decode_backend_descriptor(reader, limits, backend).ok()) return false;
    std::printf("backend=%llu generation=%llu name=%s nature=%s readback=%s max_rate_bps=%llu "
                "max_burst_bytes=%llu\n",
                wide(backend.ref.id.value()), wide(backend.ref.generation.value()),
                backend.name.c_str(), std::string(pacing::to_string(backend.nature)).c_str(),
                yes_no(backend.supports_readback), wide(backend.max_rate_bps),
                wide(backend.max_burst_bytes));
  }
  return reader.ok();
}

bool print_recovery(pacing::ByteReader& reader, const pacing::Limits& limits) {
  static const char* const names[] = {
      "bindings_restored",      "policies_restored",
      "envelopes_invalidated",  "attempts_requiring_revalidation",
      "attempts_ambiguous",     "backends_requiring_registration",
      "records_replayed",       "records_rejected",
      "epoch",                  "boot_counter",
      "boot_nonce"};
  const bool performed = reader.boolean();
  const bool directory = reader.boolean();
  if (!reader.ok()) return false;
  std::printf("performed=%s\ndurable_directory_used=%s\n", yes_no(performed), yes_no(directory));
  for (const char* const name : names) {
    const pacing::u64 value = reader.u64v();
    if (!reader.ok()) return false;
    std::printf("%s=%llu\n", name, wide(value));
  }
  const auto code = static_cast<pacing::ErrorCode>(reader.u16v());
  const std::string detail = reader.str(limits.max_explanation_bytes);
  if (!reader.ok()) return false;
  std::printf("code=%s\ndetail=%s\n", std::string(pacing::to_string(code)).c_str(), detail.c_str());
  return true;
}

int run(int argc, char** argv) {
  if (argc < 4) {
    usage();
    return 2;
  }

  pacing::u16 port = 0;
  std::string command;
  std::vector<std::pair<std::string, std::string>> args;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    const char* next = (i + 1 < argc) ? argv[i + 1] : nullptr;
    if (arg == "--port") {
      pacing::u64 value = 0;
      if (port != 0) return fail("repeated option --port");
      if (!parse_u64(next, value) || value == 0 || value > 65535) return fail("bad --port");
      port = static_cast<pacing::u16>(value);
      ++i;
    } else if (arg.rfind("--", 0) == 0) {
      if (next == nullptr) return fail("option requires a value");
      args.emplace_back(arg.substr(2), next);
      ++i;
    } else if (command.empty()) {
      command = arg;
    } else {
      return fail("unexpected argument");
    }
  }
  if (command.empty() || port == 0) {
    usage();
    return 2;
  }

  const auto known = std::find_if(commands().begin(), commands().end(),
                                  [&command](const Command& entry) { return entry.name == command; });
  if (known == commands().end()) {
    usage();
    return 2;
  }
  pacing::CadenceShape shape{};
  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& name = args[i].first;
    const std::string& text = args[i].second;
    if (!contains(known->required, name) && !contains(known->optional, name)) {
      return fail("unknown option --" + name + " for " + command);
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (args[j].first == name) return fail("repeated option --" + name);
    }
    pacing::u64 number = 0;
    if (name == "shape") {
      if (!pacing::parse_cadence_shape(text, shape)) return fail("bad --shape");
    } else if (name != "reason" && !parse_u64(text.c_str(), number)) {
      return fail("bad number for --" + name);
    }
  }

  auto value_of = [&args](const std::string& key, pacing::u64 fallback) {
    for (const auto& entry : args) {
      if (entry.first == key) {
        pacing::u64 parsed = 0;
        if (parse_u64(entry.second.c_str(), parsed)) return parsed;
      }
    }
    return fallback;
  };
  auto text_of = [&args](const std::string& key, const std::string& fallback) {
    for (const auto& entry : args) {
      if (entry.first == key) return entry.second;
    }
    return fallback;
  };
  auto has = [&args](const std::string& key) {
    for (const auto& entry : args) {
      if (entry.first == key) return true;
    }
    return false;
  };

  for (const std::string& name : known->required) {
    if (!has(name)) return fail("missing option --" + name + " for " + command);
  }

  if (!pacing::transport_global_init().ok()) return fail("transport initialisation failed");
  pacing::ControlClient client;
  const pacing::Status connected = client.connect_loopback(port, 400, 25);
  if (!connected.ok()) {
    std::fprintf(stderr, "pacingctl: connect failed: %s\n", connected.to_string().c_str());
    return 3;
  }
  const pacing::Status handshake = client.handshake("pacingctl");
  if (!handshake.ok()) {
    std::fprintf(stderr, "pacingctl: handshake failed: %s\n", handshake.to_string().c_str());
    return 3;
  }

  const pacing::Limits limits{};
  pacing::ControlResponse response{};

  if (command == "epoch" || command == "stats" || command == "backends" || command == "recover" ||
      command == "stop") {
    if (command == "epoch") response = client.epoch();
    else if (command == "stats") response = client.stats();
    else if (command == "backends") response = client.backends();
    else if (command == "recover") response = client.recover();
    else response = client.stop();
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    if (command == "epoch") {
      pacing::Epoch epoch{};
      pacing::BootId boot{};
      bool running = false;
      if (pacing::decode_epoch_payload(reader, epoch, boot, running).ok()) {
        std::printf("epoch=%llu boot_counter=%llu boot_nonce=%llu running=%s\n",
                    static_cast<unsigned long long>(epoch.value()),
                    static_cast<unsigned long long>(boot.counter),
                    static_cast<unsigned long long>(boot.nonce), running ? "true" : "false");
        return 0;
      }
      return fail("bad epoch payload");
    }
    if (command == "stats") return print_stats(reader) ? 0 : fail("bad stats payload");
    if (command == "backends") return print_backends(reader, limits) ? 0 : fail("bad backends payload");
    if (command == "recover") return print_recovery(reader, limits) ? 0 : fail("bad recover payload");
    std::printf("ok\n");
    return 0;
  }

  if (command == "advance-epoch") {
    response = client.advance_epoch();
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    const pacing::u64 epoch = reader.u64v();
    if (!reader.ok()) return fail("bad advance-epoch payload");
    std::printf("epoch=%llu\n", wide(epoch));
    return 0;
  }

  if (command == "bind-flow") {
    pacing::FlowBinding binding{};
    binding.flow = pacing::FlowId::from(value_of("flow", 0));
    binding.resource = pacing::ResourceRef{pacing::ResourceId::from(value_of("resource", 0)),
                                           pacing::Generation::from(value_of("resource-gen", 1))};
    binding.path = pacing::PathRef{pacing::PathId::from(value_of("path", 1)),
                                   pacing::Generation::from(value_of("path-gen", 1))};
    binding.service_class = pacing::ServiceClassId::from(value_of("service-class", 0));
    binding.declared_max_burst_bytes = value_of("burst-bytes", 0);
    binding.declared_max_burst_packets = value_of("burst-packets", 0);
    response = client.bind_flow(binding);
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    const pacing::u64 generation = reader.u64v();
    if (!reader.ok()) return fail("bad bind-flow payload");
    std::printf("flow=%llu generation=%llu\n", wide(binding.flow.value()), wide(generation));
    return 0;
  }

  if (command == "publish-policy") {
    pacing::PacingPolicy policy{};
    policy.ref.id = pacing::PolicyId::from(value_of("policy", 0));
    policy.ref.generation = pacing::Generation::unknown();
    policy.layer = pacing::PacingLayer::Resource;
    policy.resource = pacing::ResourceId::from(value_of("resource", 0));
    policy.path = pacing::PathRef{pacing::PathId::from(value_of("path", 1)),
                                  pacing::Generation::from(value_of("path-gen", 1))};
    policy.rate_bps = value_of("rate-bps", 0);
    policy.rate_share_ppm = value_of("rate-share-ppm", 1'000'000ull);
    policy.min_rate_bps = value_of("min-rate-bps", 0);
    policy.burst_bytes = value_of("burst-bytes", 0);
    policy.burst_packets = value_of("burst-packets", 0);
    policy.quantum_bytes = value_of("quantum", 1500);
    policy.window_ns = value_of("window-ns", 1'000'000ull);
    if (has("shape")) policy.shape = shape;
    response = client.publish_policy(policy);
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    const pacing::u64 id = reader.u64v();
    const pacing::u64 generation = reader.u64v();
    if (!reader.ok()) return fail("bad publish-policy payload");
    std::printf("policy=%llu generation=%llu\n", wide(id), wide(generation));
    return 0;
  }

  if (command == "derive") {
    response = client.derive_envelope(pacing::FlowId::from(value_of("flow", 0)));
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    pacing::PacingEnvelope envelope{};
    if (!pacing::decode_envelope_payload(reader, limits, envelope).ok()) return fail("bad envelope payload");
    std::printf("%s\n", envelope.to_string().c_str());
    std::printf("authority %s\n", pacing::to_string(envelope.authority).c_str());
    return 0;
  }

  if (command == "apply") {
    response = client.apply_envelope(
        pacing::EnvelopeRef{pacing::EnvelopeId::from(value_of("envelope", 0)), pacing::Generation::from(1)},
        pacing::BackendId::from(value_of("backend", 0)),
        pacing::AttemptId::from(value_of("attempt", 0)));
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    const pacing::u64 attempt = reader.u64v();
    if (!reader.ok()) return fail("bad apply payload");
    std::printf("attempt=%llu\n", wide(attempt));
    return 0;
  }

  if (command == "verify" || command == "revalidate" || command == "cancel") {
    const pacing::AttemptId attempt = pacing::AttemptId::from(value_of("attempt", 0));
    if (command == "verify") response = client.verify_attempt(attempt);
    else if (command == "revalidate") response = client.revalidate(attempt);
    else response = client.cancel_attempt(attempt, text_of("reason", "operator cancellation"));
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    pacing::ApplicationRecord record{};
    if (!pacing::decode_attempt_payload(reader, limits, record).ok()) return fail("bad attempt payload");
    std::printf("attempt=%llu state=%s effect=%s reason=%s\n",
                static_cast<unsigned long long>(record.attempt.value()),
                std::string(pacing::to_string(record.state)).c_str(),
                std::string(pacing::to_string(record.effect)).c_str(),
                std::string(pacing::to_string(record.reason)).c_str());
    // Only APPLIED is a verified effect; every other state was looked at, not verified.
    return command == "cancel" || record.state == pacing::ApplicationState::Applied ? 0 : 1;
  }

  if (command == "revoke") {
    response = client.revoke_envelope(
        pacing::EnvelopeRef{pacing::EnvelopeId::from(value_of("envelope", 0)), pacing::Generation::from(1)},
        text_of("reason", "operator revocation"));
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    std::printf("ok\n");
    return 0;
  }

  if (command == "explain") {
    response = client.explain(pacing::FlowId::from(value_of("flow", 0)));
    if (response.code != pacing::ErrorCode::Ok) return refused(response);
    pacing::ByteReader reader(std::span<const pacing::u8>(response.payload.data(), response.payload.size()));
    const std::string json = reader.str(limits.max_explanation_bytes);
    if (!reader.ok()) return fail("bad explain payload");
    std::printf("%s\n", json.c_str());
    return 0;
  }

  usage();
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  const int code = run(argc, argv);
  // Output that could not be written was not reported.
  if (std::fflush(stdout) == 0 && std::ferror(stdout) == 0) return code;
  std::fprintf(stderr, "pacingctl: cannot write the output\n");
  return code == 0 ? 8 : code;
}
