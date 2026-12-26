// pacingd - Pacing Fabric coordinator daemon.
//
// Hosts one PacingFabric instance, one SYNTHETIC pacing backend and one locally
// configured SYNTHETIC rate authority, and serves the framed control protocol
// on a loopback port. It never drives a physical device and makes no packet
// rate claim.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "pacing/pacing.hpp"

namespace {

struct Options {
  pacing::u16 port{0};
  std::string durable_directory{};
  std::string port_file{};
  std::string name{"pacingd"};
  pacing::u64 instance{1};
  pacing::u64 resource{1};
  pacing::u64 ceiling_bps{10'000'000'000ull};
  pacing::u64 floor_bps{0};
  pacing::u64 grant_generation{1};
  pacing::u64 backend_id{9};
  bool quiet{false};
};

void usage() {
  std::fprintf(stderr,
               "usage: pacingd [--port N] [--port-file PATH] [--durable DIR] [--instance ID]\n"
               "               [--resource ID] [--ceiling-bps N] [--floor-bps N]\n"
               "               [--grant-generation N] [--backend-id N] [--name NAME] [--quiet]\n");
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

// Zero is never a valid identity.
bool parse_identity(const char* text, pacing::u64& out) { return parse_u64(text, out) && out != 0; }

// An empty text or the next option is a missing value: an empty directory would
// silently switch durability off.
bool parse_text(const char* text, std::string& out) {
  if (text == nullptr || *text == '\0' || std::strncmp(text, "--", 2) == 0) return false;
  out = text;
  return true;
}

// Whoever waits for this file reads it the moment it exists, so it is written
// under another name and appears complete.
bool write_port_file(const std::string& path, unsigned port) {
  const std::string pending = path + ".tmp";
  std::FILE* file = std::fopen(pending.c_str(), "wb");
  if (file == nullptr) return false;
  const bool written = std::fprintf(file, "%u\n", port) > 0;
  const bool closed = std::fclose(file) == 0;
  std::error_code ec;
  if (written && closed) {
    // A reader that has an earlier file open delays the replacement for a moment.
    for (int attempt = 0; attempt < 200; ++attempt) {
      std::filesystem::rename(pending, path, ec);
      if (!ec) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  std::filesystem::remove(pending, ec);
  return false;
}

bool parse_options(int argc, char** argv, Options& options) {
  std::vector<std::string> seen;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (std::find(seen.begin(), seen.end(), arg) != seen.end()) return false;
    seen.push_back(arg);
    const char* next = (i + 1 < argc) ? argv[i + 1] : nullptr;
    if (arg == "--port") {
      pacing::u64 value = 0;
      if (!parse_u64(next, value) || value > 65535) return false;
      options.port = static_cast<pacing::u16>(value);
      ++i;
    } else if (arg == "--port-file") {
      if (!parse_text(next, options.port_file)) return false;
      ++i;
    } else if (arg == "--durable") {
      if (!parse_text(next, options.durable_directory)) return false;
      ++i;
    } else if (arg == "--name") {
      if (!parse_text(next, options.name) || options.name.size() > 64) return false;
      ++i;
    } else if (arg == "--instance") {
      if (!parse_identity(next, options.instance)) return false;
      ++i;
    } else if (arg == "--resource") {
      if (!parse_identity(next, options.resource)) return false;
      ++i;
    } else if (arg == "--ceiling-bps") {
      if (!parse_u64(next, options.ceiling_bps)) return false;
      ++i;
    } else if (arg == "--floor-bps") {
      if (!parse_u64(next, options.floor_bps)) return false;
      ++i;
    } else if (arg == "--grant-generation") {
      if (!parse_u64(next, options.grant_generation)) return false;
      ++i;
    } else if (arg == "--backend-id") {
      if (!parse_identity(next, options.backend_id)) return false;
      ++i;
    } else if (arg == "--quiet") {
      options.quiet = true;
    } else {
      return false;
    }
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  Options options{};
  if (!parse_options(argc, argv, options)) {
    usage();
    return 2;
  }

  if (!pacing::transport_global_init().ok()) {
    std::fprintf(stderr, "pacingd: transport initialisation failed\n");
    return 3;
  }

  // The rate ceiling is an input, never an output: this process installs what
  // it was configured with and the fabric can only read it back.
  pacing::StaticRateAuthority authority;
  pacing::RateGrant grant{};
  grant.ref = pacing::GrantRef{pacing::GrantId::from(1),
                               pacing::Generation::from(options.grant_generation)};
  grant.resource = pacing::ResourceId::from(options.resource);
  grant.ceiling_bps = options.ceiling_bps;
  grant.floor_bps = options.floor_bps;
  grant.revision = options.grant_generation;
  grant.authoritative = true;
  authority.install(grant);

  pacing::SteadyClock clock;
  pacing::FabricConfig config{};
  config.durable_directory = options.durable_directory;
  config.enable_durability = !options.durable_directory.empty();
  config.fabric_instance = options.instance;
  config.tick_period_ns = 1'000'000ull;
  config.envelope_lifetime_ns = 2'000'000'000ull;

  pacing::PacingFabric fabric(config, authority, clock);

  pacing::ControlServer::Config server_config{};
  server_config.port = options.port;
  server_config.name = options.name;
  server_config.max_connections = 64;
  pacing::ControlServer server(server_config, fabric);

  // The port comes first: a start that cannot serve must not take over the
  // durable state, because every takeover advances its epoch. Connections are
  // answered only once run() is reached.
  pacing::u16 bound_port = 0;
  const pacing::Status started = server.start(bound_port);
  if (!started.ok()) {
    std::fprintf(stderr, "pacingd: listen failed: %s\n", started.to_string().c_str());
    return 6;
  }

  const pacing::Status initialized = fabric.initialize();
  if (!initialized.ok()) {
    std::fprintf(stderr, "pacingd: fabric initialisation failed: %s\n", initialized.to_string().c_str());
    return 4;
  }

  auto backend = std::make_shared<pacing::SyntheticPacingBackend>(
      pacing::BackendRef{pacing::BackendId::from(options.backend_id), pacing::Generation::from(1)},
      "synthetic-shaper");
  const pacing::Status registered = fabric.register_backend(backend);
  if (!registered.ok()) {
    std::fprintf(stderr, "pacingd: backend registration failed: %s\n", registered.to_string().c_str());
    return 5;
  }

  if (!options.port_file.empty() && !write_port_file(options.port_file, bound_port)) {
    std::fprintf(stderr, "pacingd: cannot write port file\n");
    return 7;
  }

  if (!options.quiet) {
    std::printf("pacingd listening on port %u (epoch %llu, boot %llu)\n",
                static_cast<unsigned>(bound_port),
                static_cast<unsigned long long>(fabric.epoch().value()),
                static_cast<unsigned long long>(fabric.boot().counter));
    std::fflush(stdout);
  }

  const pacing::Status served = server.run();
  (void)fabric.shutdown();
  server.stop();
  pacing::transport_global_shutdown();
  if (!served.ok()) {
    std::fprintf(stderr, "pacingd: serve failed: %s\n", served.to_string().c_str());
    return 8;
  }
  return 0;
}
