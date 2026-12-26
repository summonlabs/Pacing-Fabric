// The control transport, one case for each documented promise that was once broken.
// Every listener of this suite binds the loopback interface only.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "harness.hpp"
#include "pacing/pacing.hpp"

using namespace pacing;

namespace {

// Calls a function once, at the first reading after it was set. The coordinator
// reads its clock with no lock held, before it changes its state.
class HookedClock final : public IClock {
 public:
  [[nodiscard]] Instant now() const noexcept override {
    if (armed_.exchange(false)) hook_();
    return Instant::from_ns(1'000'000'000ull);
  }
  [[nodiscard]] const char* name() const noexcept override { return "hooked"; }
  void once(std::function<void()> hook) {
    hook_ = std::move(hook);
    armed_.store(true);
  }

 private:
  std::function<void()> hook_{};
  mutable std::atomic<bool> armed_{false};
};

// A rate authority that calls a function during one inquiry.
class HookedAuthority final : public IRateAuthority {
 public:
  [[nodiscard]] StatusOr<RateGrant> fetch(ResourceId resource) const override {
    if (armed_.exchange(false)) hook_();
    RateGrant grant{};
    grant.ref = GrantRef{GrantId::from(3), Generation::from(1)};
    grant.resource = resource;
    grant.ceiling_bps = 10'000'000'000ull;
    grant.revision = 1;
    grant.observed_at = Instant::from_ns(1'000'000'000ull);
    grant.authoritative = true;
    return grant;
  }
  [[nodiscard]] const char* name() const noexcept override { return "hooked"; }
  [[nodiscard]] bool synthetic() const noexcept override { return true; }
  void once(std::function<void()> hook) {
    hook_ = std::move(hook);
    armed_.store(true);
  }

 private:
  std::function<void()> hook_{};
  mutable std::atomic<bool> armed_{false};
};

FlowBinding flow_binding() {
  FlowBinding binding{};
  binding.flow = FlowId::from(100);
  binding.resource = pacing::ResourceRef{ResourceId::from(1), Generation::from(1)};
  binding.path = pacing::PathRef{pacing::PathId::from(2), Generation::from(1)};
  return binding;
}

PacingPolicy resource_policy() {
  PacingPolicy policy{};
  policy.ref.id = PolicyId::from(1);
  policy.ref.generation = Generation::unknown();
  policy.layer = PacingLayer::Resource;
  policy.resource = ResourceId::from(1);
  policy.path = pacing::PathRef{pacing::PathId::from(2), Generation::from(1)};
  policy.rate_bps = 1'000'000'000ull;
  policy.quantum_bytes = 1500;
  policy.window_ns = 1'000'000ull;
  return policy;
}

// One coordinator in memory, with a clock and a rate authority that can act in between.
struct Coordinator {
  HookedClock clock{};
  HookedAuthority upstream{};
  std::unique_ptr<PacingFabric> fabric{};

  Coordinator() {
    FabricConfig config{};
    config.fabric_instance = 7;
    config.tick_period_ns = 1'000'000ull;
    config.envelope_lifetime_ns = 1'000'000'000ull;
    fabric = std::make_unique<PacingFabric>(config, upstream, clock);
    PF_CHECK_OK(fabric->initialize());
  }

  [[nodiscard]] CallerStamp stamp() const {
    CallerStamp stamp{};
    stamp.epoch = fabric->epoch().value();
    stamp.boot_counter = fabric->boot().counter;
    stamp.boot_nonce = fabric->boot().nonce;
    return stamp;
  }

  void advance() { (void)fabric->advance_epoch(); }
};

ControlRequest request_of(Operation op, const CallerStamp& stamp, std::vector<u8> fields = {}) {
  ControlRequest request{};
  request.op = op;
  request.stamp = stamp;
  request.fields = std::move(fields);
  return request;
}

std::vector<u8> bind_fields() {
  const FlowBinding binding = flow_binding();
  ByteWriter writer(256);
  writer.u64v(binding.flow.value());
  writer.u64v(binding.resource.id.value());
  writer.u64v(binding.resource.generation.value());
  writer.u64v(binding.path.id.value());
  writer.u64v(binding.path.generation.value());
  writer.u64v(0);
  writer.u64v(0);
  writer.u64v(0);
  writer.u64v(0);
  writer.boolean(false);
  writer.u64v(0);
  return writer.take();
}

// A control server in this process, served by a thread of its own.
class Server {
 public:
  explicit Server(PacingFabric& fabric, ControlServer::Config config = {}) : server_(std::move(config), fabric) {
    PF_CHECK_OK(server_.start(port_));
    thread_ = std::thread([this] { (void)server_.run(); });
  }
  ~Server() {
    server_.stop();
    thread_.join();
  }
  Server(const Server&) = delete;
  Server& operator=(const Server&) = delete;

  [[nodiscard]] u16 port() const noexcept { return port_; }
  [[nodiscard]] ControlServer& control() noexcept { return server_; }

 private:
  ControlServer server_;
  std::thread thread_{};
  u16 port_{0};
};

void send_hello(FramedConnection& connection, const std::string& name) {
  ByteWriter writer(4096);
  writer.str(name);
  encode_stamp(writer, CallerStamp{});
  Frame hello{};
  hello.type = FrameType::Hello;
  hello.request_id = 1;
  hello.payload = writer.take();
  PF_CHECK_OK(connection.send(hello, Limits{}));
  Frame welcome{};
  PF_CHECK_OK(connection.receive(welcome, Limits{}));
  PF_CHECK_EQ(welcome.type, FrameType::Response);
}

Frame request_frame(u64 id, const ControlRequest& request) {
  ByteWriter writer(4096);
  encode_request(writer, request);
  Frame frame{};
  frame.type = FrameType::Request;
  frame.request_id = id;
  frame.payload = writer.take();
  return frame;
}

Frame answer_frame(u64 id, ErrorCode code, std::vector<u8> payload) {
  ControlResponse response{};
  response.code = code;
  response.payload = std::move(payload);
  ByteWriter writer(4096);
  encode_response(writer, response);
  Frame frame{};
  frame.type = code == ErrorCode::Ok ? FrameType::Response : FrameType::Fault;
  frame.request_id = id;
  frame.payload = writer.take();
  return frame;
}

std::vector<u8> epoch_payload(u64 epoch) {
  ByteWriter writer(64);
  writer.u64v(epoch);
  writer.u64v(1);
  writer.u64v(77);
  writer.boolean(true);
  return writer.take();
}

// A peer that welcomes one client and then answers its first request with the given frame.
class ScriptedPeer {
 public:
  explicit ScriptedPeer(std::function<Frame(const Frame&)> answer) {
    PF_CHECK_OK(listener_.listen_loopback(0, port_));
    thread_ = std::thread([this, script = std::move(answer)] {
      FramedConnection connection;
      Frame frame{};
      if (!listener_.accept(connection).ok()) return;
      if (!connection.receive(frame, Limits{}).ok()) return;
      if (!connection.send(answer_frame(frame.request_id, ErrorCode::Ok, epoch_payload(5)), Limits{}).ok()) return;
      if (!connection.receive(frame, Limits{}).ok()) return;
      if (!connection.send(script(frame), Limits{}).ok()) return;
      // Waits for the client to leave.
      (void)connection.receive(frame, Limits{});
    });
  }
  ~ScriptedPeer() {
    listener_.close();
    thread_.join();
  }
  ScriptedPeer(const ScriptedPeer&) = delete;
  ScriptedPeer& operator=(const ScriptedPeer&) = delete;

  [[nodiscard]] u16 port() const noexcept { return port_; }

 private:
  FrameListener listener_{};
  std::thread thread_{};
  u16 port_{0};
};

}  // namespace

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

PF_TEST(contract_network, a_reply_to_another_request_is_not_taken_for_the_answer) {
  ScriptedPeer peer([](const Frame& request) {
    return answer_frame(request.request_id + 7, ErrorCode::Ok, epoch_payload(99));
  });
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(peer.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  const ControlResponse answer = client.epoch();
  const bool connected = client.connected();
  client.close();
  PF_CHECK_EQ(answer.code, ErrorCode::MalformedInput);
  // The stream may still hold the right answer, which the next request must not get.
  PF_CHECK(!connected);
}

PF_TEST(contract_network, a_connection_is_not_used_again_after_a_malformed_reply) {
  ScriptedPeer peer([](const Frame& request) {
    Frame frame = answer_frame(request.request_id, ErrorCode::Ok, epoch_payload(99));
    frame.payload.push_back(0);
    return frame;
  });
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(peer.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  const ControlResponse answer = client.epoch();
  const bool connected = client.connected();
  client.close();
  PF_CHECK_EQ(answer.code, ErrorCode::MalformedInput);
  PF_CHECK(!connected);
}

PF_TEST(contract_network, a_result_code_outside_the_taxonomy_is_refused) {
  ByteWriter writer(64);
  writer.u16v(999);
  writer.str("");
  writer.u32v(0);
  const std::vector<u8> bytes = writer.take();
  ByteReader reader(std::span<const u8>(bytes.data(), bytes.size()));
  ControlResponse response{};
  PF_CHECK_STATUS_CODE(decode_response(reader, Limits{}, response), ErrorCode::MalformedInput);
}

PF_TEST(contract_network, a_refused_greeting_tells_its_reason) {
  Coordinator coordinator;
  Server server(*coordinator.fabric);
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(server.port(), 4, 25));
  PF_CHECK_STATUS_CODE(client.handshake(std::string(Limits{}.max_name_bytes + 1, 'n')),
                       ErrorCode::MalformedInput);
}

PF_TEST(contract_network, a_client_reaches_a_restarted_coordinator_again) {
  Coordinator coordinator;
  ControlClient client;
  {
    Server first(*coordinator.fabric);
    PF_CHECK_OK(client.connect_loopback(first.port(), 4, 25));
    PF_CHECK_OK(client.handshake("client"));
  }
  PF_CHECK(client.epoch().code != ErrorCode::Ok);
  Server second(*coordinator.fabric);
  PF_CHECK_OK(client.connect_loopback(second.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  PF_CHECK_RESPONSE(client.epoch(), ErrorCode::Ok);
}

PF_TEST(contract_network, a_long_reason_reaches_the_coordinator) {
  pf_test::Harness harness;
  harness.start();
  harness.install_grant();
  harness.bind_flow(harness.flow);
  (void)harness.publish_policy(1'000'000'000ull);
  harness.register_backend();
  const AttemptId attempt = harness.apply(harness.derive(harness.flow));
  Server server(*harness.fabric);
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(server.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  const std::string reason(2000, 'r');
  PF_CHECK_RESPONSE(client.cancel_attempt(attempt, reason), ErrorCode::Ok);
  PF_CHECK_EQ(harness.record(attempt).state, ApplicationState::Revoked);
  PF_CHECK_EQ(harness.record(attempt).detail, reason);
  PF_CHECK_RESPONSE(client.cancel_attempt(attempt, std::string(harness.limits.max_explanation_bytes + 1, 'r')),
                    ErrorCode::Oversized);
}

PF_TEST(contract_network, a_long_revocation_reason_arrives_whole) {
  const std::string reason(2000, 'r');
  ScriptedPeer peer([&reason](const Frame& frame) {
    ByteReader reader(std::span<const u8>(frame.payload.data(), frame.payload.size()));
    ControlRequest request{};
    bool whole = decode_request(reader, Limits{}, request).ok() && request.op == Operation::RevokeEnvelope;
    ByteReader fields(std::span<const u8>(request.fields.data(), request.fields.size()));
    const u64 envelope = fields.u64v();
    const u64 generation = fields.u64v();
    const std::string arrived = fields.str();
    whole = whole && fields.exhausted() && envelope == 4 && generation == 1 && arrived == reason;
    return answer_frame(frame.request_id, whole ? ErrorCode::Ok : ErrorCode::MalformedInput, {});
  });
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(peer.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  const ControlResponse answer =
      client.revoke_envelope(EnvelopeRef{EnvelopeId::from(4), Generation::from(1)}, reason);
  client.close();
  PF_CHECK_RESPONSE(answer, ErrorCode::Ok);
}

// ---------------------------------------------------------------------------
// authority of a request
// ---------------------------------------------------------------------------

PF_TEST(contract_network, a_request_without_the_current_boot_is_refused) {
  Coordinator coordinator;
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  CallerStamp stamp = coordinator.stamp();
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::Stats, stamp)), ErrorCode::Ok);
  stamp.boot_nonce = 0;
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::Stats, stamp)), ErrorCode::StaleBoot);
  stamp = coordinator.stamp();
  stamp.boot_counter += 1;
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::Stats, stamp)), ErrorCode::StaleBoot);
}

PF_TEST(contract_network, a_stop_of_a_superseded_epoch_does_not_end_the_server) {
  Coordinator coordinator;
  Server server(*coordinator.fabric);
  ControlClient fenced;
  PF_CHECK_OK(fenced.connect_loopback(server.port(), 4, 25));
  PF_CHECK_OK(fenced.handshake("fenced"));
  ControlClient current;
  PF_CHECK_OK(current.connect_loopback(server.port(), 4, 25));
  PF_CHECK_OK(current.handshake("current"));
  PF_CHECK_RESPONSE(current.advance_epoch(), ErrorCode::Ok);
  PF_CHECK_RESPONSE(fenced.stop(), ErrorCode::StaleEpoch);
  PF_CHECK_OK(current.handshake("current"));
  PF_CHECK_RESPONSE(current.stats(), ErrorCode::Ok);
}

PF_TEST(contract_network, a_request_with_superfluous_bytes_changes_nothing) {
  Coordinator coordinator;
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  const CallerStamp stamp = coordinator.stamp();
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::AdvanceEpoch, stamp, {1, 2, 3})),
                    ErrorCode::MalformedInput);
  PF_CHECK_EQ(coordinator.fabric->epoch().value(), stamp.epoch);
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::Stop, stamp, {1})), ErrorCode::MalformedInput);
}

PF_TEST(contract_network, two_requests_do_not_advance_one_epoch_twice) {
  Coordinator coordinator;
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  const CallerStamp stamp = coordinator.stamp();
  // The other request arrives between the check of this one and its effect.
  coordinator.clock.once([&coordinator] { coordinator.advance(); });
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::AdvanceEpoch, stamp)), ErrorCode::StaleEpoch);
  PF_CHECK_EQ(coordinator.fabric->epoch().value(), stamp.epoch + 1);
}

PF_TEST(contract_network, a_binding_does_not_outlive_the_epoch_it_was_requested_under) {
  Coordinator coordinator;
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  const CallerStamp stamp = coordinator.stamp();
  coordinator.clock.once([&coordinator] { coordinator.advance(); });
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::BindFlow, stamp, bind_fields())),
                    ErrorCode::StaleEpoch);
  PF_CHECK(!coordinator.fabric->binding(FlowId::from(100)).ok());
}

PF_TEST(contract_network, a_policy_does_not_outlive_the_epoch_it_was_requested_under) {
  Coordinator coordinator;
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  const CallerStamp stamp = coordinator.stamp();
  ByteWriter writer(4096);
  encode_policy(writer, resource_policy());
  coordinator.clock.once([&coordinator] { coordinator.advance(); });
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::PublishPolicy, stamp, writer.take())),
                    ErrorCode::StaleEpoch);
  PF_CHECK(!coordinator.fabric->policy(PolicyId::from(1)).ok());
}

PF_TEST(contract_network, a_superseded_request_derives_nothing_under_the_new_epoch) {
  Coordinator coordinator;
  PF_CHECK_OK(coordinator.fabric->bind_flow(flow_binding()));
  PF_CHECK_STATUS_OK(coordinator.fabric->publish_policy(resource_policy()));
  ControlDispatcher dispatcher(*coordinator.fabric, Limits{});
  const CallerStamp stamp = coordinator.stamp();
  ByteWriter writer(64);
  writer.u64v(100);
  const std::vector<u8> fields = writer.take();
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::DeriveEnvelope, stamp, fields)), ErrorCode::Ok);
  coordinator.upstream.once([&coordinator] { coordinator.advance(); });
  PF_CHECK_RESPONSE(dispatcher.dispatch(request_of(Operation::DeriveEnvelope, stamp, fields)),
                    ErrorCode::StaleEpoch);
}

// ---------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------

PF_TEST(contract_network, a_client_above_the_connection_limit_hears_the_reason) {
  Coordinator coordinator;
  ControlServer::Config config{};
  config.max_connections = 1;
  Server server(*coordinator.fabric, config);
  ControlClient first;
  PF_CHECK_OK(first.connect_loopback(server.port(), 4, 25));
  PF_CHECK_OK(first.handshake("first"));
  ControlClient second;
  PF_CHECK_OK(second.connect_loopback(server.port(), 4, 25));
  PF_CHECK_STATUS_CODE(second.handshake("second"), ErrorCode::ResourceExhausted);
  PF_CHECK(!second.connected());
  PF_CHECK_RESPONSE(first.epoch(), ErrorCode::Ok);
}

PF_TEST(contract_network, the_limits_bound_connections_and_their_workers) {
  Coordinator coordinator;
  for (const bool workers : {false, true}) {
    ControlServer::Config config{};
    config.max_connections = 8;
    if (workers) {
      config.limits.max_workers = 1;
    } else {
      config.limits.max_connections = 1;
    }
    Server server(*coordinator.fabric, config);
    ControlClient first;
    PF_CHECK_OK(first.connect_loopback(server.port(), 4, 25));
    PF_CHECK_OK(first.handshake("first"));
    ControlClient second;
    PF_CHECK_OK(second.connect_loopback(server.port(), 4, 25));
    PF_CHECK(!second.handshake("second").ok());
    PF_CHECK_EQ(server.control().active_connections(), 1u);
  }
}

PF_TEST(contract_network, a_server_with_incoherent_limits_is_refused) {
  Coordinator coordinator;
  ControlServer::Config config{};
  config.limits.max_frame_payload_bytes = config.limits.max_frame_bytes;
  ControlServer server(config, *coordinator.fabric);
  u16 port = 0;
  PF_CHECK_STATUS_CODE(server.start(port), ErrorCode::InvalidArgument);
}

PF_TEST(contract_network, a_frame_above_the_frame_limit_is_refused) {
  FrameListener listener;
  u16 port = 0;
  PF_CHECK_OK(listener.listen_loopback(0, port));
  FramedConnection sender;
  PF_CHECK_OK(sender.connect_loopback(port, 4, 25));
  FramedConnection receiver;
  PF_CHECK_OK(listener.accept(receiver));
  Limits strict{};
  strict.max_frame_bytes = 1001;
  strict.max_frame_payload_bytes = 1000;
  PF_CHECK(limits_are_coherent(strict));
  Frame frame{};
  frame.payload.assign(1000, 1);
  PF_CHECK_STATUS_CODE(sender.send(frame, strict), ErrorCode::Oversized);
  PF_CHECK_OK(sender.send(frame, Limits{}));
  Frame received{};
  PF_CHECK_STATUS_CODE(receiver.receive(received, strict), ErrorCode::Oversized);
}

PF_TEST(contract_network, an_answer_above_the_frame_bound_leaves_the_session_open) {
  Coordinator coordinator;
  ControlServer::Config config{};
  config.limits.max_frame_payload_bytes = 128;
  Server server(*coordinator.fabric, config);
  ControlClient client;
  PF_CHECK_OK(client.connect_loopback(server.port(), 4, 25));
  PF_CHECK_OK(client.handshake("client"));
  PF_CHECK_RESPONSE(client.stats(), ErrorCode::Oversized);
  PF_CHECK_RESPONSE(client.epoch(), ErrorCode::Ok);
}

PF_TEST(contract_network, the_text_of_an_answer_keeps_to_its_bound) {
  Coordinator coordinator;
  ControlServer::Config config{};
  config.limits.max_explanation_bytes = 16;
  Server server(*coordinator.fabric, config);
  FramedConnection client;
  PF_CHECK_OK(client.connect_loopback(server.port(), 4, 25));
  send_hello(client, "client");
  PF_CHECK_OK(client.send(request_frame(2, request_of(Operation::Stats, CallerStamp{})), Limits{}));
  Frame reply{};
  PF_CHECK_OK(client.receive(reply, Limits{}));
  ByteReader reader(std::span<const u8>(reply.payload.data(), reply.payload.size()));
  ControlResponse response{};
  PF_CHECK_OK(decode_response(reader, config.limits, response));
  PF_CHECK_EQ(response.code, ErrorCode::StaleEpoch);
}

PF_TEST(contract_network, an_accepted_stop_holds_when_its_client_is_gone) {
  Coordinator coordinator;
  for (int round = 0; round < 60; ++round) {
    ControlServer server(ControlServer::Config{}, *coordinator.fabric);
    u16 port = 0;
    PF_CHECK_OK(server.start(port));
    std::thread client([&coordinator, port] {
      FramedConnection connection;
      if (!connection.connect_loopback(port, 4, 25).ok()) return;
      send_hello(connection, "leaving");
      (void)connection.send(request_frame(2, request_of(Operation::Stop, coordinator.stamp())), Limits{});
      connection.close();
    });
    const Status served = server.run();
    client.join();
    PF_CHECK_OK(served);
  }
}

PF_TEST(contract_network, a_server_stopped_before_its_start_does_not_start) {
  Coordinator coordinator;
  ControlServer server(ControlServer::Config{}, *coordinator.fabric);
  server.stop();
  u16 port = 0;
  PF_CHECK_STATUS_CODE(server.start(port), ErrorCode::InvalidState);
}

PF_TEST(contract_network, a_server_that_was_not_started_does_not_serve) {
  Coordinator coordinator;
  ControlServer server(ControlServer::Config{}, *coordinator.fabric);
  PF_CHECK_STATUS_CODE(server.run(), ErrorCode::InvalidState);
}
