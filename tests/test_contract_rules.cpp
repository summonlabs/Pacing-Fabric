// The rules of derivation, policies, bindings and explanations: one case for
// each documented promise that was once broken.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "framework.hpp"
#include "harness.hpp"

using namespace pacing;
using pf_test::Harness;
using pf_test::HarnessOptions;

namespace {

constexpr u64 kMax = std::numeric_limits<u64>::max();
constexpr u64 kBitNanos = 8ull * kNanosPerSecond;

// Exact product of two numbers in 32-bit digits, most significant first. It is
// deliberately independent of the arithmetic under test, and needs no division:
// every quotient is checked by multiplying it back.
using Product = std::array<std::uint32_t, 4>;

Product product(u64 a, u64 b) {
  const std::array<u64, 2> x{a & 0xFFFFFFFFull, a >> 32};
  const std::array<u64, 2> y{b & 0xFFFFFFFFull, b >> 32};
  std::array<u64, 4> digit{};
  for (std::size_t i = 0; i < 2; ++i) {
    for (std::size_t j = 0; j < 2; ++j) {
      const u64 part = x[i] * y[j];
      digit[i + j] += part & 0xFFFFFFFFull;
      digit[i + j + 1] += part >> 32;
    }
  }
  u64 carry = 0;
  Product out{};
  for (std::size_t i = 0; i < 4; ++i) {
    const u64 sum = digit[i] + carry;
    out[3 - i] = static_cast<std::uint32_t>(sum & 0xFFFFFFFFull);
    carry = sum >> 32;
  }
  return out;
}

// quotient == floor(a * b / d), or the refusal of a quotient above 64 bits.
void check_floor(bool ok, u64 quotient, u64 a, u64 b, u64 d) {
  if (!ok) {
    PF_CHECK(product(a, b) > product(kMax, d));
    return;
  }
  PF_CHECK(product(quotient, d) <= product(a, b));
  if (quotient != kMax) PF_CHECK(product(quotient + 1, d) > product(a, b));
}

// quotient == ceil(a * b / d), or the refusal of a quotient above 64 bits.
void check_ceil(bool ok, u64 quotient, u64 a, u64 b, u64 d) {
  if (!ok) {
    PF_CHECK(product(a, b) > product(kMax, d));
    return;
  }
  PF_CHECK(quotient != 0);
  PF_CHECK(product(quotient, d) >= product(a, b));
  PF_CHECK(product(quotient - 1, d) < product(a, b));
}

// A value whose size in bits is as likely to be large as small.
u64 any_size(tf::Rng& rng) {
  const u64 value = rng.next() >> rng.below(64);
  switch (rng.below(8)) {
    case 0: return kMax - rng.below(3);
    case 1: return 1 + rng.below(3);
    default: return value == 0 ? 1 : value;
  }
}

PacingPolicy resource_policy(u64 id, u64 resource = 1) {
  PacingPolicy policy{};
  policy.ref.id = PolicyId::from(id);
  policy.layer = PacingLayer::Resource;
  policy.resource = ResourceId::from(resource);
  policy.path = PathRef{PathId::from(2), Generation::from(1)};
  policy.quantum_bytes = 1500;
  policy.window_ns = 1'000'000;
  return policy;
}

PacingPolicy flow_policy(u64 id, u64 flow) {
  PacingPolicy policy = resource_policy(id);
  policy.layer = PacingLayer::Flow;
  policy.flow = FlowId::from(flow);
  return policy;
}

FlowBinding flow_binding(u64 flow) {
  FlowBinding binding{};
  binding.flow = FlowId::from(flow);
  binding.resource = ResourceRef{ResourceId::from(1), Generation::from(1)};
  binding.path = PathRef{PathId::from(2), Generation::from(1)};
  return binding;
}

DerivationInput derivation(u64 ceiling_bps, u64 quantum_bytes, u64 window_ns, CadenceShape shape) {
  DerivationInput in{};
  in.ceiling_bps = ceiling_bps;
  in.quantum_bytes = quantum_bytes;
  in.window_ns = window_ns;
  in.shape = shape;
  return in;
}

// Length of the UTF-8 character at pos, decoded and compared with the shortest
// form; 0 when there is none.
std::size_t character_length(const std::string& text, std::size_t pos) {
  const auto at = [&text](std::size_t i) { return static_cast<std::uint32_t>(static_cast<unsigned char>(text[i])); };
  const std::uint32_t lead = at(pos);
  if (lead < 0x80) return 1;
  const std::size_t length = (lead >> 5) == 0x6 ? 2 : (lead >> 4) == 0xE ? 3 : (lead >> 3) == 0x1E ? 4 : 0;
  if (length == 0 || pos + length > text.size()) return 0;
  std::uint32_t code = lead & (0xFFu >> (length + 1));
  for (std::size_t i = 1; i < length; ++i) {
    if ((at(pos + i) >> 6) != 0x2) return 0;
    code = (code << 6) | (at(pos + i) & 0x3Fu);
  }
  const std::uint32_t smallest = length == 2 ? 0x80u : length == 3 ? 0x800u : 0x10000u;
  if (code < smallest || code > 0x10FFFFu || (code >= 0xD800u && code <= 0xDFFFu)) return 0;
  return length;
}

bool is_utf8(const std::string& text) {
  for (std::size_t i = 0; i < text.size();) {
    const std::size_t length = character_length(text, i);
    if (length == 0) return false;
    i += length;
  }
  return true;
}

// Strict reader for one flat JSON object of strings, numbers and booleans with
// different keys. Returns the number of members, or -1 when it is not one.
class FlatJson {
 public:
  explicit FlatJson(const std::string& text) : text_(text) {}

  int members() {
    if (!is_utf8(text_) || !take('{')) return -1;
    if (take('}')) return pos_ == text_.size() ? 0 : -1;
    std::set<std::string> keys;
    int count = 0;
    do {
      const std::size_t start = pos_;
      if (!string()) return -1;
      if (!keys.insert(text_.substr(start, pos_ - start)).second) return -1;
      if (!take(':') || !value()) return -1;
      ++count;
    } while (take(','));
    return take('}') && pos_ == text_.size() ? count : -1;
  }

 private:
  bool take(char expected) {
    if (pos_ >= text_.size() || text_[pos_] != expected) return false;
    ++pos_;
    return true;
  }
  bool word(const std::string& expected) {
    if (text_.compare(pos_, expected.size(), expected) != 0) return false;
    pos_ += expected.size();
    return true;
  }
  bool string() {
    if (!take('"')) return false;
    while (pos_ < text_.size()) {
      const char ch = text_[pos_++];
      if (ch == '"') return true;
      if (static_cast<unsigned char>(ch) < 0x20) return false;
      if (ch != '\\') continue;
      if (pos_ >= text_.size()) return false;
      const char escaped = text_[pos_++];
      if (escaped == 'u') {
        for (int i = 0; i < 4; ++i, ++pos_) {
          if (pos_ >= text_.size()) return false;
          if (std::string("0123456789abcdefABCDEF").find(text_[pos_]) == std::string::npos) return false;
        }
      } else if (std::string("\"\\/bfnrt").find(escaped) == std::string::npos) {
        return false;
      }
    }
    return false;
  }
  bool value() {
    if (pos_ < text_.size() && text_[pos_] == '"') return string();
    if (word("true") || word("false")) return true;
    const std::size_t start = pos_;
    while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
    return pos_ != start;
  }

  const std::string& text_;
  std::size_t pos_{0};
};

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

Explanation full_explanation() {
  Explanation ex{};
  ex.flow = FlowId::from(100);
  ex.has_binding = ex.has_envelope = ex.has_attempt = ex.has_grant = true;
  ex.refusal = ErrorCode::Revoked;
  ex.refusal_detail = "a \"quoted\" path C:\\pacing\nand a second line, with a comma";
  ex.stale_or_revoke_reason = "maintenance {window}, \xC3\xBC \xE2\x82\xAC \xF0\x9F\x9A\xA6";
  ex.attempt.detail = std::string(40, '\x01') + "\\\",\"";
  ex.attempt.observed_interval_ns = 1201;
  return ex;
}

}  // namespace

// --- arithmetic ------------------------------------------------------------

PF_TEST(contract_rules, rate_arithmetic_is_exact_over_the_whole_64_bit_range) {
  tf::Rng rng(0x5EED0152ull);
  for (int i = 0; i < 60000; ++i) {
    const u64 a = any_size(rng);
    const u64 b = any_size(rng);
    u64 out = 0;
    bool ok = derive_interval_ns(a, b, out);
    check_ceil(ok, out, a, kBitNanos, b);
    ok = burst_capacity_bytes(a, b, out);
    check_floor(ok, out, a, b, kBitNanos);
    Cadence cadence{};
    cadence.bytes_per_window = a;
    cadence.window_ns = b;
    ok = cadence.effective_rate_bps(out);
    check_floor(ok, out, a, kBitNanos, b);
  }
}

PF_TEST(contract_rules, token_bucket_works_at_the_highest_permitted_rate) {
  const Limits limits{};
  DerivationInput in = derivation(limits.max_rate_bps, 9000, 1'000'000, CadenceShape::TokenBucket);
  in.burst_bytes = 4'000'000;
  auto outcome = derive_cadence(in, limits);
  PF_CHECK_STATUS_OK(outcome);
  PF_CHECK_EQ(outcome.value().cadence.rate_bps, limits.max_rate_bps);
  PF_CHECK_EQ(outcome.value().cadence.burst_bytes, 4'000'000ull);

  // The depth is still bounded by what the rate accumulates over the horizon,
  // exactly: 200 Gbps for 40 ms are 1000000000 bytes.
  Limits narrow{};
  narrow.max_burst_horizon_ns = 40'000'000;
  in.ceiling_bps = 200'000'000'000ull;
  in.burst_bytes = 1'000'000'000ull;
  PF_CHECK_STATUS_OK(derive_cadence(in, narrow));
  in.burst_bytes += 1;
  PF_CHECK_CODE(derive_cadence(in, narrow), ErrorCode::BurstExceedsBound);
}

PF_TEST(contract_rules, long_window_works_at_a_high_rate) {
  const Limits limits{};
  // Ten seconds are the longest permitted window: 125000000000 bytes at 100 Gbps.
  auto outcome =
      derive_cadence(derivation(100'000'000'000ull, 1250, limits.max_window_ns, CadenceShape::Uniform), limits);
  PF_CHECK_STATUS_OK(outcome);
  PF_CHECK_EQ(outcome.value().cadence.interval_ns, 100ull);
  PF_CHECK_EQ(outcome.value().cadence.bytes_per_window, 125'000'000'000ull);
  u64 effective = 0;
  PF_CHECK(outcome.value().cadence.effective_rate_bps(effective));
  PF_CHECK_EQ(effective, 100'000'000'000ull);
}

PF_TEST(contract_rules, derivation_agrees_with_an_independent_calculation) {
  tf::Rng rng(0xD152ull);
  const Limits limits{};
  int granted = 0;
  for (int i = 0; i < 60000; ++i) {
    DerivationInput in{};
    in.ceiling_bps = rng.below(4) == 0 ? limits.max_rate_bps - rng.below(3) : rng.range(1, limits.max_rate_bps);
    in.floor_bps = rng.coin() ? 0 : rng.range(0, in.ceiling_bps);
    in.min_rate_bps = rng.coin() ? 0 : rng.range(0, in.ceiling_bps);
    in.requested_rate_bps = rng.coin() ? 0 : rng.range(1, limits.max_rate_bps);
    in.rate_share_ppm = rng.below(8) == 0 ? rng.below(3) : rng.range(0, 1'000'000);
    in.quantum_bytes = rng.below(8) == 0 ? 1 : rng.range(1, rng.coin() ? 9000 : limits.max_quantum_bytes);
    in.window_ns = rng.range(limits.min_window_ns, rng.coin() ? 1'000'000 : limits.max_window_ns);
    in.burst_bytes = rng.coin() ? 0 : rng.range(1, limits.max_burst_bytes);
    in.burst_packets = rng.coin() ? 0 : rng.range(1, limits.max_burst_packets);
    in.flow_max_burst_bytes = rng.coin() ? 0 : rng.range(1, limits.max_burst_bytes);
    in.flow_max_burst_packets = rng.coin() ? 0 : rng.range(1, limits.max_burst_packets);
    in.shape = static_cast<CadenceShape>(rng.below(3));
    in.grants_per_window_hint = rng.coin() ? 0 : rng.range(1, 100'000);

    // The documented rules, written out for values that fit in 64 bits.
    const u64 share = in.ceiling_bps / 1'000'000 * in.rate_share_ppm +
                      in.ceiling_bps % 1'000'000 * in.rate_share_ppm / 1'000'000;
    const u64 wanted = in.requested_rate_bps != 0 ? in.requested_rate_bps : share;
    const u64 lower = std::max(in.floor_bps, in.min_rate_bps);
    const u64 rate = std::max(std::min(wanted, in.ceiling_bps), lower);
    u64 burst = in.burst_bytes != 0 ? in.burst_bytes : in.quantum_bytes;
    u64 packets = in.burst_packets != 0 ? in.burst_packets : 1;
    if (in.flow_max_burst_bytes != 0) burst = std::min(burst, in.flow_max_burst_bytes);
    if (in.flow_max_burst_packets != 0) packets = std::min(packets, in.flow_max_burst_packets);
    u64 interval = 0;
    if (rate != 0) interval = (in.quantum_bytes * kBitNanos + rate - 1) / rate;
    if (in.shape == CadenceShape::Windowed && in.grants_per_window_hint != 0) {
      interval = std::max(interval, (in.window_ns + in.grants_per_window_hint - 1) / in.grants_per_window_hint);
    }
    // 100 ms of rate in bytes: rate * 1e8 / 8e9.
    const bool deep = in.shape == CadenceShape::TokenBucket && burst > rate / 80;
    const bool expected =
        rate != 0 && interval <= limits.max_interval_ns && burst >= in.quantum_bytes && !deep;

    auto outcome = derive_cadence(in, limits);
    PF_CHECK_EQ(outcome.ok(), expected);
    if (!expected) continue;
    ++granted;
    const Cadence& cadence = outcome.value().cadence;
    PF_CHECK_EQ(cadence.rate_bps, rate);
    PF_CHECK_EQ(cadence.interval_ns, interval);
    PF_CHECK_EQ(cadence.grants_per_window, in.window_ns / interval);
    PF_CHECK_EQ(cadence.bytes_per_window, in.window_ns / interval * in.quantum_bytes);
    PF_CHECK_EQ(cadence.burst_bytes, burst);
    PF_CHECK_EQ(cadence.burst_packets, packets);
    PF_CHECK_EQ(outcome.value().clamped_to_ceiling, wanted > in.ceiling_bps);
    PF_CHECK_EQ(outcome.value().clamped_to_floor, std::min(wanted, in.ceiling_bps) < lower);
    PF_CHECK(product(cadence.bytes_per_window, kBitNanos) <= product(in.ceiling_bps, in.window_ns));
    PF_CHECK(product(in.quantum_bytes, kBitNanos) <= product(in.ceiling_bps, cadence.interval_ns));
  }
  PF_CHECK(granted > 1000);
}

// --- burst allowance -------------------------------------------------------

PF_TEST(contract_rules, flow_bound_never_raises_an_unstated_burst_allowance) {
  Harness h;
  h.start();
  h.install_grant();
  h.bind_flow(h.flow, 1'000'000, 64);  // the flow tolerates far more than the policy allows
  h.publish_policy(1'000'000'000ull);  // no allowance: one quantum in flight
  const PacingEnvelope envelope = h.derive(h.flow);
  PF_CHECK_EQ(envelope.cadence.burst_bytes, 1500ull);
  PF_CHECK_EQ(envelope.cadence.burst_packets, 1ull);
}

// --- policies --------------------------------------------------------------

PF_TEST(contract_rules, policy_floor_above_its_own_request_is_refused) {
  const Limits limits{};
  PacingPolicy policy = resource_policy(1);
  policy.ref.generation = Generation::from(1);
  policy.rate_bps = 1'000'000'000ull;
  policy.min_rate_bps = policy.rate_bps;
  PF_CHECK_OK(validate_policy(policy, limits));
  policy.min_rate_bps = policy.rate_bps + 1;
  PF_CHECK_STATUS_CODE(validate_policy(policy, limits), ErrorCode::InvalidArgument);
  PolicyStore store(limits);
  PF_CHECK_CODE(store.publish(policy), ErrorCode::InvalidArgument);

  // A policy that was recorded before still loads, exactly as recorded.
  ByteWriter writer(4096);
  encode_policy(writer, policy);
  const std::vector<u8> bytes = writer.take();
  ByteReader reader(std::span<const u8>(bytes.data(), bytes.size()));
  PacingPolicy decoded{};
  PF_CHECK_OK(decode_policy(reader, limits, decoded));
  PF_CHECK_OK(store.restore(decoded));
  auto restored = store.get(policy.ref.id);
  PF_CHECK_STATUS_OK(restored);
  PF_CHECK_EQ(restored.value().rate_bps, 1'000'000'000ull);
  PF_CHECK_EQ(restored.value().min_rate_bps, 1'000'000'001ull);
}

PF_TEST(contract_rules, removed_policies_leave_room_for_new_ones) {
  Limits limits{};
  limits.max_policies = 2;
  PolicyStore store(limits);
  PF_CHECK_STATUS_OK(store.publish(resource_policy(1)));
  for (u64 id = 2; id < 12; ++id) {
    PF_CHECK_STATUS_OK(store.publish(resource_policy(id)));
    PF_CHECK_CODE(store.publish(resource_policy(100 + id)), ErrorCode::ResourceExhausted);
    PF_CHECK_OK(store.remove(PolicyId::from(id)));
  }
  // An id that returns does not repeat a generation it had before.
  auto again = store.publish(resource_policy(2));
  PF_CHECK_STATUS_OK(again);
  PF_CHECK(again.value().generation > Generation::from(1));
  PF_CHECK_OK(store.remove(PolicyId::from(2)));
  auto twice = store.publish(resource_policy(2));
  PF_CHECK_STATUS_OK(twice);
  PF_CHECK(twice.value().generation > again.value().generation);
  PF_CHECK_EQ(store.live_policies().size(), std::size_t{2});
}

PF_TEST(contract_rules, newest_flow_policy_governs_the_flow) {
  const Limits limits{};
  PolicyStore store(limits);
  PF_CHECK_STATUS_OK(store.publish(flow_policy(1, 42)));
  PF_CHECK_STATUS_OK(store.publish(flow_policy(2, 42)));
  PF_CHECK_STATUS_OK(store.publish(flow_policy(2, 42)));
  PF_CHECK_STATUS_OK(store.publish(resource_policy(3)));
  auto governing = store.resolve(FlowId::from(42), ResourceId::from(1));
  PF_CHECK_STATUS_OK(governing);
  PF_CHECK_EQ(governing.value().ref.id.value(), 2ull);
  PF_CHECK_EQ(governing.value().ref.generation.value(), 2ull);
}

PF_TEST(contract_rules, governing_policy_survives_a_restore_from_a_snapshot) {
  const Limits limits{};
  // One store lives through the whole history. The other one starts from a
  // snapshot taken in the middle, as a coordinator does after a restart.
  PolicyStore original(limits);
  PF_CHECK_STATUS_OK(original.publish(resource_policy(1)));
  PF_CHECK_STATUS_OK(original.publish(resource_policy(2)));
  PF_CHECK_OK(original.remove(PolicyId::from(1)));
  PolicyStore restored(limits);
  for (const PacingPolicy& policy : original.live_policies()) PF_CHECK_OK(restored.restore(policy));
  for (const u64 id : {u64{1}, u64{2}}) {
    auto ref = original.publish(resource_policy(id));
    PF_CHECK_STATUS_OK(ref);
    PF_CHECK_EQ(ref.value().generation.value(), 2ull);
    auto published = original.get(ref.value().id);
    PF_CHECK_STATUS_OK(published);
    PF_CHECK_OK(restored.restore(published.value()));
  }
  auto before = original.resolve(FlowId::from(1), ResourceId::from(1));
  auto after = restored.resolve(FlowId::from(1), ResourceId::from(1));
  PF_CHECK_STATUS_OK(before);
  PF_CHECK_STATUS_OK(after);
  PF_CHECK_EQ(before.value().ref, after.value().ref);
}

PF_TEST(contract_rules, default_service_class_covers_a_flow_that_states_none) {
  Harness h;
  h.start();
  h.install_grant();
  h.bind_flow(h.flow);
  h.bind_flow(FlowId::from(101), 0, 0, ServiceClassId::from(6));
  PacingPolicy policy = resource_policy(1, h.resource.value());
  policy.path = PathRef{h.path, Generation::from(1)};
  policy.rate_bps = 1'000'000'000ull;
  policy.default_service_class = ServiceClassId::from(5);
  ServiceClassException exception{};
  exception.service_class = ServiceClassId::from(5);
  exception.min_rate_bps = 4'000'000'000ull;
  policy.exceptions.push_back(exception);
  PF_CHECK_STATUS_OK(h.fabric->publish_policy(policy));
  PF_CHECK_EQ(h.derive(h.flow).cadence.rate_bps, 4'000'000'000ull);
  // A flow that states another class keeps the plain request.
  PF_CHECK_EQ(h.derive(FlowId::from(101)).cadence.rate_bps, 1'000'000'000ull);
}

// --- bindings and authority ------------------------------------------------

PF_TEST(contract_rules, envelope_of_an_unbound_flow_stays_stale_after_a_new_binding) {
  Harness h;
  h.start();
  h.install_grant();
  h.bind_flow(h.flow);
  h.publish_policy(1'000'000'000ull, 1'000'000, 0, 60'000);
  h.register_backend();
  const PacingEnvelope old_envelope = h.derive(h.flow);
  PF_CHECK_EQ(old_envelope.cadence.burst_bytes, 60'000ull);
  PF_CHECK_OK(h.fabric->unbind_flow(h.flow));
  h.bind_flow(h.flow, 3000);  // the new binding tolerates a smaller burst
  auto attempt = h.fabric->apply_envelope(old_envelope.ref, h.backend_id);
  PF_CHECK_CODE(attempt, ErrorCode::StaleGeneration);
  PF_CHECK_EQ(h.backend->accepted(), 0ull);
}

PF_TEST(contract_rules, unbound_flows_leave_room_for_new_ones) {
  Limits limits{};
  limits.max_flows = 2;
  BindingRegistry registry(limits);
  PF_CHECK_OK(registry.bind(flow_binding(1)));
  for (u64 flow = 2; flow < 12; ++flow) {
    PF_CHECK_OK(registry.bind(flow_binding(flow)));
    PF_CHECK_STATUS_CODE(registry.bind(flow_binding(100 + flow)), ErrorCode::ResourceExhausted);
    PF_CHECK_OK(registry.unbind(FlowId::from(flow)));
  }
  // A flow that returns does not repeat a generation it had before.
  PF_CHECK_OK(registry.bind(flow_binding(2)));
  auto again = registry.get(FlowId::from(2));
  PF_CHECK_STATUS_OK(again);
  PF_CHECK(again.value().generation > Generation::from(1));
  PF_CHECK_EQ(registry.live_bindings().size(), std::size_t{2});
}

PF_TEST(contract_rules, refused_quiesce_leaves_the_binding_unchanged) {
  const Limits limits{};
  BindingRegistry registry(limits);
  FlowBinding binding = flow_binding(1);
  binding.generation = Generation::from(kMax);
  PF_CHECK_OK(registry.bind(binding));
  PF_CHECK_STATUS_CODE(registry.quiesce(binding.flow, true), ErrorCode::ResourceExhausted);
  auto stored = registry.get(binding.flow);
  PF_CHECK_STATUS_OK(stored);
  PF_CHECK(!stored.value().quiesced);
}

PF_TEST(contract_rules, incomplete_authority_is_named_on_either_side) {
  AuthorityVector complete{};
  complete.flow = FlowRef{FlowId::from(1), Generation::from(1)};
  complete.resource = ResourceRef{ResourceId::from(2), Generation::from(1)};
  complete.policy = PolicyRef{PolicyId::from(3), Generation::from(1)};
  complete.rate_grant = GrantRef{GrantId::from(4), Generation::from(1)};
  complete.path = PathRef{PathId::from(5), Generation::from(1)};
  complete.epoch = Epoch::from(1);
  complete.coordinator_boot = BootId{1, 99};
  AuthorityVector incomplete = complete;
  incomplete.rate_grant.generation = Generation::unknown();
  PF_CHECK_EQ(compare_authority(incomplete, complete), AuthorityDrift::Incomplete);
  PF_CHECK_EQ(compare_authority(complete, incomplete), AuthorityDrift::Incomplete);
  incomplete.flow.generation = Generation::from(2);
  PF_CHECK_EQ(compare_authority(complete, incomplete), AuthorityDrift::Incomplete);
}

// --- explanations ----------------------------------------------------------

PF_TEST(contract_rules, truncated_json_is_still_one_json_object) {
  const Explanation ex = full_explanation();
  const std::string whole = ex.to_json(1u << 20);
  const int all = FlatJson(whole).members();
  PF_CHECK(all > 40);
  PF_CHECK(!contains(whole, "\"truncated\""));
  PF_CHECK_EQ(ex.to_json(whole.size()), whole);
  int most = 0;
  for (std::size_t bound = 2; bound < whole.size(); ++bound) {
    const std::string cut = ex.to_json(bound);
    PF_CHECK(cut.size() <= bound);
    const int members = FlatJson(cut).members();
    PF_CHECK(members >= 0);
    PF_CHECK(members <= all);
    PF_CHECK(members == 0 || cut.ends_with("\"truncated\":true}"));
    PF_CHECK(bound < 18 || members > 0);
    most = std::max(most, members);
  }
  PF_CHECK(most > 40);
  PF_CHECK(ex.to_json(1).empty());
  PF_CHECK(ex.to_json(0).empty());
}

PF_TEST(contract_rules, json_stays_utf8_whatever_the_reason_contains) {
  tf::Rng rng(0x0F8ull);
  const std::vector<std::string> pieces{"a",        "\"",           "\\",           "\n",
                                        "\x01",     "\xC3\xBC",     "\xE2\x82\xAC", "\xF0\x9F\x9A\xA6",
                                        "\xFF",     "\x80",         "\xC0\xAF",     "\xED\xA0\x80",
                                        "\xE2\x82", "\xF0\x9F\x9A", "\xF4\x90\x80\x80"};
  for (int i = 0; i < 3000; ++i) {
    Explanation ex{};
    ex.flow = FlowId::from(1);
    while (ex.stale_or_revoke_reason.size() < 250 + rng.below(12)) {
      ex.stale_or_revoke_reason += rng.coin() ? pieces[rng.below(pieces.size())] : std::string("b");
    }
    PF_CHECK(FlatJson(ex.to_json(8192)).members() > 0);
  }
  // Text that is UTF-8 passes unchanged.
  Explanation plain{};
  plain.stale_or_revoke_reason = "\xC3\xBC \xE2\x82\xAC \xF0\x9F\x9A\xA6";
  PF_CHECK(contains(plain.to_json(8192), plain.stale_or_revoke_reason));
}

PF_TEST(contract_rules, truncated_text_always_shows_the_marker) {
  Explanation ex = full_explanation();
  ex.attempt.detail.clear();
  for (int i = 0; i < 40; ++i) ex.attempt.detail += "\xE2\x82\xAC\xF0\x9F\x9A\xA6\xC3\xBC";
  const std::string whole = ex.to_text(1u << 20);
  const std::string marker = "[truncated: explanation exceeded its configured bound]";
  PF_CHECK(!contains(whole, "[truncated"));
  PF_CHECK_EQ(ex.to_text(whole.size()), whole);
  for (std::size_t bound = 1; bound < whole.size(); ++bound) {
    const std::string cut = ex.to_text(bound);
    PF_CHECK(cut.size() <= bound);
    PF_CHECK(is_utf8(cut));
    PF_CHECK(cut.ends_with(marker) || cut == marker.substr(0, bound));
  }
}

PF_TEST(contract_rules, explanation_shows_the_observed_interval) {
  Explanation ex = full_explanation();
  ex.attempt.state = ApplicationState::Mismatched;
  ex.attempt.effect = EffectLabel::Mismatched;
  PF_CHECK(contains(ex.to_text(8192), "observed_interval_ns: 1201"));
  PF_CHECK(contains(ex.to_json(8192), "\"observed_interval_ns\":1201"));
}

PF_TEST(contract_rules, explanation_without_an_envelope_labels_a_synthetic_ceiling) {
  Harness h;
  h.start();
  h.install_grant();
  h.bind_flow(h.flow);
  h.publish_policy(1'000'000'000ull);
  auto explanation = h.fabric->explain(h.flow);
  PF_CHECK_STATUS_OK(explanation);
  PF_CHECK(explanation.value().has_grant);
  PF_CHECK(!explanation.value().has_envelope);
  PF_CHECK(contains(explanation.value().to_text(8192), "upstream_synthetic: true"));
  const std::string json = explanation.value().to_json(8192);
  PF_CHECK(contains(json, "\"upstream_synthetic\":true"));
  PF_CHECK(FlatJson(json).members() > 0);
  // With an envelope the label appears once.
  (void)h.derive(h.flow);
  explanation = h.fabric->explain(h.flow);
  PF_CHECK_STATUS_OK(explanation);
  PF_CHECK(FlatJson(explanation.value().to_json(8192)).members() > 0);
}
