// The coordinator's written promises, one case each: nothing is confirmed before
// it is saved, a closed attempt stays closed, lost authority takes the effect
// with it, and recovery describes what is true.
//
// The competing call is made by the scripted backend, authority or clock itself,
// so every overlap happens on every run and no case depends on timing.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "support.hpp"

using namespace pacing;
using pf_test::RecordingSink;
using pf_test::TempDir;

namespace {

constexpr u64 kGbps = 1'000'000'000ull;

// Runs a scripted step exactly once, at the next call.
class Once {
 public:
  void arm(std::function<void()> step) { step_ = std::move(step); }
  void run() {
    if (!step_) return;
    const std::function<void()> step = std::move(step_);
    step_ = nullptr;
    step();
  }

 private:
  std::function<void()> step_{};
};

class Clock final : public IClock {
 public:
  [[nodiscard]] Instant now() const noexcept override {
    const u64 reading = ns;
    during.run();
    return Instant::from_ns(reading);
  }
  [[nodiscard]] const char* name() const noexcept override { return "scripted"; }

  u64 ns{kGbps};
  mutable Once during{};
};

class Authority final : public IRateAuthority {
 public:
  [[nodiscard]] StatusOr<RateGrant> fetch(ResourceId) const override {
    during.run();
    if (unreachable) return Status::of(ErrorCode::BackendUnavailable, "scripted: arbiter unreachable");
    return grant;
  }
  [[nodiscard]] const char* name() const noexcept override { return "scripted"; }
  [[nodiscard]] bool synthetic() const noexcept override {
    labelled.run();
    return true;
  }

  RateGrant grant{};
  bool unreachable{false};
  mutable Once during{};
  mutable Once labelled{};
};

class Backend final : public IPacingBackend {
 public:
  explicit Backend(u64 id = 9, u64 generation = 1) {
    description.ref = BackendRef{BackendId::from(id), Generation::from(generation)};
    description.name = "scripted";
    description.nature = BackendNature::Synthetic;
    description.supports_readback = true;
    answers_as = description.ref;
  }

  [[nodiscard]] BackendDescriptor describe() const override {
    describing.run();
    return description;
  }

  [[nodiscard]] Status apply(const ApplyRequest& request, ApplyAck& ack) override {
    applies += 1;
    installed[request.attempt.value()] = request;
    ack.attempt = wrong_ack ? AttemptId::from(request.attempt.value() + 1) : request.attempt;
    ack.accepted = true;
    ack.backend_seq = applies;
    applying.run();
    if (apply_fails) return Status::of(ErrorCode::BackendFailure, "scripted: failed after installing");
    return Status::success();
  }

  [[nodiscard]] Status readback(const ApplyRequest& request, ReadbackEvidence& evidence) override {
    evidence = ReadbackEvidence{};
    const auto found = installed.find(request.attempt.value());
    if (found != installed.end() && !silent) {
      evidence.present = true;
      evidence.kind = kind;
      evidence.backend = answers_as;
      evidence.attempt = request.attempt;
      evidence.observed_rate_bps = found->second.cadence.rate_bps + excess_bps;
      evidence.observed_quantum_bytes = found->second.cadence.quantum_bytes;
      evidence.observed_burst_bytes = found->second.cadence.burst_bytes;
      evidence.observed_interval_ns = found->second.cadence.interval_ns;
      evidence.integrity_ok = !damaged;
    }
    reading.run();
    return Status::success();
  }

  [[nodiscard]] Status revoke(const ApplyRequest& request, std::string_view) override {
    if (revoke_fails) return Status::of(ErrorCode::BackendFailure, "scripted: withdrawal refused");
    installed.erase(request.attempt.value());
    return Status::success();
  }

  [[nodiscard]] Status rebind_epoch(Epoch epoch, u64& discarded) override {
    discarded = 0;
    if (rebind_fails) return Status::of(ErrorCode::BackendFailure, "scripted: rebind refused");
    if (ignores_epochs) return Status::success();
    for (auto it = installed.begin(); it != installed.end();) {
      if (it->second.authority.epoch < epoch) {
        it = installed.erase(it);
        discarded += 1;
      } else {
        ++it;
      }
    }
    return Status::success();
  }

  [[nodiscard]] BackendStats stats() const override { return BackendStats{}; }

  [[nodiscard]] bool paces(AttemptId attempt) const { return installed.count(attempt.value()) != 0; }

  BackendDescriptor description{};
  BackendRef answers_as{};
  EvidenceKind kind{EvidenceKind::SyntheticReadback};
  std::map<u64, ApplyRequest> installed{};
  u64 applies{0};
  u64 excess_bps{0};
  bool wrong_ack{false};
  bool apply_fails{false};
  bool revoke_fails{false};
  bool rebind_fails{false};
  bool ignores_epochs{false};
  bool silent{false};
  bool damaged{false};
  mutable Once describing{};
  Once applying{};
  Once reading{};
};

struct Rig {
  Clock clock{};
  Authority authority{};
  FabricConfig config{};
  std::shared_ptr<Backend> backend{std::make_shared<Backend>()};
  std::unique_ptr<PacingFabric> fabric{};
  FlowId flow{FlowId::from(100)};
  BackendId backend_id{BackendId::from(9)};

  explicit Rig(const std::string& directory = {}, Limits limits = {}) {
    config.limits = limits;
    config.durable_directory = directory;
    config.enable_durability = !directory.empty();
    authority.grant.ref = GrantRef{GrantId::from(3), Generation::from(1)};
    authority.grant.resource = ResourceId::from(1);
    authority.grant.ceiling_bps = 10 * kGbps;
    authority.grant.authoritative = true;
    fabric = std::make_unique<PacingFabric>(config, authority, clock);
  }

  [[nodiscard]] Status bind(FlowId target, u64 path_generation = 1) {
    FlowBinding binding{};
    binding.flow = target;
    binding.resource = ResourceRef{ResourceId::from(1), Generation::from(1)};
    binding.path = PathRef{PathId::from(2), Generation::from(path_generation)};
    return fabric->bind_flow(binding);
  }

  [[nodiscard]] StatusOr<PolicyRef> publish(u64 id = 1) {
    PacingPolicy policy{};
    policy.ref.id = PolicyId::from(id);
    policy.resource = ResourceId::from(1);
    policy.rate_bps = kGbps;
    policy.quantum_bytes = 1500;
    policy.window_ns = 1'000'000ull;
    policy.path = PathRef{PathId::from(2), Generation::from(1)};
    return fabric->publish_policy(policy);
  }

  // Four records of the journal: epoch, binding, policy and backend.
  void ready() {
    PF_CHECK_OK(fabric->initialize());
    PF_CHECK_OK(bind(flow));
    PF_CHECK_STATUS_OK(publish());
    PF_CHECK_OK(fabric->register_backend(backend));
  }

  [[nodiscard]] PacingEnvelope derive() {
    const auto envelope = fabric->derive_envelope(flow);
    PF_CHECK_STATUS_OK(envelope);
    return envelope.value();
  }

  [[nodiscard]] AttemptId applied() {
    const auto attempt = fabric->apply_envelope(derive().ref, backend_id);
    PF_CHECK_STATUS_OK(attempt);
    PF_CHECK_EQ(record(attempt.value()).state, ApplicationState::Applied);
    PF_CHECK(backend->paces(attempt.value()));
    return attempt.value();
  }

  [[nodiscard]] ApplicationRecord record(AttemptId attempt) const {
    const auto found = fabric->attempt(attempt);
    PF_CHECK_STATUS_OK(found);
    return found.value();
  }

  [[nodiscard]] Explanation explained() const {
    const auto explanation = fabric->explain(flow);
    PF_CHECK_STATUS_OK(explanation);
    return explanation.value();
  }
};

// A store that saves the given number of records and then refuses every further
// one, because a folder stands where its next snapshot has to go.
struct FullStore {
  TempDir dir{"governor_full"};
  std::string obstacle{(std::filesystem::path(dir.path()) / "snapshot.pfs").string()};

  static Limits holding(u32 records) {
    Limits limits{};
    limits.max_journal_records = records;
    return limits;
  }
  void block() const { PF_CHECK(std::filesystem::create_directories(obstacle)); }
  void unblock() const { PF_CHECK(std::filesystem::remove(obstacle)); }
};

}  // namespace

// ---------------------------------------------------------------------------
// clock
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, two_overlapping_clock_readings_are_not_a_backwards_clock) {
  Rig rig;
  rig.ready();
  // While one operation holds its reading, another one notes a later instant.
  rig.clock.during.arm([&rig] {
    rig.clock.ns += 1'000;
    (void)rig.fabric->current_tick();
  });
  PF_CHECK_STATUS_OK(rig.fabric->derive_envelope(rig.flow));
  PF_CHECK(!rig.fabric->observed_clock_regression());
  PF_CHECK_STATUS_OK(rig.fabric->derive_envelope(rig.flow));
  // A clock that really goes back is still refused at once.
  rig.clock.ns -= 500;
  PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::ClockRegression);
}

PF_TEST(contract_governor, a_clock_that_goes_back_during_the_upstream_call_authorizes_nothing) {
  Rig rig;
  rig.ready();
  const PacingEnvelope envelope = rig.derive();
  rig.authority.during.arm([&rig] { rig.clock.ns -= 1'000; });
  PF_CHECK_CODE(rig.fabric->apply_envelope(envelope.ref, rig.backend_id), ErrorCode::ClockRegression);
  PF_CHECK_EQ(rig.backend->applies, 0ull);
}

PF_TEST(contract_governor, an_envelope_that_lapses_during_the_upstream_call_is_not_applied) {
  Rig rig;
  rig.ready();
  const PacingEnvelope envelope = rig.derive();
  rig.authority.during.arm([&rig] { rig.clock.ns += 2 * kGbps; });
  PF_CHECK_CODE(rig.fabric->apply_envelope(envelope.ref, rig.backend_id), ErrorCode::StaleGeneration);
  PF_CHECK_EQ(rig.backend->applies, 0ull);
}

// ---------------------------------------------------------------------------
// nothing is confirmed before it is saved
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_outcome_that_cannot_be_saved_is_reported_and_withdrawn) {
  // The seventh record is the acknowledgement, the eighth the verified effect.
  for (const u32 saved : {6u, 7u}) {
    FullStore store;
    Rig rig(store.dir.path(), FullStore::holding(saved));
    rig.ready();
    RecordingSink sink;
    rig.fabric->set_event_sink(&sink);
    const PacingEnvelope envelope = rig.derive();
    store.block();
    const auto attempt = rig.fabric->apply_envelope(envelope.ref, rig.backend_id);
    rig.fabric->set_event_sink(nullptr);
    PF_CHECK(!attempt.ok());
    PF_CHECK_EQ(rig.backend->applies, 1ull);
    PF_CHECK(rig.backend->installed.empty());
    const auto records = rig.fabric->attempts_for_flow(rig.flow);
    PF_CHECK_EQ(records.size(), std::size_t{1});
    PF_CHECK_EQ(records.front().state, ApplicationState::Failed);
    PF_CHECK(!records.front().claims_effect());
    PF_CHECK_EQ(sink.count(EventKind::ApplyVerified), std::size_t{0});
    PF_CHECK_EQ(rig.fabric->stats().applies_committed, 0ull);
  }
}

PF_TEST(contract_governor, a_cancellation_that_cannot_be_saved_is_refused_and_can_be_repeated) {
  FullStore store;
  Rig rig(store.dir.path(), FullStore::holding(8));
  rig.ready();
  const AttemptId attempt = rig.applied();
  store.block();
  PF_CHECK(!rig.fabric->cancel_attempt(attempt, "stop").ok());
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Applied);
  PF_CHECK_EQ(rig.fabric->stats().revocations, 0ull);
  store.unblock();
  PF_CHECK_OK(rig.fabric->cancel_attempt(attempt, "stop"));
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Revoked);
  PF_CHECK(!rig.backend->paces(attempt));
}

PF_TEST(contract_governor, a_fence_that_cannot_be_saved_is_refused_and_can_be_repeated) {
  FullStore store;
  Rig rig(store.dir.path(), FullStore::holding(8));
  rig.ready();
  const AttemptId attempt = rig.applied();
  const Epoch bound = Epoch::from(rig.fabric->epoch().value() + 1);
  store.block();
  PF_CHECK(!rig.fabric->fence_below(bound).ok());
  store.unblock();
  PF_CHECK_OK(rig.fabric->fence_below(bound));
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Fenced);
  PF_CHECK(!rig.backend->paces(attempt));
}

PF_TEST(contract_governor, an_epoch_that_cannot_be_saved_does_not_take_effect) {
  FullStore store;
  Rig rig(store.dir.path(), FullStore::holding(8));
  rig.ready();
  const AttemptId attempt = rig.applied();
  const Epoch before = rig.fabric->epoch();
  store.block();
  PF_CHECK(!rig.fabric->advance_epoch().ok());
  PF_CHECK_EQ(rig.fabric->epoch().value(), before.value());
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Applied);
  store.unblock();
  PF_CHECK_OK(rig.fabric->advance_epoch());
  PF_CHECK_EQ(rig.fabric->epoch().value(), before.value() + 1);
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Fenced);
}

PF_TEST(contract_governor, a_configuration_change_that_cannot_be_saved_changes_nothing) {
  FullStore store;
  Rig rig(store.dir.path(), FullStore::holding(4));
  rig.ready();
  store.block();
  const FlowId other = FlowId::from(200);
  PF_CHECK(!rig.bind(rig.flow).ok());
  PF_CHECK(!rig.bind(other).ok());
  PF_CHECK(!rig.publish().ok());
  PF_CHECK(!rig.publish(2).ok());
  PF_CHECK(!rig.fabric->unbind_flow(rig.flow).ok());
  PF_CHECK(!rig.fabric->remove_policy(PolicyId::from(1)).ok());
  PF_CHECK(!rig.fabric->register_backend(std::make_shared<Backend>(10)).ok());

  const auto binding = rig.fabric->binding(rig.flow);
  PF_CHECK_STATUS_OK(binding);
  PF_CHECK_EQ(binding.value().generation.value(), 1ull);
  PF_CHECK_CODE(rig.fabric->binding(other), ErrorCode::NotFound);
  const auto policy = rig.fabric->policy(PolicyId::from(1));
  PF_CHECK_STATUS_OK(policy);
  PF_CHECK_EQ(policy.value().ref.generation.value(), 1ull);
  PF_CHECK_CODE(rig.fabric->policy(PolicyId::from(2)), ErrorCode::NotFound);
  PF_CHECK_EQ(rig.fabric->list_backends().size(), std::size_t{1});
}

PF_TEST(contract_governor, a_long_revocation_reason_revokes_the_envelope_and_its_attempts) {
  Rig rig;
  rig.ready();
  const PacingEnvelope envelope = rig.derive();
  const auto attempt = rig.fabric->apply_envelope(envelope.ref, rig.backend_id);
  PF_CHECK_STATUS_OK(attempt);
  PF_CHECK_OK(rig.fabric->revoke_envelope(envelope.ref, std::string(600, 'r')));
  PF_CHECK_EQ(rig.record(attempt.value()).state, ApplicationState::Revoked);
  PF_CHECK(!rig.backend->paces(attempt.value()));
}

// ---------------------------------------------------------------------------
// calls that compete with an apply, a verification or a cancellation
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_attempt_in_flight_can_be_neither_verified_nor_revalidated) {
  for (const bool revalidating : {false, true}) {
    Rig rig;
    rig.ready();
    Status answer = Status::success();
    rig.backend->applying.arm([&] {
      const AttemptId attempt = rig.fabric->attempts_for_flow(rig.flow).front().attempt;
      answer = revalidating ? rig.fabric->revalidate(attempt) : rig.fabric->verify_attempt(attempt);
    });
    const auto attempt = rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id);
    const ApplicationRecord record = rig.fabric->attempts_for_flow(rig.flow).front();
    // The ledger asserts an effect exactly when the backend has it.
    PF_CHECK_EQ(record.claims_effect(), rig.backend->paces(record.attempt));
    PF_CHECK_STATUS_CODE(answer, ErrorCode::InvalidState);
    PF_CHECK_STATUS_OK(attempt);
    PF_CHECK_EQ(record.state, ApplicationState::Applied);
  }
}

PF_TEST(contract_governor, a_cancellation_during_a_verification_stays_final) {
  for (const bool revalidating : {false, true}) {
    Rig rig;
    rig.ready();
    const AttemptId attempt = rig.applied();
    Status cancelled = Status::of(ErrorCode::Internal, "not run");
    rig.backend->reading.arm([&] { cancelled = rig.fabric->cancel_attempt(attempt, "stop"); });
    const Status answer = revalidating ? rig.fabric->revalidate(attempt) : rig.fabric->verify_attempt(attempt);
    PF_CHECK_OK(cancelled);
    PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Revoked);
    PF_CHECK(!rig.record(attempt).claims_effect());
    PF_CHECK_STATUS_CODE(answer, ErrorCode::Revoked);
  }
}

PF_TEST(contract_governor, a_policy_change_during_a_verification_takes_the_effect_away) {
  for (const bool revalidating : {false, true}) {
    Rig rig;
    rig.ready();
    const AttemptId attempt = rig.applied();
    rig.backend->reading.arm([&] { PF_CHECK_STATUS_OK(rig.publish()); });
    const Status answer = revalidating ? rig.fabric->revalidate(attempt) : rig.fabric->verify_attempt(attempt);
    PF_CHECK_STATUS_CODE(answer, ErrorCode::StalePolicy);
    PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Stale);
    PF_CHECK_EQ(rig.record(attempt).drift, AuthorityDrift::Policy);
    PF_CHECK(!rig.backend->paces(attempt));
  }
}

PF_TEST(contract_governor, a_fence_during_an_apply_without_readback_is_withdrawn) {
  Rig rig;
  rig.backend->description.supports_readback = false;
  rig.ready();
  const PacingEnvelope envelope = rig.derive();
  // The first upstream call precedes the apply, the second follows the
  // acknowledgement.
  rig.backend->applying.arm([&rig] {
    rig.authority.during.arm(
        [&rig] { PF_CHECK_OK(rig.fabric->fence_below(Epoch::from(rig.fabric->epoch().value() + 1))); });
  });
  const auto attempt = rig.fabric->apply_envelope(envelope.ref, rig.backend_id);
  const std::vector<ApplicationRecord> records = rig.fabric->attempts_for_flow(rig.flow);
  PF_CHECK(!records.empty() && records.front().state == ApplicationState::Fenced);
  PF_CHECK(rig.backend->installed.empty());
  PF_CHECK_CODE(attempt, ErrorCode::Fenced);
}

PF_TEST(contract_governor, a_backend_replaced_during_an_apply_keeps_no_pacing) {
  Rig rig;
  rig.ready();
  const PacingEnvelope envelope = rig.derive();
  const auto successor = std::make_shared<Backend>();
  rig.backend->applying.arm([&] { PF_CHECK_OK(rig.fabric->register_backend(successor)); });
  PF_CHECK_CODE(rig.fabric->apply_envelope(envelope.ref, rig.backend_id), ErrorCode::BackendUnavailable);
  PF_CHECK(rig.backend->installed.empty());
  PF_CHECK(!rig.fabric->attempts_for_flow(rig.flow).front().claims_effect());
}

PF_TEST(contract_governor, an_apply_the_backend_failed_or_misattributed_is_withdrawn) {
  for (const bool misattributed : {false, true}) {
    Rig rig;
    rig.backend->wrong_ack = misattributed;
    rig.backend->apply_fails = !misattributed;
    rig.ready();
    const auto attempt = rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id);
    PF_CHECK_STATUS_OK(attempt);
    PF_CHECK_EQ(rig.record(attempt.value()).state, ApplicationState::Failed);
    PF_CHECK(!rig.backend->paces(attempt.value()));
  }
}

PF_TEST(contract_governor, a_refused_withdrawal_is_reported_and_can_be_repeated) {
  Rig rig;
  rig.ready();
  const AttemptId attempt = rig.applied();
  rig.backend->revoke_fails = true;
  PF_CHECK_STATUS_CODE(rig.fabric->cancel_attempt(attempt, "stop"), ErrorCode::BackendFailure);
  rig.backend->revoke_fails = false;
  PF_CHECK_OK(rig.fabric->cancel_attempt(attempt, "stop"));
  PF_CHECK(!rig.backend->paces(attempt));
  PF_CHECK_EQ(rig.fabric->stats().revocations, 1ull);
}

PF_TEST(contract_governor, no_backend_is_asked_while_the_coordinator_is_locked) {
  TempDir dir("governor_describe");
  Limits limits{};
  limits.max_journal_records = 5;
  Rig rig(dir.path(), limits);
  rig.ready();
  const auto look = [&rig] { (void)rig.fabric->stats(); };
  rig.backend->describing.arm(look);
  PF_CHECK_EQ(rig.fabric->list_backends().size(), std::size_t{1});
  const PacingEnvelope envelope = rig.derive();
  rig.backend->describing.arm(look);
  // The records of this apply pass the bound, so it also writes a checkpoint.
  PF_CHECK_STATUS_OK(rig.fabric->apply_envelope(envelope.ref, rig.backend_id));
  PF_CHECK(rig.fabric->stats().checkpoints >= 1);
}

PF_TEST(contract_governor, no_upstream_authority_is_asked_while_the_coordinator_is_locked) {
  Rig rig;
  rig.ready();
  bool asked = false;
  rig.authority.labelled.arm([&] {
    (void)rig.fabric->attempts_for_flow(rig.flow);
    asked = true;
  });
  PF_CHECK(rig.derive().upstream_synthetic);
  PF_CHECK(asked);
}

// ---------------------------------------------------------------------------
// authority
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_effect_found_stale_is_withdrawn_from_the_backend) {
  for (const bool revalidating : {false, true}) {
    Rig rig;
    rig.ready();
    const AttemptId attempt = rig.applied();
    rig.authority.grant.ref.generation = Generation::from(2);
    const Status answer = revalidating ? rig.fabric->revalidate(attempt) : rig.fabric->verify_attempt(attempt);
    PF_CHECK_STATUS_CODE(answer, ErrorCode::StaleRateGrant);
    PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Stale);
    PF_CHECK(!rig.backend->paces(attempt));
  }
}

PF_TEST(contract_governor, an_effect_ends_with_the_authority_it_was_applied_under) {
  const auto expire = [](Rig& rig) {
    rig.authority.grant.valid_until = Deadline::at(Instant::from_ns(rig.clock.ns + 10));
    rig.clock.ns += 20;
  };
  const auto remove = [](Rig& rig) { PF_CHECK_OK(rig.fabric->remove_policy(PolicyId::from(1))); };
  const auto unbind = [](Rig& rig) { PF_CHECK_OK(rig.fabric->unbind_flow(rig.flow)); };
  const auto reroute = [](Rig& rig) { PF_CHECK_OK(rig.bind(rig.flow, 2)); };
  const std::vector<std::function<void(Rig&)>> endings{expire, remove, unbind, reroute};
  for (const auto& end : endings) {
    Rig rig;
    rig.ready();
    const AttemptId attempt = rig.applied();
    end(rig);
    PF_CHECK(!rig.fabric->verify_attempt(attempt).ok());
    PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Stale);
    PF_CHECK(!rig.backend->paces(attempt));
  }
  // An arbiter that is only out of reach proves nothing about the effect.
  Rig rig;
  rig.ready();
  const AttemptId attempt = rig.applied();
  rig.authority.unreachable = true;
  PF_CHECK_STATUS_CODE(rig.fabric->verify_attempt(attempt), ErrorCode::BackendUnavailable);
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Applied);
  PF_CHECK(rig.backend->paces(attempt));
}

PF_TEST(contract_governor, an_explanation_asserts_no_effect_whose_authority_has_ended) {
  Rig rig;
  rig.ready();
  (void)rig.applied();
  PF_CHECK_EQ(rig.explained().effect, EffectLabel::SyntheticVerified);
  PF_CHECK_OK(rig.fabric->remove_policy(PolicyId::from(1)));
  PF_CHECK_EQ(rig.explained().refusal, ErrorCode::NotFound);
  PF_CHECK_EQ(rig.explained().effect, EffectLabel::None);
}

PF_TEST(contract_governor, a_ceiling_lowered_under_the_same_generation_stops_the_old_rate) {
  Rig rig;
  rig.ready();
  const AttemptId attempt = rig.applied();
  const PacingEnvelope unused = rig.derive();
  rig.authority.grant.ceiling_bps = kGbps / 2;
  PF_CHECK_EQ(rig.explained().refusal, ErrorCode::CeilingExceeded);
  PF_CHECK_CODE(rig.fabric->apply_envelope(unused.ref, rig.backend_id), ErrorCode::CeilingExceeded);
  PF_CHECK_EQ(rig.backend->applies, 1ull);
  PF_CHECK_STATUS_CODE(rig.fabric->verify_attempt(attempt), ErrorCode::CeilingExceeded);
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Stale);
  PF_CHECK(!rig.backend->paces(attempt));
}

PF_TEST(contract_governor, a_grant_for_another_resource_authorizes_nothing) {
  Rig rig;
  rig.ready();
  rig.authority.grant.resource = ResourceId::from(77);
  PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::UnknownAuthority);
}

PF_TEST(contract_governor, an_epoch_advance_withdraws_pacing_from_a_backend_that_keeps_no_epochs) {
  Rig rig;
  rig.backend->ignores_epochs = true;
  rig.ready();
  const AttemptId attempt = rig.applied();
  PF_CHECK_OK(rig.fabric->advance_epoch());
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Fenced);
  PF_CHECK(!rig.backend->paces(attempt));
}

PF_TEST(contract_governor, a_backend_that_registers_after_a_restart_discards_the_older_epoch) {
  TempDir dir("governor_rebind");
  Rig first(dir.path());
  first.ready();
  const AttemptId attempt = first.applied();
  PF_CHECK_OK(first.fabric->shutdown());

  Rig second(dir.path());
  PF_CHECK_OK(second.fabric->initialize());
  first.backend->rebind_fails = true;
  PF_CHECK(!second.fabric->register_backend(first.backend).ok());
  PF_CHECK(second.fabric->list_backends().empty());
  first.backend->rebind_fails = false;
  PF_CHECK_OK(second.fabric->register_backend(first.backend));
  PF_CHECK(!first.backend->paces(attempt));
}

// ---------------------------------------------------------------------------
// evidence
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_effect_found_above_the_authorized_rate_is_withdrawn) {
  for (const bool revalidating : {false, true}) {
    Rig rig;
    rig.ready();
    const AttemptId attempt = rig.applied();
    RecordingSink sink;
    rig.fabric->set_event_sink(&sink);
    rig.backend->excess_bps = 1;
    const Status answer = revalidating ? rig.fabric->revalidate(attempt) : rig.fabric->verify_attempt(attempt);
    rig.fabric->set_event_sink(nullptr);
    PF_CHECK_EQ(answer.ok(), !revalidating);
    PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::Mismatched);
    PF_CHECK_EQ(rig.record(attempt).reason, ErrorCode::CeilingExceeded);
    PF_CHECK(!rig.backend->paces(attempt));
    PF_CHECK_EQ(sink.count(EventKind::ApplyMismatched), std::size_t{1});
  }
}

PF_TEST(contract_governor, only_a_matching_readback_clears_a_pending_revalidation) {
  Rig rig;
  rig.ready();
  const AttemptId attempt = rig.applied();
  rig.backend->silent = true;
  PF_CHECK_STATUS_CODE(rig.fabric->revalidate(attempt), ErrorCode::RequiresRevalidation);
  PF_CHECK(rig.record(attempt).requires_revalidation);
  PF_CHECK_OK(rig.fabric->verify_attempt(attempt));
  PF_CHECK(rig.record(attempt).requires_revalidation);
  rig.backend->silent = false;
  PF_CHECK_OK(rig.fabric->revalidate(attempt));
  PF_CHECK(rig.record(attempt).claims_effect());
}

PF_TEST(contract_governor, damaged_evidence_leaves_no_observed_values_in_the_record) {
  Rig rig;
  rig.backend->damaged = true;
  rig.ready();
  const auto attempt = rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id);
  PF_CHECK_STATUS_OK(attempt);
  const ApplicationRecord record = rig.record(attempt.value());
  PF_CHECK_EQ(record.state, ApplicationState::AppliedUnverified);
  PF_CHECK_EQ(record.reason, ErrorCode::IntegrityFailure);
  PF_CHECK_EQ(record.evidence_kind, EvidenceKind::None);
  PF_CHECK_EQ(record.observed_rate_bps, 0ull);
}

PF_TEST(contract_governor, synthetic_evidence_never_verifies_a_real_backend) {
  Rig rig;
  rig.backend->description.nature = BackendNature::Real;
  rig.ready();
  const auto attempt = rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id);
  PF_CHECK_STATUS_OK(attempt);
  PF_CHECK_EQ(rig.record(attempt.value()).effect, EffectLabel::Unverified);
  rig.backend->kind = EvidenceKind::BackendReadback;
  PF_CHECK_OK(rig.fabric->verify_attempt(attempt.value()));
  PF_CHECK_EQ(rig.record(attempt.value()).effect, EffectLabel::Verified);
}

PF_TEST(contract_governor, evidence_of_another_backend_generation_is_not_a_match) {
  Rig rig;
  rig.backend->answers_as.generation = Generation::from(2);
  rig.ready();
  const auto attempt = rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id);
  PF_CHECK_STATUS_OK(attempt);
  PF_CHECK_EQ(rig.record(attempt.value()).state, ApplicationState::Mismatched);
  PF_CHECK_EQ(rig.record(attempt.value()).reason, ErrorCode::ReadbackMismatch);
}

PF_TEST(contract_governor, looking_again_at_an_effect_is_not_another_application) {
  Rig rig;
  rig.ready();
  const AttemptId attempt = rig.applied();
  PF_CHECK_OK(rig.fabric->verify_attempt(attempt));
  PF_CHECK_OK(rig.fabric->revalidate(attempt));
  PF_CHECK_EQ(rig.fabric->stats().applies_committed, 1ull);
}

// ---------------------------------------------------------------------------
// identities and bounds
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_attempt_id_of_other_work_is_a_duplicate_for_applied_work_too) {
  Rig rig;
  rig.ready();
  const PacingEnvelope first = rig.derive();
  const PacingEnvelope second = rig.derive();
  const AttemptId chosen = AttemptId::from(4242);
  PF_CHECK_STATUS_OK(rig.fabric->apply_envelope(first.ref, rig.backend_id, chosen));
  PF_CHECK_STATUS_OK(rig.fabric->apply_envelope(second.ref, rig.backend_id));
  PF_CHECK_CODE(rig.fabric->apply_envelope(second.ref, rig.backend_id, chosen), ErrorCode::Duplicate);
}

PF_TEST(contract_governor, the_highest_attempt_id_is_not_followed_by_an_invalid_one) {
  Rig rig;
  rig.ready();
  const AttemptId highest = AttemptId::from(std::numeric_limits<u64>::max());
  PF_CHECK_STATUS_OK(rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id, highest));
  PF_CHECK_CODE(rig.fabric->apply_envelope(rig.derive().ref, rig.backend_id), ErrorCode::ResourceExhausted);
  PF_CHECK_EQ(rig.backend->applies, 1ull);
}

PF_TEST(contract_governor, a_full_envelope_table_keeps_usable_envelopes_and_reuses_closed_ones) {
  Limits limits{};
  limits.max_envelopes = 3;
  Rig rig({}, limits);
  rig.ready();
  const PacingEnvelope first = rig.derive();
  const PacingEnvelope second = rig.derive();
  const AttemptId attempt = rig.applied();
  PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::ResourceExhausted);
  PF_CHECK_STATUS_OK(rig.fabric->envelope(first.ref.id));
  // A revoked envelope makes room for exactly one new one.
  PF_CHECK_OK(rig.fabric->revoke_envelope(second.ref, "superseded"));
  PF_CHECK_STATUS_OK(rig.fabric->derive_envelope(rig.flow));
  PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::ResourceExhausted);
  // Lapsed envelopes go, but not the one whose pacing is still in force.
  rig.clock.ns += 2 * kGbps;
  for (int i = 0; i < 2; ++i) PF_CHECK_STATUS_OK(rig.fabric->derive_envelope(rig.flow));
  PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::ResourceExhausted);
  PF_CHECK_OK(rig.fabric->revoke_envelope(rig.record(attempt).envelope, "withdrawn"));
  PF_CHECK(!rig.backend->paces(attempt));
}

PF_TEST(contract_governor, a_refused_derivation_leaves_no_envelope_behind_after_a_restart) {
  TempDir dir("governor_refused");
  Limits limits{};
  limits.max_envelopes = 1;
  {
    Rig rig(dir.path(), limits);
    rig.ready();
    (void)rig.derive();
    PF_CHECK_CODE(rig.fabric->derive_envelope(rig.flow), ErrorCode::ResourceExhausted);
  }
  Rig restored(dir.path(), limits);
  PF_CHECK_OK(restored.fabric->initialize());
  PF_CHECK_EQ(restored.fabric->envelopes_for_flow(restored.flow).size(), std::size_t{1});
}

// ---------------------------------------------------------------------------
// restart and explanation
// ---------------------------------------------------------------------------

PF_TEST(contract_governor, an_acknowledged_attempt_requires_revalidation_after_a_crash) {
  TempDir dir("governor_acknowledged");
  TempDir crashed("governor_acknowledged_copy");
  Rig rig(dir.path());
  rig.ready();
  // What the disk holds between the acknowledgement and the readback is what a
  // coordinator killed at that moment leaves behind.
  rig.backend->reading.arm([&] {
    for (const auto& file : std::filesystem::directory_iterator(dir.path())) {
      std::ifstream in(file.path(), std::ios::binary);
      std::ofstream out(std::filesystem::path(crashed.path()) / file.path().filename(), std::ios::binary);
      out << in.rdbuf();
    }
  });
  const AttemptId attempt = rig.applied();

  Rig restored(crashed.path());
  PF_CHECK_OK(restored.fabric->initialize());
  const ApplicationRecord record = restored.record(attempt);
  PF_CHECK_EQ(record.last_known_state, ApplicationState::Acknowledged);
  PF_CHECK_EQ(record.state, ApplicationState::RequiresRevalidation);
  PF_CHECK(!record.claims_effect());
  PF_CHECK_EQ(restored.fabric->recovery_report().attempts_ambiguous, 0ull);
}

PF_TEST(contract_governor, recovery_counts_only_attempts_that_can_be_revalidated) {
  TempDir dir("governor_attempts");
  {
    Rig rig(dir.path());
    rig.ready();
    PF_CHECK_OK(rig.fabric->cancel_attempt(rig.applied(), "closed"));
    (void)rig.applied();
  }
  Rig restored(dir.path());
  PF_CHECK_OK(restored.fabric->initialize());
  PF_CHECK_EQ(restored.fabric->recovery_report().attempts_requiring_revalidation, 1ull);
  PF_CHECK_EQ(restored.fabric->recovery_report().attempts_ambiguous, 0ull);
}

PF_TEST(contract_governor, recovery_counts_a_backend_that_registered_twice_once) {
  TempDir dir("governor_backends");
  {
    Rig rig(dir.path());
    rig.ready();
    PF_CHECK_OK(rig.fabric->register_backend(rig.backend));
  }
  Rig restored(dir.path());
  PF_CHECK_OK(restored.fabric->initialize());
  PF_CHECK_EQ(restored.fabric->recovery_report().backends_requiring_registration, 1ull);
}

PF_TEST(contract_governor, recovery_reports_a_binding_that_no_longer_fits) {
  TempDir dir("governor_bindings");
  {
    Rig rig(dir.path());
    rig.ready();
    PF_CHECK_OK(rig.bind(FlowId::from(200)));
  }
  Limits limits{};
  limits.max_flows = 1;
  Rig restored(dir.path(), limits);
  PF_CHECK_OK(restored.fabric->initialize());
  PF_CHECK_EQ(restored.fabric->recovery_report().bindings_restored, 1ull);
  PF_CHECK_EQ(restored.fabric->recovery_report().records_rejected, 1ull);
}

PF_TEST(contract_governor, a_coordinator_that_starts_again_asserts_nothing_from_before) {
  Rig rig;
  rig.ready();
  PF_CHECK_OK(rig.fabric->advance_epoch());
  const AttemptId attempt = rig.applied();
  const Epoch before = rig.fabric->epoch();
  PF_CHECK_OK(rig.fabric->shutdown());
  PF_CHECK_OK(rig.fabric->initialize());
  PF_CHECK(rig.fabric->epoch() > before);
  PF_CHECK(!rig.record(attempt).claims_effect());
  PF_CHECK_EQ(rig.record(attempt).state, ApplicationState::RequiresRevalidation);
}

PF_TEST(contract_governor, an_explanation_says_why_an_unapplied_envelope_would_be_refused) {
  Rig lapsed;
  lapsed.ready();
  (void)lapsed.derive();
  PF_CHECK_EQ(lapsed.explained().refusal, ErrorCode::Ok);
  lapsed.clock.ns += 2 * kGbps;
  PF_CHECK_EQ(lapsed.explained().refusal, ErrorCode::StaleGeneration);

  Rig revoked;
  revoked.ready();
  PF_CHECK_OK(revoked.fabric->revoke_envelope(revoked.derive().ref, "withdrawn"));
  PF_CHECK_EQ(revoked.explained().refusal, ErrorCode::Revoked);
}
