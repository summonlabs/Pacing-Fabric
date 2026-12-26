// Durable store and codecs: one case for each documented promise that was once
// broken.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "framework.hpp"
#include "harness.hpp"
#include "pacing/crc32c.hpp"
#include "pacing/serialize.hpp"

using namespace pacing;
using pf_test::Harness;
using pf_test::TempDir;

namespace {

std::vector<u8> read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream buffer;
  buffer << in.rdbuf();
  const std::string text = buffer.str();
  std::vector<u8> bytes;
  for (const char c : text) bytes.push_back(static_cast<u8>(c));
  return bytes;
}

void write_file(const std::string& path, const std::vector<u8>& bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::string journal_of(const std::string& directory) {
  return (std::filesystem::path(directory) / "journal.pfj").string();
}

std::string snapshot_of(const std::string& directory) {
  return (std::filesystem::path(directory) / "snapshot.pfs").string();
}

DurableRecord record_of(u64 sequence, std::size_t payload_bytes = 4) {
  DurableRecord record{};
  record.type = DurableRecordType::Attempt;
  record.sequence = sequence;
  record.timestamp_ns = sequence * 1000;
  record.payload.assign(payload_bytes, static_cast<u8>(sequence));
  return record;
}

// A store with the journal records first..last and nothing else.
void fill(const std::string& directory, u64 first, u64 last) {
  DurableStore store(directory, Limits{});
  PF_CHECK_OK(store.open());
  for (u64 i = first; i <= last; ++i) PF_CHECK_OK(store.append(record_of(i)));
  PF_CHECK_OK(store.close());
}

std::vector<u64> sequences_after_a_start(const std::string& directory) {
  DurableStore store(directory, Limits{});
  PF_CHECK_OK(store.open());
  std::vector<u64> sequences;
  for (const DurableRecord& record : store.recovered()) sequences.push_back(record.sequence);
  return sequences;
}

AuthorityVector complete_authority() {
  AuthorityVector authority{};
  authority.flow = FlowRef{FlowId::from(1), Generation::from(1)};
  authority.resource = ResourceRef{ResourceId::from(1), Generation::from(1)};
  authority.policy = PolicyRef{PolicyId::from(1), Generation::from(1)};
  authority.rate_grant = GrantRef{GrantId::from(1), Generation::from(1)};
  authority.path = PathRef{PathId::from(1), Generation::from(1)};
  authority.epoch = Epoch::from(1);
  authority.coordinator_boot = BootId{1, 1};
  return authority;
}

constexpr std::size_t kStride = DurableStore::kRecordHeaderBytes + 4;

}  // namespace

PF_TEST(contract_storage, records_saved_after_a_torn_tail_survive_the_next_start) {
  TempDir dir("torn_append");
  fill(dir.path(), 1, 3);
  std::vector<u8> bytes = read_file(journal_of(dir.path()));
  bytes.resize(bytes.size() - 10);
  write_file(journal_of(dir.path()), bytes);

  fill(dir.path(), 4, 5);
  PF_CHECK(sequences_after_a_start(dir.path()) == (std::vector<u64>{1, 2, 4, 5}));
}

PF_TEST(contract_storage, two_starts_after_a_torn_tail_use_different_epochs) {
  TempDir dir("torn_epoch");
  {
    Harness h(dir.path());
    h.start();
    h.install_grant();
    h.bind_flow(h.flow);
    PF_CHECK_OK(h.fabric->shutdown());
  }
  std::vector<u8> bytes = read_file(journal_of(dir.path()));
  bytes.resize(bytes.size() - 10);
  write_file(journal_of(dir.path()), bytes);

  Epoch first{};
  {
    Harness h(dir.path());
    h.start();
    first = h.fabric->epoch();
    PF_CHECK_OK(h.fabric->shutdown());
  }
  Harness again(dir.path());
  again.start();
  PF_CHECK(again.fabric->epoch() > first);
}

PF_TEST(contract_storage, journal_without_a_complete_header_is_usable_again) {
  // What an interruption while the journal is created or shortened leaves behind.
  for (const std::size_t left : {std::size_t{0}, std::size_t{6}}) {
    TempDir dir("torn_header");
    fill(dir.path(), 1, 1);
    std::vector<u8> bytes = read_file(journal_of(dir.path()));
    bytes.resize(left);
    write_file(journal_of(dir.path()), bytes);

    fill(dir.path(), 2, 3);
    PF_CHECK(sequences_after_a_start(dir.path()) == (std::vector<u64>{2, 3}));
  }
}

PF_TEST(contract_storage, damaged_record_header_stops_the_replay) {
  // Type, sequence and timestamp decide what a record means and whether it is
  // replayed at all.
  for (const std::size_t offset : {std::size_t{0}, std::size_t{8}, std::size_t{16}}) {
    TempDir dir("record_header");
    fill(dir.path(), 5, 7);
    std::vector<u8> bytes = read_file(journal_of(dir.path()));
    bytes[DurableStore::kJournalHeaderBytes + kStride + offset] ^= 0x01;
    write_file(journal_of(dir.path()), bytes);

    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_EQ(store.recovered().size(), std::size_t{1});
    PF_CHECK_EQ(store.report().corrupt_records, 1ull);
  }
}

PF_TEST(contract_storage, snapshot_with_a_smaller_record_count_is_refused) {
  TempDir dir("snapshot_count");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.checkpoint({record_of(1), record_of(2), record_of(3)}));
  }
  std::vector<u8> bytes = read_file(snapshot_of(dir.path()));
  bytes[16] = 0;
  write_file(snapshot_of(dir.path()), bytes);
  DurableStore store(dir.path(), Limits{});
  PF_CHECK_STATUS_CODE(store.open(), ErrorCode::IntegrityFailure);
  PF_CHECK(read_file(snapshot_of(dir.path())) == bytes);
}

PF_TEST(contract_storage, snapshot_with_a_higher_barrier_is_refused) {
  TempDir dir("snapshot_barrier");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.checkpoint({record_of(1), record_of(2)}));
    PF_CHECK_OK(store.append(record_of(3)));
  }
  std::vector<u8> bytes = read_file(snapshot_of(dir.path()));
  bytes[24] = 200;  // would discard every record of the journal as superseded
  write_file(snapshot_of(dir.path()), bytes);
  DurableStore store(dir.path(), Limits{});
  PF_CHECK_STATUS_CODE(store.open(), ErrorCode::IntegrityFailure);
}

PF_TEST(contract_storage, journal_growth_is_counted_across_a_restart) {
  TempDir dir("record_bound");
  fill(dir.path(), 1, 8);
  Limits limits{};
  limits.max_journal_records = 8;
  DurableStore store(dir.path(), limits);
  PF_CHECK_OK(store.open());
  PF_CHECK_EQ(store.journal_records(), 8ull);
  PF_CHECK(store.needs_checkpoint());
}

PF_TEST(contract_storage, snapshot_never_exceeds_the_bound_it_is_loaded_with) {
  TempDir dir("snapshot_bound");
  Limits limits{};
  limits.max_durable_record_bytes = 1000;
  limits.max_journal_bytes = 1200;
  {
    DurableStore store(dir.path(), limits);
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.append(record_of(1)));
    std::vector<DurableRecord> compacted;
    for (u64 i = 2; i <= 12; ++i) compacted.push_back(record_of(i, 1000));
    PF_CHECK(!store.checkpoint(compacted).ok());
  }
  DurableStore store(dir.path(), limits);
  PF_CHECK_OK(store.open());
  PF_CHECK_EQ(store.recovered().size(), std::size_t{1});
}

PF_TEST(contract_storage, coordinator_with_many_envelopes_can_still_save) {
  // The envelope table holds a million entries by default. Each of these takes
  // two records in a checkpoint, itself and its revocation by the restart.
  TempDir dir("large_state");
  {
    PacingEnvelope envelope{};
    envelope.ref.generation = Generation::from(1);
    envelope.resource = ResourceId::from(1);
    envelope.authority = complete_authority();
    std::vector<DurableRecord> compacted;
    for (u64 i = 1; i <= 40'000; ++i) {
      envelope.ref.id = EnvelopeId::from(i);
      envelope.flow = FlowId::from(i);
      ByteWriter w(1024);
      encode_envelope(w, envelope);
      DurableRecord record{};
      record.type = DurableRecordType::Envelope;
      record.sequence = i;
      record.payload = w.take();
      compacted.push_back(std::move(record));
    }
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.checkpoint(compacted));
  }
  pf_test::HarnessOptions options{};
  options.limits.max_journal_records = 20;
  Harness h(dir.path(), 7, options);
  h.start();
  for (u64 flow = 1; flow <= 30; ++flow) h.bind_flow(FlowId::from(flow));
  PF_CHECK(h.fabric->stats().checkpoints >= 1);
}

PF_TEST(contract_storage, long_reason_does_not_cost_the_record) {
  Limits limits{};
  const std::string reason(static_cast<std::size_t>(limits.max_explanation_bytes) + 1, 'r');
  ApplicationRecord record{};
  record.attempt = AttemptId::from(4);
  record.envelope = EnvelopeRef{EnvelopeId::from(5), Generation::from(1)};
  record.authority = complete_authority();
  record.state = ApplicationState::Cancelled;
  record.detail = reason;
  ByteWriter attempt_bytes(1u << 16);
  encode_attempt(attempt_bytes, record);
  PF_CHECK(attempt_bytes.ok());
  ByteReader attempt_reader(attempt_bytes.bytes());
  ApplicationRecord decoded{};
  PF_CHECK_OK(decode_attempt(attempt_reader, limits, decoded));
  PF_CHECK(decoded.detail == reason);

  ByteWriter revocation_bytes(1u << 16);
  encode_revocation(revocation_bytes, record.envelope, std::string(257, 'r'));
  ByteReader revocation_reader(revocation_bytes.bytes());
  EnvelopeRef envelope{};
  std::string decoded_reason;
  PF_CHECK_OK(decode_revocation(revocation_reader, envelope, decoded_reason));
  PF_CHECK_EQ(decoded_reason.size(), std::size_t{257});
}

PF_TEST(contract_storage, values_no_encoder_writes_are_malformed) {
  Limits limits{};
  FlowBinding binding{};
  binding.flow = FlowId::from(1);
  binding.generation = Generation::from(1);
  ByteWriter w(256);
  encode_binding(w, binding);
  std::vector<u8> bytes = w.take();
  bytes[bytes.size() - 9] = 2;  // the quiesced flag stands before the provenance
  ByteReader reader(bytes);
  FlowBinding decoded{};
  PF_CHECK_STATUS_CODE(decode_binding(reader, limits, decoded), ErrorCode::MalformedInput);
}

PF_TEST(contract_storage, attempt_with_an_unknown_reason_code_is_malformed) {
  Limits limits{};
  ApplicationRecord record{};
  record.attempt = AttemptId::from(4);
  record.envelope = EnvelopeRef{EnvelopeId::from(5), Generation::from(1)};
  record.authority = complete_authority();
  record.reason = static_cast<ErrorCode>(999);
  ByteWriter w(1u << 12);
  encode_attempt(w, record);
  ByteReader reader(w.bytes());
  ApplicationRecord decoded{};
  PF_CHECK_STATUS_CODE(decode_attempt(reader, limits, decoded), ErrorCode::MalformedInput);
}

#if defined(_WIN32)

namespace {

// A second handle on a file, as a scanner or a backup program holds it.
class Holder {
 public:
  Holder(const std::string& path, DWORD access)
      : handle_(::CreateFileA(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) {
    PF_CHECK(handle_ != INVALID_HANDLE_VALUE);
  }
  ~Holder() { ::CloseHandle(handle_); }
  Holder(const Holder&) = delete;
  Holder& operator=(const Holder&) = delete;

  [[nodiscard]] HANDLE get() const { return handle_; }

 private:
  HANDLE handle_;
};

void mark_for_deletion(const Holder& holder, bool deleted) {
  FILE_DISPOSITION_INFO info{};
  info.DeleteFile = deleted ? TRUE : FALSE;
  PF_CHECK(::SetFileInformationByHandle(holder.get(), FileDispositionInfo, &info, sizeof(info)) != FALSE);
}

}  // namespace

PF_TEST(contract_storage, snapshot_that_cannot_be_examined_is_not_taken_for_missing) {
  TempDir dir("unreadable_snapshot");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.checkpoint({record_of(1), record_of(2)}));
  }
  Holder holder(snapshot_of(dir.path()), GENERIC_READ | DELETE);
  mark_for_deletion(holder, true);
  DurableStore store(dir.path(), Limits{});
  const Status opened = store.open();
  mark_for_deletion(holder, false);
  PF_CHECK_EQ(opened.code(), ErrorCode::IoFailure);
}

PF_TEST(contract_storage, journal_that_cannot_be_read_to_its_end_is_refused) {
  TempDir dir("unreadable_journal");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    for (u64 i = 1; i <= 4; ++i) PF_CHECK_OK(store.append(record_of(i, 5000)));
  }
  Holder holder(journal_of(dir.path()), GENERIC_READ | GENERIC_WRITE);
  PF_CHECK(::LockFile(holder.get(), 15000, 0, 100, 0) != FALSE);
  DurableStore store(dir.path(), Limits{});
  const Status opened = store.open();
  PF_CHECK(::UnlockFile(holder.get(), 15000, 0, 100, 0) != FALSE);
  PF_CHECK_EQ(opened.code(), ErrorCode::IoFailure);
}

PF_TEST(contract_storage, refused_append_leaves_nothing_behind) {
  TempDir dir("refused_append");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.append(record_of(1)));
    {
      // The first part of the record still fits in front of the locked range.
      Holder holder(journal_of(dir.path()), GENERIC_READ | GENERIC_WRITE);
      PF_CHECK(::LockFile(holder.get(), 20000, 0, 100, 0) != FALSE);
      PF_CHECK_STATUS_CODE(store.append(record_of(2, 60000)), ErrorCode::IoFailure);
      PF_CHECK(::UnlockFile(holder.get(), 20000, 0, 100, 0) != FALSE);
    }
    PF_CHECK_OK(store.append(record_of(3)));
  }
  PF_CHECK(sequences_after_a_start(dir.path()) == (std::vector<u64>{1, 3}));
}

PF_TEST(contract_storage, store_stays_usable_when_the_journal_cannot_be_shortened) {
  TempDir dir("mapped_journal");
  {
    DurableStore store(dir.path(), Limits{});
    PF_CHECK_OK(store.open());
    PF_CHECK_OK(store.append(record_of(1)));
    PF_CHECK_OK(store.append(record_of(2)));
    Holder holder(journal_of(dir.path()), GENERIC_READ);
    HANDLE mapping = ::CreateFileMappingA(holder.get(), nullptr, PAGE_READONLY, 0, 0, nullptr);
    PF_CHECK(mapping != nullptr);
    void* view = ::MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    PF_CHECK(view != nullptr);
    const Status saved = store.checkpoint({record_of(3)});
    const Status appended = store.append(record_of(4));
    ::UnmapViewOfFile(view);
    ::CloseHandle(mapping);
    PF_CHECK_OK(saved);
    PF_CHECK_OK(appended);
  }
  PF_CHECK(sequences_after_a_start(dir.path()) == (std::vector<u64>{3, 4}));
}

#endif
