#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace wgtw::runtime {
// Supervisor-side decoder for the shared-runtime record contract
// "lane_<EVENT> index=<INDEX>[ <detail>]". One function, no state, so the
// supervisor binary and its focused test share one definition.
//
// Outcome per line mirrors the retired Python supervisor semantics and adds
// the lane-range check the brief requires:
//   - lines outside the contract (mux output, blank lines) are ignored;
//   - a "lane_"-prefixed line with no index token is ignored (drained);
//   - a contract-shaped record with a malformed, non-decimal, out-of-range
//     index or oversized event/line is invalid and fails the supervisor.
enum class RecordDecode { ignore,
                          valid,
                          invalid };
struct DecodedRecord {
    RecordDecode status = RecordDecode::ignore;
    std::uint32_t lane = 0;
    std::string_view event;
};
// The producer (shared_runtime emit) enforces the same budgets; consumers
// reject anything beyond them instead of buffering unbounded detail.
constexpr std::size_t record_line_budget = 4096;
constexpr std::size_t record_event_budget = 32;
inline DecodedRecord decode_supervisor_record(const std::string_view line, const std::size_t lane_count)
{
    if (line.size() > record_line_budget)
        return { RecordDecode::invalid, 0, {} };
    constexpr std::string_view tag = "lane_";
    if (line.empty() || line.substr(0, tag.size()) != tag)
        return { RecordDecode::ignore, 0, {} };
    const std::string_view rest = line.substr(tag.size());
    const auto event_end = rest.find(' ');
    const std::string_view event = event_end == rest.npos ? rest : rest.substr(0, event_end);
    if (event.empty() || event.size() > record_event_budget)
        return { RecordDecode::invalid, 0, {} };
    if (event_end == rest.npos)
        return { RecordDecode::ignore, 0, {} };
    const std::string_view index_field = rest.substr(event_end + 1);
    constexpr std::string_view index_prefix = "index=";
    if (index_field.substr(0, index_prefix.size()) != index_prefix)
        return { RecordDecode::invalid, 0, {} };
    const std::string_view digits = index_field.substr(index_prefix.size());
    const auto digits_end = digits.find_first_not_of("0123456789");
    const std::string_view index_text =
        digits_end == digits.npos ? digits : digits.substr(0, digits_end);
    // A digit run may only be followed by end-of-line or the detail separator;
    // "index=12abc" is malformed, not lane 12.
    if (index_text.empty() || index_text.size() > 9 ||
        (digits_end != digits.npos && digits[digits_end] != ' '))
        return { RecordDecode::invalid, 0, {} };
    std::uint32_t lane = 0;
    for (const char c : index_text)
        lane = lane * 10 + static_cast<std::uint32_t>(c - '0');
    if (lane >= lane_count)
        return { RecordDecode::invalid, lane, event };
    return { RecordDecode::valid, lane, event };
}
}
