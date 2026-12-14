// Focused negative coverage for the supervisor record decoder: contract
// records, drained non-records, malformed indices and budget violations.
#include "relay_first_records.hpp"

#include <iostream>
#include <string>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "relay_first_records_test: " << message << '\n';
        std::exit(1);
    }
}

using wgtw::runtime::RecordDecode;
using wgtw::runtime::decode_supervisor_record;

std::string oversized(std::size_t size)
{
    return "lane_media_ready index=0 " + std::string(size, 'x');
}
}

int main()
{
    const auto ready = decode_supervisor_record("lane_media_ready index=0", 1);
    require(ready.status == RecordDecode::valid && ready.lane == 0 &&
                ready.event == "media_ready",
            "exact contract record must decode");
    const auto detailed = decode_supervisor_record("lane_status index=1 state=running counter=1", 2);
    require(detailed.status == RecordDecode::valid && detailed.lane == 1 &&
                detailed.event == "status",
            "detail suffix must not disturb lane or event");
    const auto padded = decode_supervisor_record("lane_listening index=59 ", 60);
    require(padded.status == RecordDecode::valid && padded.lane == 59, "trailing separator is detail");
    const auto leading_zero = decode_supervisor_record("lane_failed index=01", 2);
    require(leading_zero.status == RecordDecode::valid && leading_zero.lane == 1,
            "leading zeros decode numerically");

    for (const auto* line : {"", "ready", "{\"active\":[]}", "runtime failure", "lane_only_event"}) {
        const auto ignored = decode_supervisor_record(line, 1);
        require(ignored.status == RecordDecode::ignore,
                "non-contract lines must be drained, not fatal");
    }

    const auto no_index = decode_supervisor_record("lane_", 1);
    require(no_index.status == RecordDecode::invalid, "empty event is invalid");
    const auto long_event = decode_supervisor_record("lane_" + std::string(33, 'e') + " index=0", 1);
    require(long_event.status == RecordDecode::invalid, "oversized event is invalid");
    const auto max_event =
        decode_supervisor_record("lane_" + std::string(32, 'e') + " index=0", 1);
    require(max_event.status == RecordDecode::valid, "budget-sized event is accepted");

    for (const auto* line : {"lane_media_ready index=abc", "lane_media_ready index=",
            "lane_media_ready index=-1", "lane_media_ready index=12abc",
            "lane_media_ready index=1000000000", "lane_media_ready port=0"}) {
        const auto invalid = decode_supervisor_record(line, 1);
        require(invalid.status == RecordDecode::invalid, "malformed index must fail decoding");
    }
    // Everything after the index token is detail, even if it resembles another
    // index field.
    const auto detail_index = decode_supervisor_record("lane_status index=0 extra=index=99", 1);
    require(detail_index.status == RecordDecode::valid && detail_index.lane == 0,
            "second index-looking token is detail");
    const auto out_of_range = decode_supervisor_record("lane_media_ready index=1", 1);
    require(out_of_range.status == RecordDecode::invalid, "out-of-range lane index must fail");
    const auto upper_bound = decode_supervisor_record("lane_listening index=60", 60);
    require(upper_bound.status == RecordDecode::invalid, "60-lane supervisor rejects index 60");

    const auto overlong = decode_supervisor_record(oversized(4096), 1);
    require(overlong.status == RecordDecode::invalid, "over-budget line must fail");
    const auto at_budget = decode_supervisor_record(oversized(4096 - 26), 1);
    require(at_budget.status == RecordDecode::valid, "line at the producer budget is accepted");

    std::cout << "ok: record contract, drained non-records, malformed and out-of-range indices, budgets\n";
    return 0;
}
