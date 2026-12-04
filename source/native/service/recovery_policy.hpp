#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace service_recovery {
// One bounded local record, no token, path, command or user/session data.
constexpr std::uint32_t Magic=0x31524447;
constexpr std::uint64_t Day=86400000;
enum Phase : std::uint32_t {idle=0,active=1,waiting=2,held=3};
enum Hold : std::uint32_t {none=0,security=1,exhausted=2,review=3};
struct LegacyRecord {
    std::uint32_t magic=Magic,version=1,attempts=0,phase=idle,hold=none,last_error=0,first_error=0,checksum=0;
    std::uint64_t window_start=0,updated=0;
    std::array<char,24> device{};
    std::uint64_t sequence=0;
    std::array<std::uint64_t,3> retry_at{};
};
static_assert(sizeof(LegacyRecord)==104,"Recovery record layout changed");
inline std::uint32_t checksum(LegacyRecord value){
    value.checksum=0;std::uint32_t result=2166136261u;
    const auto* bytes=reinterpret_cast<const unsigned char*>(&value);
    for(std::size_t i=0;i<sizeof(value);++i)result=(result^bytes[i])*16777619u;
    return result;
}
inline void validate(const LegacyRecord& r,const std::array<char,24>& device){
    if(r.magic!=Magic || r.version!=1 || r.device!=device || r.attempts>3 || r.phase>held || r.hold>review ||
       !r.sequence || r.checksum!=checksum(r) || !r.window_start || !r.updated ||
       r.updated<r.window_start || ((r.hold!=none)!=(r.phase==held)))
        throw std::runtime_error("recovery_record_invalid");
    for(std::size_t i=0;i<r.retry_at.size();++i){
        if(i<r.attempts){
            if(!r.retry_at[i] || r.retry_at[i]>r.updated || (i && r.retry_at[i]<r.retry_at[i-1]))
                throw std::runtime_error("recovery_retry_times_invalid");
        }else if(r.retry_at[i])throw std::runtime_error("recovery_retry_tail_invalid");
    }
}
// The v1 journal remains authoritative for holds and readable by rollback hosts.
// The optional companion journal records the schedule for the same committed sequence.
enum class WatchdogAction : std::uint8_t {none,draining,cooperative,forced,service_stop};
inline const char* action_name(WatchdogAction action){
    switch(action){
        case WatchdogAction::none:return "none";
        case WatchdogAction::draining:return "drain_requested";
        case WatchdogAction::cooperative:return "worker_exited";
        case WatchdogAction::forced:return "job_terminated";
        case WatchdogAction::service_stop:return "service_stop_took_over";
    }
    return "unknown";
}
// Private worker exit code for a confirmed loss of both progress signals.
constexpr std::uint32_t WatchdogTimeout=0xe0474401u;
struct WatchdogTiming {
    std::uint32_t startup=600000, normal=300000, pressure=600000, poll=30000;
};
struct Schedule {
    std::uint32_t stage=0, delay_ms=0, pressure_ms=0, stalled_lanes=0;
    std::uint64_t armed_awake=0;
    std::array<unsigned char,16> boot{};
    std::uint32_t clock_changes=0, last_stalled_lanes=0;
    std::uint64_t last_stall_ms=0,last_clear_ms=0;
    std::uint32_t pressure_used_ms=0;
    // The existing four reserved bytes are zero in all previous schedules.
    WatchdogAction last_watchdog=WatchdogAction::none;
    std::uint8_t replacement_started=0;
    std::uint16_t reserved=0;
    std::uint64_t sample_ms=0,commit_free=0,physical_free=0,private_bytes=0,job_peak_bytes=0;
};

struct ProgressHealth {
    std::uint64_t start=0,healthy_since=0;
    std::array<std::uint64_t,2> last{};
    bool stable=false;
    bool observe(Schedule& plan,std::uint64_t tick,int lane,bool pressure,std::uint64_t wall,const WatchdogTiming& timing={}){
        if(lane>=0)last.at(static_cast<unsigned>(lane))=tick;
        const auto limit=pressure?timing.pressure:timing.normal;
        unsigned stalled=0;
        const bool ready=last[0] && last[1];
        if(ready || tick-start>=timing.startup){
            for(unsigned i=0;i<last.size();++i)
                if(!last[i] || tick-last[i]>=limit)stalled|=1u<<i;
        }
        bool changed=stalled!=plan.stalled_lanes;
        if(changed){
            if(stalled){plan.last_stalled_lanes=stalled;plan.last_stall_ms=wall;}
            else plan.last_clear_ms=wall;
            plan.stalled_lanes=stalled;
        }
        if(!ready || stalled){healthy_since=0;stable=false;}
        else if(!healthy_since)healthy_since=tick;
        else if(tick-healthy_since>=1800000){
            if(!stable && plan.stage){plan.stage=0;changed=true;}
            stable=true;
            if(!pressure && plan.pressure_used_ms){plan.pressure_used_ms=0;changed=true;}
        }
        return changed;
    }
    bool confirmed_hang(const Schedule& plan,std::uint64_t tick,const WatchdogTiming& timing) const{
        // An older worker may never implement the protocol. Arm only after
        // this specific generation has signalled both inherited handles.
        return last[0] && last[1] && tick-start>=timing.startup && plan.stalled_lanes==3;
    }
};
struct Record : LegacyRecord { Schedule schedule{}; };
constexpr std::uint32_t legacy_fourth_delay_ms=1800000;
constexpr std::array<std::uint32_t,6> delays{30000,60000,300000,600000,7200000,21600000};
inline void align_clock(Record& r,std::uint64_t now){
    if(now>=r.updated)return;
    const auto delta=r.updated-now;
    for(auto& stamp:r.retry_at)if(stamp)stamp=stamp>delta?stamp-delta:1;
    r.window_start=r.window_start>delta?r.window_start-delta:1;
    r.updated=now;
    if(r.schedule.clock_changes<UINT32_MAX)++r.schedule.clock_changes;
}
inline void hold(Record& r,Hold reason,std::uint32_t error,std::uint64_t now){
    // Never downgrade or clear an existing hold on a later error/success.
    align_clock(r,now);
    if(r.hold==none)r.hold=reason;
    r.phase=held;r.last_error=error;if(!r.first_error)r.first_error=error;r.updated=now;
}
inline std::uint32_t failure(Record& r,std::uint32_t error,std::uint64_t now){
    if(r.hold!=none)return 0;
    align_clock(r,now);
    if(error==225 || error==226 || error==1260){hold(r,security,error,now);return 0;}
    // Access/policy/image failures require review, not repeated execution.
    if(error==2 || error==3 || error==5 || error==13 || error==193 || error==577 || error==1307 || error==1314){
        hold(r,review,error,now);return 0;}
    std::array<std::uint64_t,3> recent{};
    std::uint32_t count=0;
    for(unsigned i=0;i<r.attempts;++i)
        if(now-r.retry_at[i]<Day)recent[count++]=r.retry_at[i];
    auto& plan=r.schedule;
    if(count==3){
        // A flapping worker can pass the stability interval between each crash.
        if(plan.stage<3)plan.stage=3;
        recent[0]=recent[1];recent[1]=recent[2];count=2;
    }
    recent[count++]=now;
    r.retry_at=recent;r.attempts=count;r.window_start=recent[0];
    r.last_error=error;if(!r.first_error)r.first_error=error;r.updated=now;
    auto delay=delays.at(plan.stage);
    if(plan.stage>=3){
        // Deterministic per-device spreading without sending identifying data.
        std::uint32_t seed=0;
        for(char c:r.device)seed=seed*31u+static_cast<unsigned char>(c);
        delay+=seed%(delay/20+1);
    }
    if(plan.stage+1<delays.size())++plan.stage;
    plan.delay_ms=delay;r.phase=waiting;
    return delay;
}
inline void stopped(Record& r,std::uint64_t now){
    if(r.hold==none)r.phase=idle;
    align_clock(r,now);r.updated=now;r.schedule.delay_ms=0;r.schedule.pressure_ms=0;
}
}
