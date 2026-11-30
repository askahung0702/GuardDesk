#pragma once
#include "recovery_policy.hpp"
#include <windows.h>
#include <psapi.h>
#include <algorithm>

namespace service_recovery {
using BootId=std::array<unsigned char,16>;
inline BootId boot_id(){
    // A kernel boot identifier does not change on a wall-clock adjustment.
    using Query=LONG (WINAPI*)(ULONG,PVOID,ULONG,PULONG);
    auto address=GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQuerySystemInformation");
    Query query=nullptr;static_assert(sizeof(query)==sizeof(address));std::memcpy(&query,&address,sizeof(query));
    struct BootEnvironment {GUID id;DWORD firmware;ULONGLONG flags;} value{};
    BootId id{};
    if(query && query(90,&value,sizeof(value),nullptr)>=0)std::memcpy(id.data(),&value.id,id.size());
    return id; // Unknown on an unsupported build. Do not grant a reboot exemption.
}
inline std::uint64_t awake_ms(){
    ULONGLONG ticks=0;
    if(!QueryUnbiasedInterruptTime(&ticks))throw std::runtime_error("awake_clock_unavailable");
    return ticks/10000;
}
inline bool low_memory(Schedule* sample=nullptr){
    PERFORMANCE_INFORMATION p{};p.cb=sizeof(p);
    if(!GetPerformanceInfo(&p,sizeof(p)) || !p.PageSize || !p.CommitLimit || !p.PhysicalTotal)return false;
    const auto free=p.CommitLimit-std::min(p.CommitLimit,p.CommitTotal);
    if(sample){
        sample->commit_free=free*p.PageSize;
        sample->physical_free=p.PhysicalAvailable*p.PageSize;
    }
    const auto mib=1048576u/p.PageSize;
    return (free<512*mib || (free<2048*mib && free<p.CommitLimit/20)) ||
        (p.PhysicalAvailable<256*mib && p.PhysicalAvailable<p.PhysicalTotal/20);
}
struct RecoveryEnvironment {
    BootId boot=boot_id();
    bool self_pressure=false;
    std::uint64_t awake() const{return awake_ms();}
    bool pressured() const{return !self_pressure && low_memory();}
};
inline bool memory_failure(DWORD error){
    return error==ERROR_NOT_ENOUGH_MEMORY || error==ERROR_OUTOFMEMORY ||
        error==ERROR_NO_SYSTEM_RESOURCES || error==ERROR_COMMITMENT_LIMIT || error==0xc0000017u;
}
inline DWORD remaining_delay(const Record& r,std::uint64_t wall,std::uint64_t ticks,const BootId& boot){
    const auto& plan=r.schedule;
    if((r.phase!=waiting && r.phase!=idle) || !plan.delay_ms)return 0;
    const bool same=plan.boot!=BootId{} && plan.boot==boot && ticks>=plan.armed_awake;
    const auto elapsed=same?ticks-plan.armed_awake:(wall>r.updated?wall-r.updated:0);
    return elapsed>=plan.delay_ms?0:static_cast<DWORD>(plan.delay_ms-elapsed);
}
inline const char* reason(const Record& r){
    if(r.hold==security)return "security_hold";
    if(r.hold==review)return "review_required";
    if(r.hold==exhausted)return "legacy_retry_exhausted";
    if(r.phase==waiting && r.last_error==WatchdogTimeout)return "retry_after_worker_hang";
    if(r.phase==waiting && r.schedule.pressure_ms)return "waiting_for_memory";
    if(r.phase==waiting || (r.phase==idle && r.schedule.delay_ms))return "waiting_to_retry";
    if(r.phase==active && r.schedule.stalled_lanes)return "progress_timeout_observed";
    return r.phase==active?"running":"stopped";
}
// The stop callback always denotes an actual service lifecycle request.
template<class State,class Launch,class Wait,class Clock,class Stopping,class Env>
DWORD supervise_with(State& state,Launch launch,Wait wait,Clock clock,Stopping stopping,Env& env){
    auto& r=state.record;auto& plan=r.schedule;
    auto finish=[&](DWORD error){
        if(error){r.last_error=error;if(!r.first_error)r.first_error=error;}
        if(error==225 || error==226 || error==1260)hold(r,security,error,clock());
        // A shutdown or a maintenance stop cancels the running wait. Retain
        // its reservation so the next start cannot bypass six-hour backoff.
        if(r.phase!=waiting || r.hold!=none || error)stopped(r,clock());
        state.save();return DWORD(0);
    };
    if(stopping())return finish(0);
    if(state.security_marker() || r.hold!=none)return ERROR_ACCESS_DISABLED_BY_POLICY;
    if(r.phase==idle && plan.delay_ms)r.phase=waiting; // MIS-reviewed v1 exhaustion
    const bool known=env.boot!=BootId{} && plan.boot!=BootId{};
    const bool reboot=known && plan.boot!=env.boot;
    if(r.phase==active && !reboot){
        failure(r,ERROR_PROCESS_ABORTED,clock());
        plan.boot=env.boot;plan.armed_awake=env.awake();state.save();
    }
    for(;;){
        if(stopping())return finish(0);
        if(state.security_marker() || r.hold!=none)return ERROR_ACCESS_DISABLED_BY_POLICY;
        if(r.phase==waiting){
            // The pressure allowance is debited before each wait. Host restarts
            // cannot renew the one-hour allowance for the same failed worker.
            unsigned clear_samples=0;
            while(plan.pressure_ms){
                clear_samples=env.pressured()?0:clear_samples+1;
                if(clear_samples>=2)break;
                const auto slice=std::min(plan.pressure_ms,clear_samples?30000u:60000u);
                plan.pressure_ms-=slice;plan.pressure_used_ms+=slice;state.save();
                if(wait(slice))return finish(0);
            }
            if(clear_samples>=2){
                // The same incident retains its spent budget if the retry fails
                // immediately. Sustained healthy operation refunds this allowance.
                plan.pressure_ms=0;
            }else if(!plan.delay_ms){
                failure(r,r.last_error,clock());
                plan.armed_awake=env.awake();plan.boot=env.boot;state.save();
            }
            const DWORD remaining=remaining_delay(r,clock(),env.awake(),env.boot);
            if(remaining && wait(remaining))return finish(0);
        }
        if(stopping())return finish(0);
        if(state.security_marker())return ERROR_ACCESS_DISABLED_BY_POLICY;
        const auto launch_time=clock();
        align_clock(r,launch_time);r.phase=active;r.updated=launch_time;
        plan.boot=env.boot;plan.delay_ms=plan.pressure_ms=plan.stalled_lanes=0;state.save();
        const DWORD error=launch();
        if(stopping() || !error)return finish(error);
        if(state.security_marker())return error;
        if(memory_failure(error) && plan.pressure_used_ms<3600000 && env.pressured()){
            const auto failure_time=clock();
            align_clock(r,failure_time);r.updated=failure_time;r.phase=waiting;
            r.last_error=error;if(!r.first_error)r.first_error=error;
            plan.pressure_ms=3600000-plan.pressure_used_ms;
        }else if(!failure(r,error,clock())){state.save();return error;}
        plan.armed_awake=env.awake();plan.boot=env.boot;state.save();
    }
}
template<class State,class Launch,class Wait,class Clock,class Stopping>
DWORD supervise(State& state,Launch launch,Wait wait,Clock clock,Stopping stopping){
    RecoveryEnvironment env;
    return supervise_with(state,launch,wait,clock,stopping,env);
}
}
