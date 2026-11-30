// Fixed-purpose SCM host. No arbitrary executable, shell, network or desktop API.
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <string>
#include <vector>
#include <stdexcept>
#include <iostream>
#include <thread>
#include <mutex>
#include <optional>
#include <string_view>
#include "../remote/cohort.hpp"
#include "recovery_store.hpp"
#include "recovery_runtime.hpp"
#include "recovery_service.hpp"
#include "recovery_probe.hpp"
#include "recovery_maintenance_probe.hpp"

namespace {
constexpr wchar_t ServiceName[]=L"GuardDeskRemote";
struct Handle {
    HANDLE value=nullptr;
    explicit Handle(HANDLE h=nullptr):value(h){}
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
};
void require(bool ok){if(!ok)throw std::runtime_error("service_boundary_failed");}
struct ResourceFailure { DWORD code; };
void allocation_check(bool success){
    if(success)return;
    const DWORD error=GetLastError();
    if(service_recovery::memory_failure(error))throw ResourceFailure{error};
    require(false);
}
std::wstring image(){std::vector<wchar_t> b(32768);const DWORD n=GetModuleFileNameW(nullptr,b.data(),static_cast<DWORD>(b.size()));require(n && n<b.size());return {b.data(),n};}
bool device_id(const std::wstring& value){return value.size()==24 && value.find_first_not_of(L"0123456789abcdef")==std::wstring::npos;}
void require_system(){
    HANDLE raw=nullptr;require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)!=FALSE);Handle token(raw);
    DWORD size=0;GetTokenInformation(token.value,TokenUser,nullptr,0,&size);
    require(size && size<=4096);std::vector<BYTE> data(size);
    require(GetTokenInformation(token.value,TokenUser,data.data(),size,&size)!=FALSE);
    require(IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,WinLocalSystemSid)!=FALSE);
    DWORD session=1;require(ProcessIdToSessionId(GetCurrentProcessId(),&session) && session==0);
}
// The host job owns only the coordinator. Interactive helpers cross sessions;
// Windows jobs cannot span sessions. Those helpers retain their existing
// authenticated parent/session leases and media workers own per-session jobs.
// Installer stop separately waits for every installed image to be unmapped.
bool grew_substantially(std::uint64_t value,std::uint64_t baseline){
    return value>baseline && value-baseline>256ull*1024*1024;
}
struct InstallReservation {
    HANDLE value=nullptr;
    void release(){
        if(value){ReleaseMutex(value);CloseHandle(value);value=nullptr;}
    }
    ~InstallReservation(){release();}
};
struct WorkerWatch {
    HANDLE drain=nullptr,child_drain=nullptr;
    HANDLE progress[2]{},signals[2]{};
    service_recovery::Store& store;
    service_recovery::RecoveryEnvironment& env;
    service_recovery::ProgressHealth health{};
    std::uint64_t next_sample=0,baseline_private=0;
    std::optional<std::uint64_t> baseline_job_peak{};
    bool pressure=false;
    service_recovery::WatchdogTiming timing{};
    // Python machine_instance('native-installer-machine','all-devices') uses
    // existence of this mutex as its transaction lock, not mutex ownership.
#ifdef GUARDDESK_OWNED_SERVICE_TEST
    std::wstring transaction_name=L"Local\\GuardDeskOwnedInstall-"+std::to_wstring(GetCurrentProcessId());
#else
    const wchar_t* transaction_name=L"Global\\GuardDesk-native-installer-machine-4ee05c03a79c78d691faeacb";
#endif
    std::uint64_t reconsider_after=0;
    bool reserve_recovery(InstallReservation& transaction){
        using namespace service_recovery;
        const auto tick=awake_ms();
        if(tick<reconsider_after || !health.confirmed_hang(store.record.schedule,tick,timing))return false;
        if(store.watchdog_mode()!=Store::WatchdogMode::recover || store.record.hold!=none)return false;
        // Unreadable safety evidence must defer the watchdog, not unwind the
        // lifetime owner and thereby close its kill-on-close Job prematurely.
        std::array<unsigned char,32> hold_marker{};
        try{if(store.read_marker(hold_marker))return false;}catch(const std::exception&){return false;}
        // Retain a newly-created reservation until the old worker exits. An
        // already-running update, removal or MSI owns the first reservation.
        SetLastError(ERROR_SUCCESS);
        // Normal installers use existence alone. Initial ownership allows a
        // concurrent installer to recognize this short watchdog drain and wait.
        HANDLE h=CreateMutexW(nullptr,TRUE,std::wstring_view(transaction_name).data());
        if(h && GetLastError()!=ERROR_ALREADY_EXISTS){transaction.value=h;return true;}
        if(h)CloseHandle(h);
        reconsider_after=tick+(pressure?timing.pressure:timing.normal);
        return false;
    }
    void record_action(service_recovery::WatchdogAction action){
        auto& plan=store.record.schedule;
        plan.last_watchdog=action;plan.replacement_started=0;
        store.save_observation();
    }
    void observe(HANDLE worker,HANDLE job,int lane,bool force_sample=false){
        using namespace service_recovery;
        const auto tick=awake_ms();
        bool pressure_change=false;
        if(force_sample || tick>=next_sample){
            auto& sample=store.record.schedule;
            sample.sample_ms=now();
            sample.commit_free=sample.physical_free=sample.private_bytes=sample.job_peak_bytes=0;
            const bool low=low_memory(&sample);
            pressure_change=low!=pressure;pressure=low;next_sample=tick+30000;
            if(!pressure)env.self_pressure=false;
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION usage{};
            if(QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&usage,sizeof(usage),nullptr)){
                sample.job_peak_bytes=usage.PeakJobMemoryUsed;
                if(!baseline_job_peak)baseline_job_peak=sample.job_peak_bytes;
                if(pressure && grew_substantially(sample.job_peak_bytes,*baseline_job_peak))env.self_pressure=true;
            }
            PROCESS_MEMORY_COUNTERS_EX counters{};counters.cb=sizeof(counters);
            if(GetProcessMemoryInfo(worker,reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),sizeof(counters))){
                sample.private_bytes=counters.PrivateUsage;
                if(!baseline_private)baseline_private=counters.PrivateUsage;
                // A large increase in this specific worker makes an external-only
                // resource exemption inappropriate. This is not a leak verdict.
                if(pressure && grew_substantially(counters.PrivateUsage,baseline_private))env.self_pressure=true;
            }
        }
        if(health.observe(store.record.schedule,tick,lane,pressure,now(),timing) || pressure_change)store.save_observation();
    }
};
std::vector<wchar_t> worker_environment(const WorkerWatch& watch){
    const std::wstring key=L"GUARDDESK_WORKER_PROGRESS=";
    LPWCH block=GetEnvironmentStringsW();allocation_check(block!=nullptr);
    struct Release {LPWCH p;~Release(){FreeEnvironmentStringsW(p);}} release{block};
    std::vector<std::wstring> entries;
    for(auto p=block;*p;p+=wcslen(p)+1)if(_wcsnicmp(p,key.c_str(),key.size())!=0)entries.emplace_back(p);
    entries.push_back(key+std::to_wstring(reinterpret_cast<ULONG_PTR>(watch.signals[0]))+L","+
        std::to_wstring(reinterpret_cast<ULONG_PTR>(watch.signals[1])));
    std::sort(entries.begin(),entries.end(),[](const auto& a,const auto& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    std::vector<wchar_t> result;
    for(const auto& entry:entries){result.insert(result.end(),entry.begin(),entry.end());result.push_back(0);}
    result.push_back(0);return result;
}
DWORD child_lifetime(const std::wstring& exe,std::wstring command,HANDLE stop,void (*pending)(),unsigned grace=45,WorkerWatch* watch=nullptr){
#ifdef GUARDDESK_OWNED_SERVICE_TEST
    const auto job_name=L"GuardDeskOwnedServiceJob-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64());
    Handle job(CreateJobObjectW(nullptr,job_name.c_str()));require(GetLastError()!=ERROR_ALREADY_EXISTS);
    if(command.find(L"--owned-spawner")!=std::wstring::npos)command+=L" "+job_name;
#else
    Handle job(CreateJobObjectW(nullptr,nullptr));allocation_check(job.value!=nullptr);
#endif
    require(job.value!=nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};limit.BasicLimitInformation.LimitFlags=
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    require(SetInformationJobObject(job.value,JobObjectExtendedLimitInformation,&limit,sizeof(limit))!=FALSE);
    SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);
    std::vector<BYTE> storage(bytes);auto* attributes=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    allocation_check(InitializeProcThreadAttributeList(attributes,1,0,&bytes)!=FALSE);
    struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST p;~Attributes(){DeleteProcThreadAttributeList(p);}} cleanup{attributes};
    HANDLE inherited[]{watch?watch->child_drain:stop,watch?watch->signals[0]:nullptr,watch?watch->signals[1]:nullptr};
    if(!watch)require(SetHandleInformation(stop,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)!=FALSE);
    allocation_check(UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,
        watch?sizeof(inherited):sizeof(HANDLE),nullptr,nullptr)!=FALSE);
    std::vector<wchar_t> environment;
    if(watch)environment=worker_environment(*watch);
    STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.lpAttributeList=attributes;
    PROCESS_INFORMATION process{};
    const auto slash=exe.find_last_of(L"\\");require(slash!=std::wstring::npos);
    const auto cwd=exe.substr(0,slash);
    const BOOL created=CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,
        CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT,watch?environment.data():nullptr,cwd.c_str(),&startup.StartupInfo,&process);
    const DWORD error=created?0:GetLastError();if(!watch)SetHandleInformation(stop,HANDLE_FLAG_INHERIT,0);
    if(!created)return error;
    Handle worker(process.hProcess),thread(process.hThread);
    if(!AssignProcessToJobObject(job.value,worker.value)){
        // The one suspended process was just created by us; it never ran code.
        const DWORD failure=GetLastError();TerminateProcess(worker.value,failure);WaitForSingleObject(worker.value,5000);return failure;
    }
    if(watch){
        watch->health.start=service_recovery::awake_ms();
        watch->observe(worker.value,job.value,-1,true);
        if(WaitForSingleObject(stop,0)==WAIT_OBJECT_0){
            require(TerminateJobObject(job.value,0)!=FALSE);
            require(WaitForSingleObject(worker.value,5000)==WAIT_OBJECT_0);
            return 0;
        }
    }
    require(ResumeThread(thread.value)!=static_cast<DWORD>(-1));
    if(watch){
        auto& plan=watch->store.record.schedule;
        const auto action=plan.last_watchdog;
        if((action==service_recovery::WatchdogAction::cooperative || action==service_recovery::WatchdogAction::forced) && !plan.replacement_started){
            plan.replacement_started=1;watch->store.save_observation();
        }
    }
    HANDLE waits[]{stop,worker.value,watch?watch->progress[0]:nullptr,watch?watch->progress[1]:nullptr};
    DWORD wait;
    InstallReservation transaction;
    bool watchdog_drain=false;
    for(;;){
        wait=WaitForMultipleObjects(watch?4u:2u,waits,FALSE,watch?watch->timing.poll:INFINITE);
        if(!watch || wait==WAIT_OBJECT_0 || wait==WAIT_OBJECT_0+1)break;
        require(wait==WAIT_TIMEOUT || wait==WAIT_OBJECT_0+2 || wait==WAIT_OBJECT_0+3);
        watch->observe(worker.value,job.value,wait==WAIT_TIMEOUT?-1:static_cast<int>(wait-WAIT_OBJECT_0-2));
        if(wait==WAIT_TIMEOUT && watch->reserve_recovery(transaction)){
            // Stop, actual exit and newly-arrived progress each outrank the timeout.
            wait=WaitForMultipleObjects(4,waits,FALSE,0);
            if(wait==WAIT_TIMEOUT){
                watchdog_drain=true;
                break;
            }
            transaction.release();
            if(wait==WAIT_OBJECT_0 || wait==WAIT_OBJECT_0+1)break;
            require(wait==WAIT_OBJECT_0+2 || wait==WAIT_OBJECT_0+3);
            watch->observe(worker.value,job.value,static_cast<int>(wait-WAIT_OBJECT_0-2));
        }
    }
    require(watchdog_drain || wait==WAIT_OBJECT_0 || wait==WAIT_OBJECT_0+1);
    // The job peak survives child exit and includes spikes between samples.
    if(watch && wait==WAIT_OBJECT_0+1)watch->observe(worker.value,job.value,-1,true);
    if(watchdog_drain || wait==WAIT_OBJECT_0){
        if(watch)require(SetEvent(watch->drain)!=FALSE);
        if(watchdog_drain)watch->record_action(service_recovery::WatchdogAction::draining);
        for(unsigned i=0;i<grace && WaitForSingleObject(worker.value,1000)==WAIT_TIMEOUT;++i)
            if(pending && WaitForSingleObject(stop,0)==WAIT_OBJECT_0)pending();
        if(WaitForSingleObject(worker.value,0)!=WAIT_OBJECT_0){
            const bool watchdog=watchdog_drain && WaitForSingleObject(stop,0)==WAIT_TIMEOUT;
            const DWORD code=watchdog?service_recovery::WatchdogTimeout:ERROR_TIMEOUT;
            require(TerminateJobObject(job.value,code)!=FALSE);
            require(WaitForSingleObject(worker.value,5000)==WAIT_OBJECT_0);
            if(watchdog_drain)watch->record_action(watchdog && WaitForSingleObject(stop,0)==WAIT_TIMEOUT ?
                service_recovery::WatchdogAction::forced : service_recovery::WatchdogAction::service_stop);
            return code;
        }
    }
    DWORD exit=ERROR_GEN_FAILURE;require(GetExitCodeProcess(worker.value,&exit)!=FALSE);
    if(watchdog_drain && WaitForSingleObject(stop,0)==WAIT_OBJECT_0){
        watch->record_action(service_recovery::WatchdogAction::service_stop);
    }else if(watchdog_drain){
        watch->record_action(service_recovery::WatchdogAction::cooperative);
        // Preserve explicit worker errors, particularly security-review codes.
        if(!exit)exit=service_recovery::WatchdogTimeout;
    }
    // Drain the exact coordinator job; helper shutdown is independently checked.
    require(TerminateJobObject(job.value,exit)!=FALSE);
    for(unsigned i=0;i<50;++i){
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
        require(QueryInformationJobObject(job.value,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr)!=FALSE);
        if(accounting.ActiveProcesses==0)return exit;
        Sleep(100);
    }
    return ERROR_TIMEOUT;
}
#ifndef GUARDDESK_OWNED_SERVICE_TEST
HANDLE system_stop_event(BOOL manual=TRUE){
    PSECURITY_DESCRIPTOR descriptor=nullptr;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYD:P(A;;GA;;;SY)",SDDL_REVISION_1,&descriptor,nullptr)!=FALSE);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes),descriptor,FALSE};
    HANDLE event=CreateEventW(&attributes,manual,FALSE,nullptr);const DWORD error=event?0:GetLastError();LocalFree(descriptor);
    if(!event){SetLastError(error);allocation_check(false);}
    PSID owner=nullptr;PSECURITY_DESCRIPTOR actual=nullptr;
    const auto result=GetSecurityInfo(event,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION,&owner,nullptr,nullptr,nullptr,&actual);
    const bool trusted=result==ERROR_SUCCESS && owner && IsWellKnownSid(owner,WinLocalSystemSid);
    if(actual)LocalFree(actual);
    if(!trusted){CloseHandle(event);require(false);}return event;
}
HANDLE child_event_handle(HANDLE source,DWORD rights){
    HANDLE child=nullptr;
    allocation_check(DuplicateHandle(GetCurrentProcess(),source,GetCurrentProcess(),&child,rights|READ_CONTROL,TRUE,0)!=FALSE);
    return child;
}
SERVICE_STATUS_HANDLE registration=nullptr;HANDLE stopping=nullptr;std::wstring did;std::mutex stopping_mutex;
struct PublishedStop {
    explicit PublishedStop(HANDLE event){std::lock_guard<std::mutex> lock(stopping_mutex);stopping=event;}
    ~PublishedStop(){std::lock_guard<std::mutex> lock(stopping_mutex);stopping=nullptr;}
};
DWORD checkpoint=0;
void status(DWORD state,DWORD error=0){
    SERVICE_STATUS value{};value.dwServiceType=SERVICE_WIN32_OWN_PROCESS;value.dwCurrentState=state;
    value.dwControlsAccepted=state==SERVICE_RUNNING?(SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN):0;
    value.dwWin32ExitCode=error;
    if(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING){value.dwCheckPoint=++checkpoint;value.dwWaitHint=5000;}
    SetServiceStatus(registration,&value);
}
void pending(){status(SERVICE_STOP_PENDING);}
int maintenance(const std::wstring& device,bool reset,bool security_reviewed,std::optional<bool> watchdog={}){
    try{
        if(!service_recovery::administrator()){
            std::cout<<"{\"available\":false,\"error\":\"administrator_required\",\"service_started\":false}\n";return ERROR_ELEVATION_REQUIRED;}
        const auto paths=remote::installed_cohort();const auto own=image();
        require(CompareStringOrdinal(own.c_str(),-1,(paths.root+L"\\GuardDeskService.exe").c_str(),-1,TRUE)==CSTR_EQUAL ||
            CompareStringOrdinal(own.c_str(),-1,(paths.root+L"\\_internal\\GuardDeskService.exe").c_str(),-1,TRUE)==CSTR_EQUAL);
        Handle pin(remote::pin_program_image(paths.broker));
        service_recovery::ServiceControl gate(own,device,reset);
        if(reset)gate.require_stopped();
        service_recovery::Store state(device,!reset);
        if(reset)service_recovery::reviewed_reset(state,gate,security_reviewed);
        if(watchdog)state.set_watchdog_mode(*watchdog);
        const auto mode=state.watchdog_mode();
        using Mode=service_recovery::Store::WatchdogMode;
        if(watchdog)require(mode==(*watchdog?Mode::recover:Mode::observe));
        const char* mode_name=mode==Mode::recover?"recover":mode==Mode::observe?"observe":"unavailable";
        const bool marker=state.security_marker();
        const auto& r=state.record;
        std::cout<<"{\"available\":true,\"phase\":"<<r.phase<<",\"hold\":"<<r.hold
            <<",\"attempts\":"<<r.attempts<<",\"first_error\":"<<r.first_error<<",\"last_error\":"<<r.last_error
            <<",\"retry_stage\":"<<r.schedule.stage<<",\"scheduled_delay_ms\":"<<r.schedule.delay_ms
            <<",\"resource_wait_budget_ms\":"<<r.schedule.pressure_ms<<",\"stalled_lanes\":"<<r.schedule.stalled_lanes
            <<",\"last_stalled_lanes\":"<<r.schedule.last_stalled_lanes<<",\"last_stall_ms\":"<<r.schedule.last_stall_ms
            <<",\"last_clear_ms\":"<<r.schedule.last_clear_ms<<",\"remaining_retry_ms\":"<<service_recovery::remaining_delay(r,service_recovery::now(),service_recovery::awake_ms(),service_recovery::boot_id())
            <<",\"watchdog_mode\":\""<<mode_name<<"\",\"last_watchdog_action\":\""<<service_recovery::action_name(r.schedule.last_watchdog)
            <<"\",\"worker_started_after_watchdog\":"<<(r.schedule.replacement_started?"true":"false")<<",\"sample_ms\":"<<r.schedule.sample_ms
            <<",\"commit_available_bytes\":"<<r.schedule.commit_free<<",\"physical_available_bytes\":"<<r.schedule.physical_free
            <<",\"coordinator_private_bytes\":"<<r.schedule.private_bytes<<",\"job_peak_bytes\":"<<r.schedule.job_peak_bytes
            <<",\"reason\":\""<<service_recovery::reason(r)<<"\""
            <<",\"clock_adjustments\":"<<r.schedule.clock_changes<<",\"updated_ms\":"<<r.updated<<",\"security_marker\":"<<(marker?"true":"false")
            <<",\"service_disabled\":"<<(gate.start_type()==SERVICE_DISABLED?"true":"false")
            <<",\"reset_completed\":"<<(reset?"true":"false")<<",\"service_started\":false}\n";
        return 0;
    }catch(const std::exception& error){
        const std::string reason=error.what();
        const auto fixed=(reason=="security_review_required" || reason=="service_must_be_stopped" || reason=="review_archive_limit" || reason=="clock_review_required")?reason:"unavailable_or_untrusted";
        std::cout<<"{\"available\":false,\"error\":\""<<fixed<<"\",\"service_started\":false}\n";return ERROR_GEN_FAILURE;
    }
}
DWORD WINAPI control(DWORD code,DWORD,void*,void*){
    if(code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN){
        std::lock_guard<std::mutex> lock(stopping_mutex);if(stopping)SetEvent(stopping);return NO_ERROR;}
    return code==SERVICE_CONTROL_INTERROGATE?NO_ERROR:ERROR_CALL_NOT_IMPLEMENTED;
}
void WINAPI service_main(DWORD,wchar_t**){
    registration=RegisterServiceCtrlHandlerExW(ServiceName,control,nullptr);if(!registration)return;
    status(SERVICE_START_PENDING);DWORD error=ERROR_GEN_FAILURE;
    try{
        require_system();const auto paths=remote::installed_cohort();
        const auto own=image();
        require(CompareStringOrdinal(own.c_str(),-1,(paths.root+L"\\GuardDeskService.exe").c_str(),-1,TRUE)==CSTR_EQUAL ||
            CompareStringOrdinal(own.c_str(),-1,(paths.root+L"\\_internal\\GuardDeskService.exe").c_str(),-1,TRUE)==CSTR_EQUAL);
        service_recovery::ServiceControl gate(own,did);
        try{
            Handle pin(remote::pin_program_image(paths.broker));
            Handle stop(system_stop_event());PublishedStop published(stop.value);
            service_recovery::RecoveryEnvironment environment;
            service_recovery::Store recovery(did);
            status(SERVICE_RUNNING);
            error=service_recovery::supervise_with(recovery,
                [&]() -> DWORD {try{
                    Handle drain(system_stop_event()),main_event(system_stop_event(FALSE)),sessions(system_stop_event(FALSE));
                    Handle child_stop(child_event_handle(drain.value,SYNCHRONIZE));
                    Handle main_signal(child_event_handle(main_event.value,EVENT_MODIFY_STATE));
                    Handle session_signal(child_event_handle(sessions.value,EVENT_MODIFY_STATE));
                    WorkerWatch watch{drain.value,child_stop.value,{main_event.value,sessions.value},
                        {main_signal.value,session_signal.value},recovery,environment};
                    const auto command=L"\""+paths.broker+L"\" remote-service-worker --device-id "+did+
                        L" --stop-handle "+std::to_wstring(reinterpret_cast<ULONG_PTR>(child_stop.value));
                    environment.self_pressure=false;
                    return child_lifetime(paths.broker,command,stop.value,pending,45,&watch);
                }catch(const ResourceFailure& failure){return failure.code;}
                 catch(const std::bad_alloc&){return ERROR_NOT_ENOUGH_MEMORY;}},
                [&](DWORD delay){const DWORD result=WaitForSingleObject(stop.value,delay);
                    require(result==WAIT_OBJECT_0 || result==WAIT_TIMEOUT);return result==WAIT_OBJECT_0;},
                service_recovery::now,[&]{return WaitForSingleObject(stop.value,0)==WAIT_OBJECT_0;},environment);
            // Check the marker even when SCM stop won the worker-exit race.
            if(recovery.security_marker() || recovery.record.hold!=service_recovery::none)gate.disable();
        }catch(const ResourceFailure& failure){error=failure.code;}
         catch(const std::bad_alloc&){error=ERROR_NOT_ENOUGH_MEMORY;}
         catch(...){gate.disable();throw;}
    }catch(const std::bad_alloc&){error=ERROR_NOT_ENOUGH_MEMORY;}
     catch(...){error=ERROR_GEN_FAILURE;}
    status(SERVICE_STOPPED,error);
}
#endif
}

#include "watchdog_probe.hpp"
int wmain(int argc,wchar_t** argv){
#ifdef GUARDDESK_OWNED_SERVICE_TEST
    // Compiled into the separate test target only; absent from product EXE.
    if(argc==4 && std::wstring(argv[1])==L"--owned-watch-worker")
        return owned_watchdog_worker(argv[2],reinterpret_cast<HANDLE>(_wcstoui64(argv[3],nullptr,10)));
    if(argc==3 && std::wstring(argv[1])==L"--owned-watchdog")return owned_watchdog_probe(argv[2]);
    if(argc==2 && std::wstring(argv[1])==L"--owned-progress-worker"){
        wchar_t handles[64]{};
        if(!GetEnvironmentVariableW(L"GUARDDESK_WORKER_PROGRESS",handles,64))return 13;
        wchar_t* separator=nullptr;
        const auto main_signal=_wcstoui64(handles,&separator,10);
        if(!separator || *separator!=L',')return 13;
        const auto session_signal=_wcstoui64(separator+1,nullptr,10);
        if(!SetEvent(reinterpret_cast<HANDLE>(main_signal)) || !SetEvent(reinterpret_cast<HANDLE>(session_signal)))return 13;
        std::vector<BYTE> payload(2*1024*1024,1);
        Sleep(150);return payload.front()==1?0:13;
    }
    if(argc==3 && std::wstring(argv[1])==L"--owned-progress"){
        try{
            require(std::filesystem::is_empty(argv[2]));
            service_recovery::Store state(std::filesystem::path(argv[2]),L"0123456789abcdef01234567",false);
            service_recovery::RecoveryEnvironment env;
            Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr)),drain(CreateEventW(nullptr,TRUE,FALSE,nullptr));
            Handle main_event(CreateEventW(nullptr,FALSE,FALSE,nullptr)),sessions(CreateEventW(nullptr,FALSE,FALSE,nullptr));
            auto duplicate=[](HANDLE h,DWORD access){HANDLE child=nullptr;
                require(DuplicateHandle(GetCurrentProcess(),h,GetCurrentProcess(),&child,access|READ_CONTROL,TRUE,0)!=FALSE);return child;};
            Handle child_stop(duplicate(drain.value,SYNCHRONIZE)),a(duplicate(main_event.value,EVENT_MODIFY_STATE)),b(duplicate(sessions.value,EVENT_MODIFY_STATE));
            WorkerWatch watch{drain.value,child_stop.value,{main_event.value,sessions.value},{a.value,b.value},state,env};
            const auto exe=image();
            require(child_lifetime(exe,L"\""+exe+L"\" --owned-progress-worker",stop.value,nullptr,2,&watch)==0);
            require(watch.health.last[0] && watch.health.last[1] && !state.record.schedule.stalled_lanes);
            require(watch.baseline_job_peak && state.record.schedule.job_peak_bytes>*watch.baseline_job_peak);
            require(grew_substantially(258ull<<20,1ull<<20) && !grew_substantially(257ull<<20,1ull<<20));
            env.self_pressure=true;require(!env.pressured());
            require(WaitForSingleObject(stop.value,0)==WAIT_TIMEOUT && WaitForSingleObject(drain.value,0)==WAIT_TIMEOUT);
            std::cout<<"owned_progress_events=passed; SCM=not_tested; SYSTEM=not_tested\n";return 0;
        }catch(...){return 1;}
    }
    if(argc==2 && std::wstring(argv[1])==L"--owned-zero")return 0;
    if(argc==2 && std::wstring(argv[1])==L"--owned-recovery-process"){
        try{
            using namespace service_recovery;
            struct State {Record record;void save(){record.checksum=checksum(record);}bool security_marker(){return false;}} state;
            state.record.window_start=state.record.updated=now();unsigned launches=0;std::vector<DWORD> waits;
            Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));require(stop.value!=nullptr);const auto exe=image();
            const auto result=supervise(state,[&]{++launches;return child_lifetime(exe,L"\""+exe+(launches<3?L"\" --owned-failure":L"\" --owned-zero"),stop.value,nullptr);},
                [&](DWORD delay){waits.push_back(delay);return WaitForSingleObject(stop.value,1)==WAIT_OBJECT_0;},
                now,[&]{return WaitForSingleObject(stop.value,0)==WAIT_OBJECT_0;});
            require(result==0 && launches==3 && waits.size()==2 && waits[0]>29000 && waits[0]<=30000 && waits[1]>59000 && waits[1]<=60000);
            State canceled;canceled.record.window_start=canceled.record.updated=now();unsigned canceled_launches=0;
            Handle entered(CreateEventW(nullptr,TRUE,FALSE,nullptr));require(entered.value!=nullptr);
            bool wait_observed=false;unsigned canceled_waits=0;
            std::thread signaler([&]{wait_observed=WaitForSingleObject(entered.value,3000)==WAIT_OBJECT_0;SetEvent(stop.value);});const auto start=GetTickCount64();
            const auto cancellation=supervise(canceled,[&]{++canceled_launches;return child_lifetime(exe,L"\""+exe+L"\" --owned-failure",stop.value,nullptr);},
                [&](DWORD delay){++canceled_waits;SetEvent(entered.value);return WaitForSingleObject(stop.value,delay)==WAIT_OBJECT_0;},now,
                [&]{return WaitForSingleObject(stop.value,0)==WAIT_OBJECT_0;});
            signaler.join();require(cancellation==0 && wait_observed && canceled_launches==1 && canceled_waits==1 && GetTickCount64()-start<3000);
            std::cout<<"owned_recovery_process=passed; cases=2; retry_waits_scaled_only_in_owned_probe; SCM=not_tested\n";return 0;
        }catch(...){return 1;}
    }
    if(argc==3 && std::wstring(argv[1])==L"--owned-recovery-store")return recovery_store_probe(argv[2]);
    if(argc==3 && std::wstring(argv[1])==L"--owned-recovery-maintenance")return recovery_maintenance_probe(argv[2]);
    if(argc==2 && std::wstring(argv[1])==L"--owned-recover"){
        try{
            using namespace service_recovery;
            struct State {
                Record record;unsigned writes=0;bool blocked=false;
                void save(){++writes;record.checksum=checksum(record);}
                bool security_marker(){return blocked;}
            } state;
            std::uint64_t tick=1000;state.record.window_start=state.record.updated=tick;
            unsigned launches=0;std::vector<DWORD> waits;bool stopping=false;
            struct Environment {
                BootId boot{1};std::uint64_t ticks=1000;bool low=false;
                std::uint64_t awake()const{return ticks;}
                bool pressured()const{return low;}
            } env;
            const auto result=supervise_with(state,[&]()->DWORD{return ++launches<=8?0xc0000005u:0;},
                [&](DWORD delay){waits.push_back(delay);env.ticks+=delay;tick+=delay;return false;},
                [&]{return tick;},[&]{return stopping;},env);
            require(result==0 && launches==9 && waits==std::vector<DWORD>{30000,60000,300000,1800000,7200000,21600000,21600000,21600000});
            require(state.record.hold==none && state.record.first_error==0xc0000005u);
            State cancel;cancel.record.window_start=cancel.record.updated=tick;unsigned canceled_launches=0;
            require(supervise(cancel,[&]()->DWORD{++canceled_launches;return 27;},[&](DWORD){stopping=true;return true;},[&]{return tick;},[&]{return stopping;})==0);
            require(canceled_launches==1 && cancel.record.phase==waiting && cancel.record.attempts==1 && cancel.record.schedule.delay_ms==30000);
            State stopped_av;stopped_av.record.window_start=stopped_av.record.updated=tick;bool av_stop=false;
            require(supervise(stopped_av,[&]()->DWORD{av_stop=true;return 1260;},[](DWORD){return false;},[&]{return tick;},[&]{return av_stop;})==0);
            require(stopped_av.record.hold==security && stopped_av.record.last_error==1260);
            State healthy;healthy.record.window_start=healthy.record.updated=tick;unsigned recovered=0;
            require(supervise(healthy,[&]()->DWORD{return ++recovered==1?27u:0u;},[](DWORD){return false;},[&]{return tick;},[]{return false;})==0 && recovered==2 && healthy.record.phase==idle);
            State blocked;blocked.record.window_start=blocked.record.updated=tick;unsigned rejected=0;
            require(supervise(blocked,[&]()->DWORD{++rejected;return 225;},[](DWORD){return false;},[&]{return tick;},[]{return false;})==225);
            require(rejected==1 && blocked.record.hold==security && blocked.record.attempts==0);
            State policy;policy.record.window_start=policy.record.updated=tick;
            require(failure(policy.record,577,tick)==0 && policy.record.hold==review && policy.record.attempts==0);
            State zero;zero.record.window_start=zero.record.updated=tick;unsigned completed=0;
            unsigned zero_waits=0;
            require(supervise(zero,[&]()->DWORD{++completed;return 0;},[&](DWORD){++zero_waits;return false;},[&]{return tick;},[]{return false;})==0 && completed==1 && zero_waits==0);
            State past;past.record.window_start=past.record.updated=tick;unsigned clock_launches=0;
            require(supervise(past,[&]()->DWORD{++clock_launches;return 0;},[](DWORD){return false;},[&]{return tick-1;},[]{return false;})==0 && clock_launches==1 && !past.record.hold && past.record.schedule.clock_changes==1);
            State prior;prior.record.window_start=prior.record.updated=tick;prior.record.phase=active;
            unsigned prior_launches=0;std::vector<DWORD> prior_waits;
            require(supervise_with(prior,[&]()->DWORD{++prior_launches;return 0;},[&](DWORD d){prior_waits.push_back(d);return false;},[&]{return tick;},[]{return false;},env)==0 && prior_launches==1 && prior_waits==std::vector<DWORD>{30000});
            prior.record.schedule.boot={2};prior.record.phase=active;prior_waits.clear();
            require(supervise_with(prior,[]{return 0u;},[&](DWORD d){prior_waits.push_back(d);return false;},[&]{return tick;},[]{return false;},env)==0 && prior_waits.empty() && prior.record.attempts==1);
            prior.record.phase=waiting;prior.record.schedule.delay_ms=60000;prior.record.schedule.armed_awake=env.ticks-12000;
            require(supervise_with(prior,[]{return 0u;},[&](DWORD d){prior_waits.push_back(d);return false;},[&]{return tick;},[]{return false;},env)==0 && prior_waits==std::vector<DWORD>{48000} && prior.record.attempts==1);
            Schedule observation;observation.stage=5;ProgressHealth monitor;monitor.start=100;
            require(!monitor.observe(observation,500000,0,false,tick));
            require(monitor.observe(observation,600100,-1,false,tick) && observation.stalled_lanes==2);
            require(monitor.observe(observation,600110,1,false,tick) && !observation.stalled_lanes);
            require(!monitor.observe(observation,850000,-1,true,tick));
            require(monitor.observe(observation,850000,-1,false,tick) && observation.stalled_lanes==1);
            for(unsigned second=0;second<=1800;second+=30){
                monitor.observe(observation,900000+second*1000,0,false,tick);
                monitor.observe(observation,900000+second*1000,1,false,tick);
            }
            require(monitor.stable && observation.stage==0 && observation.last_stall_ms && observation.last_clear_ms);
            State pressure;pressure.record.window_start=pressure.record.updated=tick;
            unsigned memory_launches=0;std::vector<DWORD> pressure_waits;env.low=true;
            require(supervise_with(pressure,[&]()->DWORD{return ++memory_launches<=2?ERROR_OUTOFMEMORY:0;},
                [&](DWORD delay){pressure_waits.push_back(delay);tick+=delay;env.ticks+=delay;return false;},
                [&]{return tick;},[]{return false;},env)==0 && pressure_waits.size()==62 && pressure_waits[60]==30000 && pressure_waits.back()==60000 && pressure.record.attempts==2);
            require(std::count(pressure_waits.begin(),pressure_waits.end(),60000u)==61);
            State relieved;relieved.record.window_start=relieved.record.updated=tick;memory_launches=0;pressure_waits.clear();
            require(supervise_with(relieved,[&]()->DWORD{return ++memory_launches==1?ERROR_OUTOFMEMORY:0;},
                [&](DWORD d){pressure_waits.push_back(d);env.low=false;tick+=d;env.ticks+=d;return false;},
                [&]{return tick;},[]{return false;},env)==0 && pressure_waits==std::vector<DWORD>{60000,30000} && !relieved.record.attempts);
            State flapping;flapping.record.window_start=flapping.record.updated=tick;
            for(unsigned i=0;i<3;++i){flapping.record.schedule.stage=0;require(failure(flapping.record,27,tick)==30000);tick+=1860000;}
            flapping.record.schedule.stage=0;require(failure(flapping.record,27,tick)==1800000);
            std::cout<<"owned_recovery_policy=passed; SCM=not_tested; SYSTEM=not_tested\n";return 0;
        }catch(...){return 1;}
    }
    if(argc==3 && std::wstring(argv[1])==L"--owned-child"){
        HANDLE stop=reinterpret_cast<HANDLE>(_wcstoui64(argv[2],nullptr,10));
        return WaitForSingleObject(stop,5000)==WAIT_OBJECT_0?0:13;
    }
    if(argc==2 && std::wstring(argv[1])==L"--owned-failure")return 27;
    if(argc==2 && std::wstring(argv[1])==L"--owned-stuck"){Sleep(60000);return 14;}
    if(argc==3 && std::wstring(argv[1])==L"--owned-detached"){
        Handle job(OpenJobObjectW(JOB_OBJECT_QUERY,FALSE,argv[2]));
        BOOL member=TRUE;return job.value && IsProcessInJob(GetCurrentProcess(),job.value,&member) && !member?0:19;
    }
    if(argc==3 && std::wstring(argv[1])==L"--owned-spawner"){
        Handle job(OpenJobObjectW(JOB_OBJECT_QUERY,FALSE,argv[2]));
        BOOL member=FALSE;if(!job.value || !IsProcessInJob(GetCurrentProcess(),job.value,&member) || !member)return 20;
        auto exe=image();auto command=L"\""+exe+L"\" --owned-detached "+argv[2];
        STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION p{};
        if(!CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&startup,&p))return 21;
        Handle process(p.hProcess),thread(p.hThread);
        if(WaitForSingleObject(process.value,5000)!=WAIT_OBJECT_0){TerminateProcess(process.value,22);WaitForSingleObject(process.value,5000);return 22;}
        DWORD result=23;GetExitCodeProcess(process.value,&result);return static_cast<int>(result);
    }
    if(argc!=1)return 2;
    try{
        require(device_id(L"ee5138c901b7ad6898b27c94"));require(!device_id(L"../bad"));
        Handle stop(CreateEventW(nullptr,TRUE,TRUE,nullptr));require(stop.value!=nullptr);
        const auto exe=image();const auto cmd=L"\""+exe+L"\" --owned-child "+std::to_wstring(reinterpret_cast<ULONG_PTR>(stop.value));
        require(child_lifetime(exe,cmd,stop.value,nullptr)==0);
        Handle idle(CreateEventW(nullptr,TRUE,FALSE,nullptr));require(idle.value!=nullptr);
        require(child_lifetime(exe,L"\""+exe+L"\" --owned-failure",idle.value,nullptr)==27);
        require(child_lifetime(exe,L"\""+exe+L"\" --owned-spawner",idle.value,nullptr)==0);
        require(child_lifetime(exe,L"\""+exe+L"\" --owned-stuck",stop.value,nullptr,1)==ERROR_TIMEOUT);
        std::cout<<"owned_service_lifetime=passed; SCM=not_tested; SYSTEM=not_tested\n";return 0;
    }catch(...){return 1;}
#else
    if(argc==2 && std::wstring(argv[1])==L"--recovery-help"){
        std::cout<<"{\"status\":\"--recovery-status --device-id DID\",\"reset\":\"--recovery-reset --device-id DID --review fault|security\",\"watchdog\":\"--watchdog-mode --device-id DID --mode observe|recover\",\"admin_required\":true,\"stopped_required_for_reset\":true,\"automatic_start\":false}\n";return 0;
    }
    if(argc==6 && std::wstring(argv[1])==L"--watchdog-mode" && std::wstring(argv[2])==L"--device-id" && device_id(argv[3]) &&
       std::wstring(argv[4])==L"--mode" && (std::wstring(argv[5])==L"observe" || std::wstring(argv[5])==L"recover"))
        return maintenance(argv[3],false,false,std::wstring(argv[5])==L"recover");
    if(argc==4 && std::wstring(argv[1])==L"--recovery-status" && std::wstring(argv[2])==L"--device-id" && device_id(argv[3]))
        return maintenance(argv[3],false,false);
    if(argc==6 && std::wstring(argv[1])==L"--recovery-reset" && std::wstring(argv[2])==L"--device-id" && device_id(argv[3]) &&
       std::wstring(argv[4])==L"--review" && (std::wstring(argv[5])==L"fault" || std::wstring(argv[5])==L"security"))
        return maintenance(argv[3],true,std::wstring(argv[5])==L"security");
    if(argc==2 && std::wstring(argv[1])==L"--component-info"){
        std::cout<<"{\"build_role\":\"remote-service-host\",\"protocol\":1,\"internal_trial\":true,\"worker_recovery\":1,\"recovery_maintenance\":1,\"rollback_guard\":\"service-disabled-v1\"}\n";return 0;
    }
    if(argc!=3 || std::wstring(argv[1])!=L"--device-id" || !device_id(argv[2]))return ERROR_INVALID_PARAMETER;
    did=argv[2];SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(ServiceName),service_main},{nullptr,nullptr}};
    return StartServiceCtrlDispatcherW(table)?0:static_cast<int>(GetLastError());
#endif
}
