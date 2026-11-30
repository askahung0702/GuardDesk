#pragma once
#ifdef GUARDDESK_OWNED_SERVICE_TEST
// These children, objects and the temporary state directory belong solely to
// the test. The production executable has neither the timing overrides nor
// these command-line entries.
inline int owned_watchdog_worker(const std::wstring& mode,HANDLE drain){
    wchar_t handles[64]{};
    if(!GetEnvironmentVariableW(L"GUARDDESK_WORKER_PROGRESS",handles,64))return 13;
    wchar_t* separator=nullptr;
    HANDLE main_event=reinterpret_cast<HANDLE>(_wcstoui64(handles,&separator,10));
    if(!separator || *separator!=L',')return 13;
    HANDLE sessions=reinterpret_cast<HANDLE>(_wcstoui64(separator+1,nullptr,10));
    if(mode==L"legacy"){Sleep(650);return 0;}
    if(!SetEvent(main_event) || !SetEvent(sessions))return 13;
    if(mode==L"cooperate" || mode==L"security"){
        if(WaitForSingleObject(drain,6000)!=WAIT_OBJECT_0)return 27;
        return mode==L"security"?1260:0;
    }
    if(mode==L"stuck"){Sleep(6000);return 27;}
    for(unsigned i=0;i<32;++i){
        if(mode==L"partial")SetEvent(sessions);
        if(WaitForSingleObject(drain,20)==WAIT_OBJECT_0)return 23;
    }
    return 0;
}

inline int owned_watchdog_probe(const std::filesystem::path& root){
    using namespace service_recovery;
    unsigned stage=0;
    try{
        require(root.is_absolute() && std::filesystem::is_empty(root));
        const std::wstring did=L"0123456789abcdef01234567",exe=image();
        Store state(root,did),admin(root,did,true);
        RecoveryEnvironment env;
        Handle service_stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        auto run=[&](const wchar_t* mode,bool stop_during_drain=false){
            SECURITY_ATTRIBUTES attributes{sizeof(attributes),nullptr,TRUE};
            Handle drain(CreateEventW(&attributes,TRUE,FALSE,nullptr));
            Handle main(CreateEventW(&attributes,FALSE,FALSE,nullptr)),sessions(CreateEventW(&attributes,FALSE,FALSE,nullptr));
            WorkerWatch watch{drain.value,drain.value,{main.value,sessions.value},{main.value,sessions.value},state,env};
            watch.timing={160,80,120,20};
            state.record.schedule.stalled_lanes=0;
            std::thread control;
            if(stop_during_drain){
                control=std::thread([&]{if(WaitForSingleObject(drain.value,5000)==WAIT_OBJECT_0)SetEvent(service_stop.value);});
            }
            DWORD result;
            try{
                result=child_lifetime(exe,L"\""+exe+L"\" --owned-watch-worker "+mode+L" "+
                    std::to_wstring(reinterpret_cast<ULONG_PTR>(drain.value)),service_stop.value,nullptr,1,&watch);
            }catch(...){if(control.joinable())control.join();throw;}
            if(control.joinable())control.join();
            return result;
        };
        stage=1;
        require(state.watchdog_mode()==Store::WatchdogMode::observe && run(L"quiet")==0);
        require(state.record.schedule.last_watchdog==WatchdogAction::none);
        admin.set_watchdog_mode(true);
        require(state.watchdog_mode()==Store::WatchdogMode::recover);
        require(run(L"legacy")==0 && run(L"partial")==0);
        const auto hold_path=root/L"service-security-hold.bin";
        {std::ofstream out(hold_path,std::ios::binary);out<<"unreadable hold format";}
        require(run(L"quiet")==0 && state.record.schedule.last_watchdog==WatchdogAction::none);
        require(DeleteFileW(hold_path.c_str())!=FALSE);
        stage=2;
        {
            const auto name=L"Local\\GuardDeskOwnedInstall-"+std::to_wstring(GetCurrentProcessId());
            Handle installing(CreateMutexW(nullptr,FALSE,name.c_str()));
            require(installing.value && run(L"quiet")==0);
        }
        require(state.record.schedule.last_watchdog==WatchdogAction::none);
        stage=3;
        require(run(L"cooperate")==WatchdogTimeout && state.record.schedule.last_watchdog==WatchdogAction::cooperative);
        require(run(L"security")==1260);
        stage=4;
        unsigned launches=0,waits=0;
        require(supervise(state,[&]{return ++launches==1?run(L"stuck"):run(L"partial");},
            [&](DWORD delay){++waits;require(delay>29000 && delay<=30000);return false;},
            now,[]{return false;})==0);
        require(launches==2 && waits==1 && state.record.last_error==WatchdogTimeout);
        require(state.record.schedule.last_watchdog==WatchdogAction::forced && state.record.schedule.replacement_started==1);
        admin.reload();
        require(admin.record.schedule.last_watchdog==WatchdogAction::forced && admin.record.schedule.replacement_started==1);
        stage=5;
        launches=0;
        require(supervise(state,[&]{++launches;return run(L"stuck",true);},[](DWORD){require(false);return false;},
            now,[&]{return WaitForSingleObject(service_stop.value,0)==WAIT_OBJECT_0;})==0 && launches==1);
        require(state.record.phase==idle && state.record.attempts==1);
        require(state.record.schedule.last_watchdog==WatchdogAction::service_stop && !state.record.schedule.replacement_started);
        ResetEvent(service_stop.value);
        stage=6;
        admin.set_watchdog_mode(false);admin.set_watchdog_mode(false);
        require(state.watchdog_mode()==Store::WatchdogMode::observe && run(L"quiet")==0);
        require(!state.record.schedule.replacement_started);
        const auto marker=root/L"service-watchdog-recover.bin";
        {std::ofstream out(marker,std::ios::binary);out<<"bad";}
        require(state.watchdog_mode()==Store::WatchdogMode::unavailable && run(L"quiet")==0);
        admin.set_watchdog_mode(false);
        const auto other=root/L"owned-empty.bin";
        {std::ofstream out(other,std::ios::binary);require(out.good());}
        require(CreateHardLinkW(marker.c_str(),other.c_str(),nullptr)!=FALSE);
        require(state.watchdog_mode()==Store::WatchdogMode::unavailable);
        bool refused=false;
        try{admin.set_watchdog_mode(false);}catch(const std::exception&){refused=true;}
        require(refused);
        std::cout<<"owned_watchdog=passed; only_owned_children; SCM=not_tested\n";return 0;
    }catch(const std::exception& e){
        std::cout<<"owned_watchdog_failed_stage="<<stage<<" reason="<<e.what()<<" winerror="<<GetLastError()<<"\n";return 1;
    }
}
#endif
