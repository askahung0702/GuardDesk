#pragma once
#ifdef GUARDDESK_OWNED_SERVICE_TEST
#include "recovery_store.hpp"
#include "recovery_runtime.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

// This entry exists in the owned probe only. It operates solely on the empty
// disposable directory supplied by the build tool, never the installed root.
inline int recovery_store_probe(const std::filesystem::path& root){
    using namespace service_recovery;
    unsigned stage=0;
    try{
        check(root.is_absolute() && std::filesystem::is_directory(root) && std::filesystem::is_empty(root));
        const std::wstring did=L"ee5138c901b7ad6898b27c94";
        const auto path=root/L"service-recovery.bin";
        // Start with a real v1 primary journal (no companion file), as installed
        // on an existing endpoint. Check both migration and old-reader bytes.
        {
            LegacyRecord old;std::memcpy(old.device.data(),"0123456789abcdef01234567",24);
            old.sequence=1;old.phase=waiting;old.attempts=1;
            old.updated=old.window_start=old.retry_at[0]=now();old.last_error=old.first_error=27;
            old.checksum=checksum(old);
            {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(&old),sizeof(old));check(out.good());}
            {Store read(root,did,true);check(read.record.schedule.delay_ms==30000 && !read.record.hold);}
            check(!std::filesystem::exists(root/L"service-recovery-schedule.bin"));
            {
                Store upgraded(root,did);upgraded.record.schedule.stage=5;upgraded.save();
                Store read(root,did,true);check(read.record.schedule.stage==5);
            }
            LegacyRecord compatible;
            {std::ifstream in(path,std::ios::binary);in.seekg(sizeof(old));
                in.read(reinterpret_cast<char*>(&compatible),sizeof(compatible));check(in.good());}
            validate(compatible,old.device);
            check(compatible.attempts==1 && compatible.phase==waiting);
            check(DeleteFileW(path.c_str()) && DeleteFileW((root/L"service-recovery-schedule.bin").c_str()));
        }
        {
            stage=7;
            const auto reserved=now();
            const BootId boot{1};
            {
                Store previous(root,did);
                for(unsigned i=0;i<4;++i)failure(previous.record,1067,reserved);
                check(previous.record.schedule.stage==4);
                previous.record.schedule.delay_ms=1817006;
                previous.record.schedule.armed_awake=50000;
                previous.record.schedule.boot=boot;
                previous.save();
            }
            {
                Store current(root,did,true);
                const auto& r=current.record;
                check(r.phase==waiting && r.attempts==3 && r.last_error==1067 && r.updated==reserved);
                check(r.schedule.stage==4 && r.schedule.delay_ms==605668 && r.schedule.armed_awake==50000);
                check(remaining_delay(r,reserved+480000,530000,boot)==125668);
                check(remaining_delay(r,reserved+610000,1000,BootId{2})==0);
            }
            {
                Store reviewed(root,did);
                reviewed.record.attempts=0;reviewed.record.retry_at={};
                reviewed.record.schedule.delay_ms=legacy_fourth_delay_ms;
                reviewed.save();
                Store read(root,did,true);
                check(read.record.schedule.delay_ms==1800000);
            }
            check(DeleteFileW(path.c_str()) && DeleteFileW((root/L"service-recovery-schedule.bin").c_str()));
        }
        {
            stage=1;
            Store state(root,did);
            // Pinning parent identity must not block unrelated legitimate
            // directory writers, while replacement/rename remains denied.
            HANDLE writer=CreateFileW(root.c_str(),FILE_ADD_FILE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
            stage=11;check(writer!=INVALID_HANDLE_VALUE);CloseHandle(writer);
            HANDLE remover=CreateFileW(root.c_str(),DELETE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
            const DWORD removal_error=GetLastError();if(remover!=INVALID_HANDLE_VALUE)CloseHandle(remover);
            stage=12;check(remover==INVALID_HANDLE_VALUE && removal_error==ERROR_SHARING_VIOLATION);
            stage=2;
            state.record.phase=active;state.save();
            check(failure(state.record,0xc0000005u,now())==30000);state.save();state.reload();
            check(state.record.attempts==1 && state.record.first_error==0xc0000005u);
            bool rejected=false;try{Store other(root,did);}catch(...){rejected=true;}check(rejected);
            check(!state.security_marker());
        }
        // Simulate a torn latest slot: the previous active state must survive,
        // and the supervisor will reserve a retry before starting another child.
        {
            HANDLE torn=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,0,nullptr);check(torn!=INVALID_HANDLE_VALUE);
            const BYTE corrupt=0;DWORD wrote=0;const bool okay=WriteFile(torn,&corrupt,1,&wrote,nullptr) && wrote==1;
            CloseHandle(torn);check(okay);
            Store state(root,did);check(state.record.phase==active && state.record.attempts==0);
            check(failure(state.record,0xc0000005u,now())==30000);state.save();
        }
        {
            stage=3;
            Store state(root,did);check(state.record.attempts==1);
            std::array<unsigned char,32> raw{};std::memcpy(raw.data(),"GDS1",4);
            const DWORD code=225;std::memcpy(raw.data()+4,&code,4);
            const std::string device="ee5138c901b7ad6898b27c94";std::memcpy(raw.data()+8,device.data(),24);
            HANDLE marker=CreateFileW((root/L"service-security-hold.bin").c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,0,nullptr);
            check(marker!=INVALID_HANDLE_VALUE);DWORD wrote=0;
            const bool okay=WriteFile(marker,raw.data(),32,&wrote,nullptr) && wrote==32;CloseHandle(marker);check(okay);
            check(state.security_marker() && state.record.hold==security && state.record.first_error==0xc0000005u);
        }
        stage=4;{Store state(root,did);check(state.record.hold==security);}
        check(DeleteFileW((root/L"service-security-hold.bin").c_str())!=FALSE);
        const auto alias=root/L"owned-link.bin";
        stage=5;
        check(CreateHardLinkW(alias.c_str(),path.c_str(),nullptr)!=FALSE);
        bool hardlink=false;try{Store state(root,did);}catch(...){hardlink=true;}check(hardlink);
        check(DeleteFileW(alias.c_str())!=FALSE);
        HANDLE file=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,0,nullptr);check(file!=INVALID_HANDLE_VALUE);
        stage=6;
        const std::array<BYTE,2*sizeof(LegacyRecord)> corrupt{};DWORD wrote=0;
        const bool okay=WriteFile(file,corrupt.data(),static_cast<DWORD>(corrupt.size()),&wrote,nullptr) && wrote==corrupt.size();
        CloseHandle(file);check(okay);
        bool rejected=false;try{Store state(root,did);}catch(...){rejected=true;}check(rejected);
        check(std::filesystem::file_size(path)==2*sizeof(LegacyRecord)); // Invalid state was preserved, not reset.
        check(DeleteFileW(path.c_str())!=FALSE);
        std::cout<<"owned_recovery_store=passed; cases=10; SYSTEM=not_tested\n";return 0;
    }catch(const std::exception& error){std::cout<<"owned_recovery_store_failed_stage="<<stage<<" winerror="<<GetLastError()<<" reason="<<error.what()<<"\n"<<std::flush;return 1;}
}
#endif
