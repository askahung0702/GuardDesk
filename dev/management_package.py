"""Package an exact passing build; no installation, network or baseline promotion."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,shutil,subprocess,zipfile
from worktree import digest,contained

def write(path,body):
    with Path(path).open('x',encoding='utf-8') as stream:json.dump(body,stream,ensure_ascii=False,indent=2);stream.write('\n')

def verify_zip(path,expected):
    with zipfile.ZipFile(path) as archive:
        names=archive.namelist()
        if len(names)!=len(set(n.casefold() for n in names)):raise ValueError('Duplicate ZIP entry')
        for name in names:
            p=PurePosixPath(name)
            if p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name:raise ValueError('Unsafe ZIP entry')
        if set(names)!=set(expected)|{'SHA256SUMS.txt'}:raise ValueError('ZIP inventory differs')
        for name,wanted in expected.items():
            with archive.open(name) as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
            if actual!=wanted:raise ValueError('ZIP content changed: '+name)
        wanted=''.join(h+'  '+n+'\n' for n,h in sorted(expected.items())).encode('utf-8')
        if archive.read('SHA256SUMS.txt')!=wanted or archive.testzip():raise ValueError('ZIP checksum list or CRC differs')

def package(root,stage,run,receipt,version,revision,env,signer=None):
    root=Path(root).resolve();run=contained(root,run);receipt=contained(root,receipt)
    baseline=json.loads((root/'CURRENT-BASELINE.json').read_text(encoding='utf-8'))
    contract=json.loads((root/'DEVELOPMENT-BASELINE.json').read_text(encoding='utf-8'))
    if contract['accepted_version']!=baseline['version'] or contract['accepted_revision']!=baseline['revision']:
        raise ValueError('Development baseline contract differs; reconcile before packaging')
    accepted_baseline=baseline['version']+'/'+baseline['revision']
    build=json.loads(receipt.read_text(encoding='utf-8'));product=receipt.parent/'product/GuardDesk'
    if not build.get('passed') or not build.get('source_stable') or build.get('version')!=version:
        raise ValueError('Exact stable passing build required')
    if not build.get('files'):raise ValueError('Empty build inventory')
    if build.get('signatures',{}).get('publisher_sha256') != (signer.publisher if signer else None):
        raise ValueError('Build and packaging publisher differ')
    if signer and not {'GuardDesk.exe','GuardDeskAgent.exe','_internal/GuardDeskMIS.exe','_internal/GuardDeskService.exe'} <= build['files'].keys():
        raise ValueError('Missing required signed product roles')
    for name,row in build['files'].items():
        path=contained(product,product/name)
        if digest(path)!=row['sha256']:raise ValueError('Product hash changed: '+name)
        if signer and ((path.name.lower().startswith('guarddesk') and path.suffix.lower() in ('.exe','.dll'))
                       or (name.startswith('_internal/guarddesk/windows/') and path.suffix.lower()=='.ps1')):
            signer.verify(path)
    manifest=run/'center-files.txt'
    manifest.write_text(''.join(row['sha256']+' '+name+'\n' for name,row in sorted(build['files'].items())),encoding='utf-8')
    lock=json.loads((root/'dependencies/management-package.lock.json').read_text())
    compiler=Path(lock['compiler']);helper=run/'GuardDeskCenterPrepare.exe';source=stage/'tools/center_source_prepare.cs'
    if digest(compiler)!=lock['compiler_sha256']:raise ValueError('Reviewed compiler hash differs')
    with (run/'helper-build.log').open('x',encoding='utf-8') as log:
        subprocess.run([str(compiler),'/nologo','/target:exe','/platform:x64','/optimize+',
            '/out:'+str(helper),'/resource:'+str(manifest)+',center-files',str(source)],
            stdout=log,stderr=subprocess.STDOUT,check=True,timeout=90,env=env)
    helper_signature=None
    if signer:
        helper_signature=signer.sign_build_file(helper,digest(helper))
    # Import only the reviewed version-independent launcher, never a historical main.
    import importlib.util
    spec=importlib.util.spec_from_file_location('management_cmd_template',stage/'tools/package_management_094_002.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    info={'format':1,'version':version,'packaging_revision':revision,'cohort':build['cohort'],
        'internal_trial':True,'signed':bool(signer),'deployable':False,'accepted_baseline':accepted_baseline,
        'paired_Agent_and_MIS_required':True,'automatic_installation_performed':False,
        'local_center_started':False,'source_build_receipt_sha256':digest(receipt),
        'preparation_source_sha256':digest(source),'preparation_helper_sha256':digest(helper)}
    signing_text='未簽章，只供內部試用。'
    if signer:
        info.update(publisher_sha256=signer.publisher,timestamped=False)
        signing_text='自有程式使用內部測試憑證簽署，未加時間戳，限指定測試環境驗收。'
    readme=f'''GuardDesk {version} / {revision} 完整管理中心內部試用包

包含中心、標準全機Agent產包內容、MIS及匹配原生元件，不需拼湊修復包。
完整解壓至專用程式資料夾後，執行 Setup-Management.cmd。
全新Server依中文精靈設定資料目錄、Server位址及管理帳號；不帶真實憑證或帳密。
既有中心升級須停止原中心、依維護流程保留資料及設定，完整更新程式目錄，
沿用原資料目錄的 Start-Management.cmd。不要重新初始化資料或端點身分。
Server更新後，從該中心下載配套Agent及MIS；Server本身不會更新已安裝的端點。
原生遠端、服務、授權與cohort必須整套匹配，不能單換DLL。

Agent 故障恢復：一般工作程序異常採分階段重試，安全封鎖由 MIS 審查。
卡死偵測預設只觀察。試行端點可在下方同一工具使用 --watchdog-mode --device-id <24碼裝置ID> --mode recover。
切回只觀察使用 --mode observe。正常維護停止優先。中心以實收的一般心跳確認恢復連線。
MIS在端點的管理員命令提示字元使用已安裝的服務工具（不要用解壓目錄副本）：
  "C:\\Program Files\\GuardDeskPilot\\USBControl\\_internal\\GuardDeskService.exe" --recovery-status --device-id <24碼裝置ID>
先保存狀態、worker-fault.log與worker-exit.json（若存在），確認故障／公司防護狀態。
服務須已停止；一般故障經檢查後使用：
  "C:\\Program Files\\GuardDeskPilot\\USBControl\\_internal\\GuardDeskService.exe" --recovery-reset --device-id <24碼裝置ID> --review fault
安全hold會拒絕fault；僅在MIS／資安確認防護問題已處理後，改用 --review security。
這是具名管理員的審查聲明，不會放行Defender、還原隔離或更改公司防護。
工具先存受保護的service-recovery-review-*.bin（最多16份，保留原因／時間及原marker），
再清除本次hold及重試預留並設回Auto；不刪身分、設定或未送資料，也不自動啟動。
輸出reset_completed=true後，由MIS執行 sc start GuardDeskRemote，持續核對一般／原生心跳。
若要求提升權限、資料損毀／不受信任、時鐘回退、review檔達上限或操作失敗，
保留現況交MIS處理；不要刪狀態檔清鎖。回復111必須先完成相同受控審查，
再按完整版本維護流程處理；不得自行改Auto或單換舊EXE來繞過hold。

沿用{accepted_baseline}內部訂版基準及其後累積修正；本次建置驗證詳見開發收據。
本候選包尚未經使用者現場驗收，也不會自動取代目前訂版。
{signing_text}離線測試及正常Defender掃描不代表公司端點永不告警。
公司防護阻擋時停止擴大部署、保留證據，不還原隔離或新增排除。
不改Defender、EDR、UAC、App Control、PowerShell政策或防火牆。
正式發布仍需簽章、公司防護與Windows10/11安裝、更新、移除、UAC和效能驗收。
本建置流程未啟動中心、未安裝Agent、未進行跨機遠端或現場資料變更。
'''
    extra={'Setup-Management.cmd':module.launcher(),'GuardDeskCenterPrepare.exe':helper.read_bytes(),
        'BUILD-INFO.json':json.dumps(info,ensure_ascii=False,indent=2).encode('utf-8'),
        'README-Management.txt':readme.replace('\n','\r\n').encode('utf-8-sig')}
    hashes={'GuardDesk/'+n:row['sha256'] for n,row in build['files'].items()}
    hashes.update({n:hashlib.sha256(raw).hexdigest() for n,raw in extra.items()})
    candidate=run/f'GuardDesk-Management-{version}-internal-{revision}.zip'
    with zipfile.ZipFile(candidate,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for name in sorted(build['files']):archive.write(product/name,'GuardDesk/'+name)
        for name,raw in extra.items():archive.writestr(name,raw)
        archive.writestr('SHA256SUMS.txt',''.join(h+'  '+n+'\n' for n,h in sorted(hashes.items())).encode('utf-8'))
    verify_zip(candidate,hashes)
    proof={'passed':True,'candidate':str(candidate),'sha256':digest(candidate),'file_hashes':hashes,
        'build_receipt_sha256':digest(receipt),'helper_source_sha256':digest(source),
        'compiler_sha256':digest(compiler),'signed':bool(signer),'deployable':False}
    if signer:proof.update(helper_signature=helper_signature,publisher_sha256=signer.publisher,timestamped=False)
    write(run/'package.json',proof)
    return candidate,proof

def clean_scan(code,raw):
    # Exit 0 can also mean a detection was remediated. Require explicit clean output.
    # Unknown/localized output fails for review, never silently becomes a clean scan.
    return code==0 and b'found no threats.' in raw.lower()

def scan(run,targets,env):
    defender=Path(os.environ.get('ProgramData','C:/ProgramData'))/'Microsoft/Windows Defender/Platform/CurrentVersion/MpCmdRun.exe'
    if not defender.is_file():raise ValueError('Normal Defender scanner unavailable; no final package')
    rows=[]
    for number,target in enumerate(targets,1):
        log=run/f'defender-{number}.log';print(f'Defender scan {number}/{len(targets)}: {target.name}',flush=True)
        with log.open('xb') as stream:
            result=subprocess.run([str(defender),'-Scan','-ScanType','3','-File',str(target)],
                stdout=stream,stderr=subprocess.STDOUT,env=env,timeout=900)
        raw=log.read_bytes()
        rows.append({'target':str(target),'exit_code':result.returncode,'log':log.name,'log_sha256':digest(log)})
        if not clean_scan(result.returncode,raw):raise ValueError('Defender clean verdict unconfirmed; preserve isolation and logs')
    body={'passed':True,'scans':rows,'exclusion_scope_verified':False,'company_EDR_acceptance':False,
        'settings_changed':False,'manual_submission':False,'deployable':False}
    write(run/'defender.json',body);return body

def publish(candidate,dest,expected_hash):
    dest=Path(dest);dest.parent.mkdir(exist_ok=True)
    if dest.exists() or dest.with_suffix('.zip.sha256').exists():raise ValueError('Output exists; never overwrite')
    if digest(candidate)!=expected_hash:raise ValueError('Candidate changed before publication')
    # Exclusive create reserves the exact destination; failures remove only our partial copy.
    created=False
    try:
        with dest.open('xb') as out:
            created=True
            with candidate.open('rb') as stream:shutil.copyfileobj(stream,out,1024*1024)
        if digest(dest)!=expected_hash:raise ValueError('Published copy differs')
    except Exception:
        if created and dest.exists():dest.unlink()
        raise
    with dest.with_suffix('.zip.sha256').open('x',encoding='ascii') as stream:stream.write(expected_hash+'  '+dest.name+'\n')
