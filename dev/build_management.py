"""Complete internal management package. Fail closed; never install or deploy."""
from pathlib import Path
import argparse,contextlib,hashlib,json,msvcrt,os,re,shutil,subprocess,sys,time,uuid,zipfile
from worktree import contained,digest,environment,files,python,stage,webrtc_source
from management_package import verified_download_pool,verified_endpoint_msi,package,publish,scan,verify_zip,write
from native_inputs import prepare
from restore_release_inputs import restore
from internal_signing import InternalSigner
ROOT=Path(__file__).resolve().parents[1]

def version(value):
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)',value):raise ValueError('Numeric x.y.z version required')
    return tuple(map(int,value.split('.')))

def output_path(root,value,revision,*,components_only=False):
    baseline=json.loads((root/'CURRENT-BASELINE.json').read_text(encoding='utf-8'))
    contract=json.loads((root/'DEVELOPMENT-BASELINE.json').read_text(encoding='utf-8'))
    if contract['accepted_version']!=baseline['version'] or contract['accepted_revision']!=baseline['revision']:
        raise ValueError('Development baseline contract differs; reconcile before building')
    if version(value)<=version(baseline['version']):raise ValueError('Use a version newer than the sealed accepted baseline')
    if not re.fullmatch('[0-9]{3}',revision) or revision=='000':raise ValueError('Revision must be 001..999')
    if components_only:return None,baseline
    target=contained(root,root/f'dist/GuardDesk-Management-{value}-internal-{revision}.zip')
    if target.exists() or target.with_suffix('.zip.sha256').exists():raise ValueError('Output already exists; never overwrite')
    return target,baseline

@contextlib.contextmanager
def build_lock(root):
    folder=contained(root,root/'runtime');folder.mkdir(exist_ok=True)
    with (folder/'management-build.lock').open('a+b') as stream:
        stream.seek(0);stream.write(b'0');stream.flush();stream.seek(0)
        try:msvcrt.locking(stream.fileno(),msvcrt.LK_NBLCK,1)
        except OSError as exc:raise ValueError('Another management build holds this checkout') from exc
        try:yield
        finally:stream.seek(0);msvcrt.locking(stream.fileno(),msvcrt.LK_UNLCK,1)

def one_new(root,pattern,before):
    found=set(root.glob(pattern))-before
    if len(found)!=1:raise ValueError('Expected exactly one new receipt: '+pattern)
    return found.pop()

def passing(path):
    body=json.loads(path.read_text(encoding='utf-8'))
    if body.get('passed') is not True:raise ValueError('Gate did not pass: '+str(path))
    return body

def accepted_baseline_package(baseline,artifact_root):
    artifact=baseline['artifact']
    path=contained(artifact_root,artifact_root/artifact['path'])
    if not path.is_file() or digest(path)!=artifact['sha256']:
        raise ValueError('Accepted baseline package is missing or differs: '+artifact['path'])
    return path

def prerequisites(root,args):
    components_only = getattr(args, 'components_only', False)
    target,baseline=output_path(root,args.version,args.revision,components_only=components_only);python(root)
    endpoint_msi = getattr(args, 'endpoint_msi', None)
    if endpoint_msi is not None:
        verified_endpoint_msi(endpoint_msi, args.version)
    pool = getattr(args, 'endpoint_msi_pool', None)
    if pool is not None:
        verified_download_pool(pool, args.version, args.publisher_sha256)
    if args.signing_certificate:
        signer=InternalSigner(args.signing_certificate,args.publisher_sha256)
        signer.check_account()
    restore(root,args.artifact_root or root,json.loads((root/'dependencies/release-inputs.lock.json').read_text()),False)
    if not components_only:
        lock=json.loads((root/'dependencies/management-package.lock.json').read_text())
        if digest(Path(lock['compiler']))!=lock['compiler_sha256']:raise ValueError('Reviewed C# compiler differs')
        accepted_baseline_package(baseline,Path(args.artifact_root or root))
    if getattr(args, 'components_receipt', None):
        validate_component_receipt(root, args)
    elif args.reuse_native_from:
        if getattr(args,'webrtc_source',None) is not None:raise ValueError('Choose native cache or WebRTC source rebuild, not both')
        prepare(root,root/'source',args.reuse_native_from,json.loads((root/'dependencies/native-cache.lock.json').read_text()),False)
    else:
        webrtc_source(root,getattr(args,'webrtc_source',None))
        for name in ('2019','2026'):
            if not Path(f'C:/Program Files (x86)/Microsoft Visual Studio/{name}/BuildTools').exists():raise ValueError('Approved VS'+name+' Build Tools required')
    defender=Path(os.environ.get('ProgramData','C:/ProgramData'))/'Microsoft/Windows Defender/Platform/CurrentVersion/MpCmdRun.exe'
    if not defender.is_file():raise ValueError('Normal Defender scanner required')
    return target

class Pipeline:
    def __init__(self,root,run,exe,source,env,report):
        self.root=root;self.run=run;self.exe=exe;self.source=source;self.env=env;self.report=report
    def command(self,name,args,timeout=1200,cwd=None):
        print('Stage: '+name,flush=True);entry={'stage':name,'passed':False,'log':name+'.log'}
        self.report['stages'].append(entry);write_progress(self.run,self.report)
        with (self.run/entry['log']).open('xb') as log:
            result=subprocess.run([str(x) for x in args],cwd=cwd or self.source,env=self.env,
                stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
        entry['exit_code']=result.returncode;entry['passed']=result.returncode==0
        entry['log_sha256']=digest(self.run/entry['log']);write_progress(self.run,self.report)
        if result.returncode:raise ValueError('Stage failed: '+name+'; read '+entry['log'])
    def module(self,name,module,*args,**kwargs):self.command(name,[self.exe,'-X','utf8','-m',module,*args],**kwargs)
    def new(self,name,pattern,args,timeout=1200):
        before=set((self.root/'runtime').glob(pattern));self.command(name,args,timeout)
        return one_new(self.root/'runtime',pattern,before)

def write_progress(run,report):
    temp=run/'progress.tmp';temp.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    temp.replace(run/'progress.json')

def verify_component_outputs(root, product, build, source_before, baseline_before):
    if any(digest(product/name)!=row['sha256'] for name,row in build['files'].items()):
        raise ValueError('Product changed after scan')
    if files(root/'source')!=source_before or digest(root/'CURRENT-BASELINE.json')!=baseline_before:
        raise ValueError('Source or accepted baseline changed during build')


def verify_previous_management_zip(root, args, release, build):
    revision = release.get('revision', '')
    if (not re.fullmatch('[0-9]{3}', revision) or not '000' < revision < args.revision
            or release.get('actual_zip_cases') != 21):
        raise ValueError('Expected a previously verified lower revision of the same Server version')
    archive = contained(root / 'dist', Path(release['package']))
    expected = root / 'dist' / f'GuardDesk-Management-{args.version}-internal-{revision}.zip'
    if archive != expected or digest(archive) != release['package_sha256']:
        raise ValueError('Previously delivered Server ZIP differs from its receipt')
    with zipfile.ZipFile(archive) as package:
        files = [item for item in package.infolist() if item.filename.startswith('GuardDesk/') and not item.is_dir()]
        if len(files) != len(build['files']) or {item.filename[10:] for item in files} != set(build['files']):
            raise ValueError('Previously delivered Server ZIP product inventory differs')
        for item in files:
            with package.open(item) as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != build['files'][item.filename[10:]]['sha256']:
                    raise ValueError('Previously delivered Server ZIP has different component bytes')


def validate_component_receipt(root, args):
    component_path = contained(root / 'runtime', args.components_receipt)
    component = passing(component_path)
    baseline = json.loads((root / 'CURRENT-BASELINE.json').read_text(encoding='utf-8'))
    if (component.get('workflow') != 'management-build-v1'
            or component.get('version') != args.version
            or component.get('source_stable') is not True or component.get('signed') is not True
            or component.get('timestamped') is not True or component.get('publisher_sha256') != args.publisher_sha256
            or component.get('accepted_baseline') != baseline['version'] + '/' + baseline['revision']
            or component.get('canonical_source_hashes') != files(root / 'source')
            or component.get('Defender', {}).get('passed') is not True):
        raise ValueError('Final Server ZIP requires the exact passing, timestamped, same-source component build')
    receipt = contained(root / 'runtime', Path(component['build_receipt']))
    if digest(receipt) != component['build_receipt_sha256']:
        raise ValueError('Component build receipt hash changed')
    build = passing(receipt)
    product = receipt.parent / 'product/GuardDesk'
    if build['version'] != args.version or build['cohort'] != component['cohort']:
        raise ValueError('Component version, location or cohort differs from its build receipt')
    if 'build_scope' not in component and component.get('package'):
        verify_previous_management_zip(root, args, component, build)
    elif component.get('build_scope') != 'components_only' or Path(component['product']) != product:
        raise ValueError('Unsupported source receipt or component product location')
    verify_component_outputs(root, product, build, component['canonical_source_hashes'],
                             digest(root / 'CURRENT-BASELINE.json'))
    return component, receipt, build


def finish_package(pipeline, args, target, baseline, baseline_before, source_before, receipt, build, signer, copied):
    root, source, run, report = pipeline.root, pipeline.source, pipeline.run, pipeline.report
    exe, env = pipeline.exe, pipeline.env
    product = receipt.parent / 'product/GuardDesk'
    baseline_hash = baseline['artifact']['sha256']
    report['recovery_baseline'] = {'version':baseline['version'], 'revision':baseline['revision'], 'sha256':baseline_hash}
    pipeline.command('recovery-maintenance',[exe,'-X','utf8',Path(build['source'])/'tools/probe_recovery_maintenance.py',
        '--product',product,'--baseline-package',copied,'--baseline-sha256',baseline_hash,
        '--baseline-version',baseline['version'],'--baseline-revision',baseline['revision'],
        '--report',run/'recovery-maintenance.json'])
    passing(run/'recovery-maintenance.json')
    print('Stage: complete ZIP',flush=True)
    candidate,proof=package(root,source,run,receipt,args.version,args.revision,env,signer=signer,
                            endpoint_msi=getattr(args, 'endpoint_msi', None),
                            endpoint_msi_pool=getattr(args, 'endpoint_msi_pool', None))
    pipeline.command('actual-zip-acl-cmd',[exe,'-X','utf8',Path(build['source'])/'tools/probe_management_source_setup.py',
        '--pipeline-run','--helper-root',run,'--final-package',candidate,'--expected-version',args.version,
        '--baseline-package',copied,'--baseline-sha256',baseline_hash],1200)
    acl=passing(run/'final-package-tests.json')
    if len(acl['cases'])!=21:raise ValueError('Actual ZIP boundary test inventory differs')
    report['Defender']=scan(run,[candidate,product,run/'GuardDeskCenterPrepare.exe'],env)
    verify_zip(candidate,proof['file_hashes'])
    verify_component_outputs(root,product,build,source_before,baseline_before)
    if digest(run/'GuardDeskCenterPrepare.exe')!=proof['file_hashes']['GuardDeskCenterPrepare.exe']:raise ValueError('Helper changed after scan')
    if digest(receipt)!=proof['build_receipt_sha256']:raise ValueError('Build receipt changed')
    report.update(build_receipt=str(receipt),build_receipt_sha256=digest(receipt),cohort=build['cohort'],
        package_sha256=proof['sha256'],package=str(target),actual_zip_cases=len(acl['cases']),
        source_stable=True,accepted_baseline_unchanged=True)
    publish(candidate,target,proof['sha256']);report['passed']=True
    report['signed']=proof['signed']
    for key in ('manual_endpoint_msi', 'manual_endpoint_msi_downloads'):
        if key in proof:
            report[key] = proof[key]
    if signer:report.update(publisher_sha256=signer.publisher,timestamped=signer.timestamp)


def execute(root,args):
    components_only = getattr(args, 'components_only', False)
    target,baseline=output_path(root,args.version,args.revision,components_only=components_only)
    exe=python(root);source,staged=stage(root);env=environment(root)
    # Ambient receipt/cohort variables must never silently select another build.
    for key in list(env):
        if key.startswith(('GUARDDESK_NATIVE_','GUARDDESK_MEDIA_','GUARDDESK_SOURCE_','GUARDDESK_TEST_COHORT','GUARDDESK_REMOTE_')):env.pop(key)
    env.pop('GUARDDESK_WEBRTC_SOURCE',None)
    components_receipt = getattr(args, 'components_receipt', None)
    if not args.reuse_native_from and not components_receipt:
        env['GUARDDESK_WEBRTC_SOURCE']=str(webrtc_source(root,getattr(args,'webrtc_source',None)))
    # Keep the actual ZIP/ACL fixture below legacy Win32 MAX_PATH even in a deep checkout.
    run=contained(root,root/('runtime/management-build-'+uuid.uuid4().hex[:8]))
    run.mkdir();before=files(root/'source');baseline_before=digest(root/'CURRENT-BASELINE.json')
    report={'format':1,'workflow':'management-build-v1','version':args.version,'revision':args.revision,
        'accepted_baseline':baseline['version']+'/'+baseline['revision'],'passed':False,'stages':[],
        'local_center_started':False,'Agent_installed':False,'field_changed':False,'signed':False,
        'deployable':False,'native_mode':'verified_cache' if args.reuse_native_from else 'rebuild',
        'baseline_promoted':False,'started':time.time(),'canonical_source_hashes':before}
    if components_only:report['build_scope']='components_only'
    pipeline=Pipeline(root,run,exe,source,env,report)
    try:
        pipeline.command('source-check',[exe,root/'dev/validate_source.py'])
        pipeline.command('dependencies',[exe,'-c','from pathlib import Path;from tools.build_dependencies import verify;print(verify(Path.cwd()))'])
        lock=json.loads((root/'dependencies/release-inputs.lock.json').read_text())
        report['release_inputs']=restore(root,args.artifact_root or root,lock,True)
        if not components_only:
            original=accepted_baseline_package(baseline,Path(args.artifact_root or root))
            copied=run/'accepted-baseline.zip';shutil.copyfile(original,copied)
            if digest(copied)!=baseline['artifact']['sha256']:raise ValueError('Baseline copy differs')
        if components_receipt:
            component, receipt, build = validate_component_receipt(root, args)
            signer = InternalSigner(args.signing_certificate, args.publisher_sha256, timestamp=True)
            report.update(native_mode='same_cohort_components', components_receipt=str(components_receipt),
                          components_receipt_sha256=digest(components_receipt), source_regression=component['source_regression'])
            finish_package(pipeline, args, target, baseline, baseline_before, before, receipt, build, signer, copied)
            return 0
        pipeline.command('notices',[exe,root/'dev/prepare_notices.py'])
        if args.reuse_native_from:
            selection,proof=prepare(root,source,args.reuse_native_from,json.loads((root/'dependencies/native-cache.lock.json').read_text()))
            service=Path(selection.pop('service'));env.update(selection);report['native_inputs']=proof
        else:
            # Tools are explicit prerequisites; never download or install them here.
            report['webrtc_source']=env['GUARDDESK_WEBRTC_SOURCE']
            native=pipeline.new('native','remote-m2-native-build-*.json',[exe,'-m','tools.build_remote_native','--owned-tests'])
            media=pipeline.new('webrtc','webrtc-owned-build-*.json',[exe,'-m','tools.build_remote_webrtc','--run-owned-ui-tests'],7200)
            service_receipt=pipeline.new('service','remote-service-build-*/receipt.json',[exe,'-m','tools.build_remote_service'])
            service=service_receipt.parent
            env.update(GUARDDESK_NATIVE_RECEIPT=str(native),GUARDDESK_MEDIA_RECEIPT=str(media))
            passing(native);passing(media);passing(service_receipt)
        pipeline.module('native-input-validation','tools.assemble_remote_preview','--assemble-owned')
        # Match the exact cohort named by this invocation's JSON, not latest glob.
        cohort_json=json.loads((run/'native-input-validation.log').read_text(encoding='utf-8').splitlines()[-1])
        cohort=contained(root,Path(cohort_json['snapshot']));env['GUARDDESK_TEST_COHORT']=str(cohort)
        pipeline.module('document','tools.build_document_trace')
        unit_before=set((root/'runtime/test-results').glob('unit-*.json'))
        pipeline.command('source-regression',[exe,root/'dev/run_unit.py'])
        unit=one_new(root/'runtime/test-results','unit-*.json',unit_before);unit_body=passing(unit)
        if unit_body['skipped'] or unit_body['tests']<195:raise ValueError('Full cumulative source inventory requires at least 195 cases and zero skips')
        report['source_regression']={'receipt':str(unit),'sha256':digest(unit),'tests':unit_body['tests']}
        signer=None
        signing_args=[]
        if args.signing_certificate:
            sys.path.insert(0,str(root/'source'))
            signer=InternalSigner(args.signing_certificate,args.publisher_sha256, timestamp=getattr(args, 'timestamp', False))
            signing_args=['--signing-certificate',args.signing_certificate,'--publisher-sha256',signer.publisher]
            if signer.timestamp:signing_args.append('--timestamp')
        receipt=pipeline.new('integrated','remote-center-build-*/receipt.json',[exe,'-X','utf8','-m','tools.build_integrated_center',
            '--version',args.version,'--cohort',cohort,'--service',service,
            '--notices',root/'runtime/remote-native-notices-001','--tests',unit,*signing_args],3600)
        build=passing(receipt);product=receipt.parent/'product/GuardDesk';receipt_hash=digest(receipt)
        pipeline.command('runtime-startup',[exe,'-X','utf8',Path(build['source'])/'tools/probe_remote_runtime_startup.py',
            '--product',product,'--report',run/'runtime-startup.json'])
        passing(run/'runtime-startup.json')
        if components_only:
            if build.get('source_stable') is not True or not build.get('endpoint_files') or build.get('version')!=args.version:
                raise ValueError('A stable same-version Agent component build is required')
            projection=receipt.parent/('signed-endpoint-review-only.zip' if signer else 'unsigned-endpoint-review-only.zip')
            projection_hash=digest(projection)
            report['Defender']=scan(run,[product,projection],env)
            verify_component_outputs(root,product,build,before,baseline_before)
            if digest(receipt)!=receipt_hash or digest(projection)!=projection_hash:
                raise ValueError('Component build receipt or projection changed after scan')
            report.update(passed=True,signed=bool(signer),source_stable=True,accepted_baseline_unchanged=True,
                          product=str(product),endpoint_projection=str(projection),endpoint_projection_sha256=projection_hash,
                          build_receipt=str(receipt),build_receipt_sha256=receipt_hash,cohort=build['cohort'])
            if signer:report.update(publisher_sha256=signer.publisher,timestamped=signer.timestamp)
            return 0
        finish_package(pipeline, args, target, baseline, baseline_before, before, receipt, build, signer, copied)
    except Exception as exc:
        report['failure']={'type':type(exc).__name__,'message':str(exc)}
        print('STOPPED: '+str(exc),flush=True)
    finally:
        report['finished']=time.time();write(run/'receipt.json',report);write_progress(run,report)
        result='COMPONENTS_BUILT' if components_only else 'INTERNAL_PACKAGE_BUILT'
        print('Result='+(result if report['passed'] else 'STOPPED_NO_PACKAGE'))
        print('Report='+str(run/'receipt.json'),flush=True)
    return 0 if report['passed'] else 1

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',required=True,help='New numeric version, newer than accepted baseline')
    parser.add_argument('--revision',default='001')
    parser.add_argument('--artifact-root',type=Path,help='Approved historical artifacts root; copied by exact hash')
    scope=parser.add_mutually_exclusive_group()
    scope.add_argument('--endpoint-msi',type=Path,help='Include an independently approved Agent MSI for manual console download')
    scope.add_argument('--endpoint-msi-pool',type=Path,help='Include a directory of independently signed MSI download build outputs')
    scope.add_argument('--components-only',action='store_true',help='Build the same-version Agent input for MSI authoring; no Server package')
    parser.add_argument('--components-receipt',type=Path,help='Use an exact passing signed component build or a verified earlier Server ZIP revision of this version')
    parser.add_argument('--reuse-native-from',type=Path,help='Explicit approved 105 cache root; unchanged source only')
    parser.add_argument('--webrtc-source',type=Path,help='Explicit existing pinned WebRTC source for a real rebuild')
    parser.add_argument('--check',action='store_true',help='Read-only prerequisite check, no build/staging/download')
    parser.add_argument('--signing-certificate',type=Path,help='DER .cer for an offline internally signed candidate')
    parser.add_argument('--publisher-sha256',help='Independently approved SHA-256 of that DER certificate')
    parser.add_argument('--timestamp',action='store_true',help='Use the approved RFC 3161 timestamp service when signing')
    args=parser.parse_args()
    if bool(args.signing_certificate)!=bool(args.publisher_sha256):
        parser.error('Provide both --signing-certificate and --publisher-sha256')
    if args.timestamp and not args.signing_certificate:
        parser.error('--timestamp requires --signing-certificate')
    if args.components_receipt is not None:
        if not args.endpoint_msi_pool or not args.signing_certificate or not args.timestamp or args.webrtc_source or args.reuse_native_from:
            parser.error('--components-receipt needs a signing publisher, timestamps and its same-cohort --endpoint-msi-pool')
        args.components_receipt = args.components_receipt.resolve(strict=True)
    if args.signing_certificate:args.signing_certificate=args.signing_certificate.resolve()
    root=ROOT.resolve(strict=True)
    try:
        target=prerequisites(root,args)
        if args.check:
            print('Output='+('runtime component build' if args.components_only else str(target)))
            print('Mode='+('verified native cache' if args.reuse_native_from else 'native rebuild'))
            print('No build, installation, network or baseline promotion performed.');return 0
        with build_lock(root):return execute(root,args)
    except Exception as exc:print('STOPPED: '+str(exc),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
