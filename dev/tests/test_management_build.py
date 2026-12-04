from pathlib import Path
from contextlib import ExitStack
from types import SimpleNamespace
import copy,hashlib,json,os,subprocess,sys,tempfile,unittest,zipfile
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from build_management import output_path,build_lock,one_new,Pipeline,passing,accepted_baseline_package,prerequisites,execute
from build_management import verify_previous_management_zip
from management_package import approved_endpoint_msi,publish,verify_zip,clean_scan,package
from native_inputs import prepare
from worktree import digest,webrtc_source

class ManagementBuildTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='guarddesk-build-test-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);(self.root/'runtime').mkdir();(self.root/'source').mkdir()
        (self.root/'CURRENT-BASELINE.json').write_text(json.dumps({'version':'0.4.105','revision':'001'}))
        (self.root/'DEVELOPMENT-BASELINE.json').write_text(json.dumps({'accepted_version':'0.4.105','accepted_revision':'001'}))
    def test_sealed_version_and_invalid_versions_rejected(self):
        for value in ('0.4.105','0.4.99','0.4.0106','../106','106','0.4.106-beta'):
            with self.subTest(value=value),self.assertRaises(ValueError):output_path(self.root,value,'001')
        target,_=output_path(self.root,'0.4.106','001');self.assertEqual(target.name,'GuardDesk-Management-0.4.106-internal-001.zip')
    def test_scan_exit_zero_alone_is_not_a_clean_verdict(self):
        self.assertTrue(clean_scan(0,b'Scan finished. Found no threats.'))
        for code,raw in ((0,b'Threat remediated'),(0,b''),(2,b'found no threats.'),(0,'unknown localized result'.encode())):
            self.assertFalse(clean_scan(code,raw))

    def test_complete_previous_revision_can_supply_only_its_delivered_product(self):
        args=SimpleNamespace(version='0.4.142',revision='002')
        directory=self.root/'dist'
        directory.mkdir()
        path=directory/'GuardDesk-Management-0.4.142-internal-001.zip'
        with zipfile.ZipFile(path,'x') as archive:
            archive.writestr('GuardDesk/GuardDesk.exe',b'part')
            archive.writestr('BUILD-INFO.json',b'{}')
        release={'revision':'001','actual_zip_cases':21,'package':str(path),'package_sha256':digest(path)}
        build={'files':{'GuardDesk.exe':{'sha256':hashlib.sha256(b'part').hexdigest()}}}
        verify_previous_management_zip(self.root,args,release,build)
        for invalid in ({'revision':'002'},{'revision':'003'},{'actual_zip_cases':0},{'package_sha256':'0'*64}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                verify_previous_management_zip(self.root,args,{**release,**invalid},build)
        for files in ({},{'GuardDesk.exe':{'sha256':'0'*64}}):
            with self.subTest(files=files),self.assertRaises(ValueError):
                verify_previous_management_zip(self.root,args,release,{'files':files})
    def test_explicit_webrtc_checkout_requires_pinned_clean_tracked_source(self):
        vendor=self.root/'external'/'src';vendor.mkdir(parents=True);(vendor/'.git').mkdir()
        dependencies=self.root/'dependencies';dependencies.mkdir()
        revision='a'*40
        (dependencies/'toolchains.lock.json').write_text(json.dumps({'webrtc':{'revision':revision}}))
        success=subprocess.CompletedProcess([],0,revision+'\n','')
        clean=subprocess.CompletedProcess([],0,'','')
        with patch('worktree.subprocess.run',side_effect=[success,clean]) as run:
            self.assertEqual(webrtc_source(self.root,vendor),vendor.resolve())
            self.assertIn('safe.directory='+str(vendor.resolve()),run.call_args_list[0].args[0])
            self.assertIn('--quiet',run.call_args_list[1].args[0])
        with patch('worktree.subprocess.run',return_value=subprocess.CompletedProcess([],0,'b'*40+'\n','')):
            with self.assertRaisesRegex(ValueError,'revision differs'):webrtc_source(self.root,vendor)
        with patch('worktree.subprocess.run',side_effect=[success,subprocess.CompletedProcess([],1)]):
            with self.assertRaisesRegex(ValueError,'local changes'):webrtc_source(self.root,vendor)
        with self.assertRaises(ValueError):webrtc_source(self.root,self.root/'source')
    def test_existing_package_or_checksum_never_overwritten(self):
        target,_=output_path(self.root,'0.4.106','001');target.parent.mkdir()
        for path in (target,target.with_suffix('.zip.sha256')):
            path.write_text('SEALED')
            with self.assertRaises(ValueError):output_path(self.root,'0.4.106','001')
            self.assertEqual(path.read_text(),'SEALED');path.unlink()
    def test_contradictory_baseline_stops(self):
        (self.root/'DEVELOPMENT-BASELINE.json').write_text('{"accepted_version":"0.4.104","accepted_revision":"001"}')
        with self.assertRaises(ValueError):output_path(self.root,'0.4.106','001')

    def test_component_preflight_needs_no_distribution_archives(self):
        deps = self.root / 'dependencies'
        deps.mkdir()
        for name in ('release-inputs.lock.json', 'native-cache.lock.json'):
            (deps / name).write_text('{}')
        program_data = self.root / 'program-data'
        scanner = program_data / 'Microsoft/Windows Defender/Platform/CurrentVersion/MpCmdRun.exe'
        scanner.parent.mkdir(parents=True)
        scanner.touch()
        args = SimpleNamespace(version='0.4.131', revision='001', artifact_root=None, signing_certificate=None,
                               reuse_native_from=self.root/'owned-native', components_only=True)
        with patch.dict(os.environ, {'ProgramData':str(program_data)}), patch('build_management.python'), \
             patch('build_management.restore') as restore, patch('build_management.prepare') as native, \
             patch('build_management.accepted_baseline_package') as baseline_package:
            self.assertIsNone(prerequisites(self.root, args))
        baseline_package.assert_not_called()
        restore.assert_called_once()
        native.assert_called_once()
        self.assertFalse((self.root/'dist').exists())

    def test_component_build_stops_after_verified_projection_and_never_publishes(self):
        runtime = self.root / 'runtime'
        integrated = runtime / 'remote-center-build-001'
        product = integrated / 'product/GuardDesk'
        product.mkdir(parents=True)
        owned = product / 'fixture.txt'
        owned.write_text('Inert build data')
        projection = integrated / 'unsigned-endpoint-review-only.zip'
        with zipfile.ZipFile(projection, 'x') as archive:
            archive.write(owned, owned.name)
        receipt = integrated / 'receipt.json'
        receipt.write_text(json.dumps(dict(passed=True, source_stable=True, version='0.4.131',
                                          cohort='fixture', source=str(self.root/'source'),
                                          endpoint_files={owned.name:digest(owned)},
                                          files={owned.name:{'sha256':digest(owned)}})))
        deps = self.root / 'dependencies'
        deps.mkdir()
        for name in ('release-inputs.lock.json', 'native-cache.lock.json'):
            (deps / name).write_text('{}')
        args = SimpleNamespace(version='0.4.131', revision='001', artifact_root=None, signing_certificate=None,
                               reuse_native_from=runtime/'owned-native', components_only=True)

        def fake_command(pipeline, name, arguments, *unused):
            if name == 'native-input-validation':
                (pipeline.run/'native-input-validation.log').write_text(json.dumps({'snapshot':str(runtime/'cohort')}))
            elif name == 'source-regression':
                (runtime/'test-results').mkdir()
                (runtime/'test-results/unit-fixture.json').write_text('{"passed":true,"skipped":0,"tests":200}')
            elif name == 'runtime-startup':
                (pipeline.run/'runtime-startup.json').write_text('{"passed":true}')

        with ExitStack() as mocks:
            mocks.enter_context(patch('build_management.python', return_value=Path(sys.executable)))
            mocks.enter_context(patch('build_management.stage', return_value=(self.root/'source', {})))
            mocks.enter_context(patch('build_management.restore', return_value={}))
            mocks.enter_context(patch('build_management.prepare', return_value=({'service':runtime/'service'}, {})))
            mocks.enter_context(patch.object(Pipeline, 'command', autospec=True, side_effect=fake_command))
            mocks.enter_context(patch.object(Pipeline, 'new', return_value=receipt))
            scanner = mocks.enter_context(patch('build_management.scan', return_value={'passed':True}))
            release_actions = [mocks.enter_context(patch('build_management.'+name)) for name in
                               ('accepted_baseline_package', 'package', 'publish')]
            self.assertEqual(execute(self.root, args), 0)
        for release_action in release_actions:
            release_action.assert_not_called()
        self.assertEqual(scanner.call_args.args[1], [product, projection])
        result = json.loads(next(runtime.glob('management-build-*/receipt.json')).read_text(encoding='utf-8'))
        self.assertTrue(result['passed'])
        self.assertFalse(result['deployable'])
        self.assertEqual(result['endpoint_projection_sha256'], digest(projection))
        self.assertFalse((self.root/'dist').exists())

    def test_accepted_baseline_package_follows_promotion_and_ignores_unaccepted_candidate(self):
        store = self.root/'artifacts'
        store.mkdir()
        (store/'candidate-130.zip').write_bytes(b'unaccepted candidate')
        for accepted in ('0.4.118', '0.4.122'):
            previous = store/f'accepted-{accepted}.zip'
            previous.write_bytes(f'owned {accepted}'.encode())
            record = {'version':accepted, 'revision':'001',
                      'artifact':{'path':previous.name, 'sha256':digest(previous)}}
            (self.root/'CURRENT-BASELINE.json').write_text(json.dumps(record))
            (self.root/'DEVELOPMENT-BASELINE.json').write_text(json.dumps({
                'accepted_version':accepted, 'accepted_revision':'001',
                'latest_verified_delivery':{'version':'0.4.125'}}))
            _, baseline = output_path(self.root, '0.4.131', '001')
            self.assertEqual(accepted_baseline_package(baseline,store), previous)
            previous.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'baseline package is missing or differs'):
                accepted_baseline_package(baseline,store)
    def package_fixture(self):
        (self.root/'CURRENT-BASELINE.json').write_text('{"version":"0.4.108","revision":"001"}')
        (self.root/'DEVELOPMENT-BASELINE.json').write_text('{"accepted_version":"0.4.108","accepted_revision":"001"}')
        dependencies=self.root/'dependencies';dependencies.mkdir()
        compiler=self.root/'owned-compiler.exe';compiler.write_bytes(b'Never executed')
        (dependencies/'management-package.lock.json').write_text(json.dumps({'compiler':str(compiler),'compiler_sha256':digest(compiler)}))
        build=self.root/'runtime/owned-build';product=build/'product/GuardDesk';product.mkdir(parents=True)
        data=product/'owned.txt';data.write_bytes(b'OWNED')
        receipt=build/'receipt.json';receipt.write_text(json.dumps({'passed':True,'source_stable':True,'version':'0.4.111','cohort':'owned','files':{'owned.txt':{'sha256':digest(data)}}}))
        run=self.root/'runtime/owned-package';run.mkdir()
        stage=Path(__file__).resolve().parents[2]/'source'
        return run,receipt,stage
    def test_actual_package_metadata_and_readme_follow_current_baseline(self):
        run,receipt,stage=self.package_fixture()
        def compile_owned(args,**kwargs):
            Path(next(arg[5:] for arg in args if str(arg).startswith('/out:'))).write_bytes(b'OWNED_HELPER')
            return subprocess.CompletedProcess(args,0)
        with patch('management_package.subprocess.run',side_effect=compile_owned) as compiler:
            candidate,proof=package(self.root,stage,run,receipt,'0.4.111','001',os.environ.copy())
        self.assertEqual(compiler.call_count,1);self.assertTrue(proof['passed'])
        with zipfile.ZipFile(candidate) as archive:
            self.assertFalse(any(name.lower().endswith('.msi') for name in archive.namelist()))
            self.assertFalse(any(str(arg).endswith(',manual-endpoint-msi-sha256') for arg in compiler.call_args.args[0]))
            self.assertEqual(json.loads(archive.read('BUILD-INFO.json'))['accepted_baseline'],'0.4.108/001')
            readme=archive.read('README-Management.txt').decode('utf-8-sig')
            self.assertIn('0.4.108/001',readme);self.assertNotIn('0.4.105/001',readme)

    def manual_msi_approval(self, media):
        return {'version': '0.4.111', 'bytes': media.stat().st_size, 'sha256': digest(media),
                'server': 'https://manual.example', 'ca_sha256': '1' * 64, 'publisher_sha256': '2' * 64,
                'update_key': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}

    def test_approved_manual_msi_is_outer_only_and_pinned_in_helper(self):
        from guarddesk import endpoint_msi_release as releases
        run, receipt, stage = self.package_fixture()
        media = self.root / 'manual.msi'
        media.write_bytes(b'inert test data')
        approval = self.manual_msi_approval(media)

        def compile_owned(args, **kwargs):
            resources = [arg for arg in args if arg.startswith('/resource:')]
            self.assertEqual(len(resources), 2)
            self.assertEqual(resources[1], '/resource:' + str(run / 'manual-endpoint-msi-sha256') + ',manual-endpoint-msi-sha256')
            self.assertEqual((run / 'manual-endpoint-msi-sha256').read_bytes(), approval['sha256'].encode('ascii'))
            self.assertNotIn(b'.msi', (run / 'center-files.txt').read_bytes())
            (run / 'GuardDeskCenterPrepare.exe').write_bytes(b'inert test helper')

        with patch.object(releases, 'APPROVED_RELEASES', (approval,)), \
                patch('endpoint_msi_contract.verify_package_site') as verify_site, \
                patch('management_package.subprocess.run', side_effect=compile_owned):
            candidate, proof = package(self.root, stage, run, receipt, '0.4.111', '001', os.environ.copy(), endpoint_msi=media)
        verify_site.assert_called_once_with(media, record=approval, publisher_sha256=approval['publisher_sha256'])
        with zipfile.ZipFile(candidate) as archive:
            self.assertEqual([name for name in archive.namelist() if name.lower().endswith('.msi')], [releases.PACKAGE_NAME])
            self.assertEqual(archive.read(releases.PACKAGE_NAME), media.read_bytes())
            metadata = json.loads(archive.read('BUILD-INFO.json'))['manual_endpoint_msi']
            self.assertEqual(metadata, proof['manual_endpoint_msi'])
            self.assertEqual(metadata['sha256'], approval['sha256'])
            self.assertNotIn(approval['server'].encode(), archive.read('BUILD-INFO.json'))
            self.assertIn((approval['sha256'] + '  ' + releases.PACKAGE_NAME).encode(), archive.read('SHA256SUMS.txt'))

    def test_unapproved_wrong_version_or_changed_msi_rejected(self):
        from guarddesk import endpoint_msi_release as releases
        media = self.root / 'manual.msi'
        media.write_bytes(b'inert test data')
        approval = self.manual_msi_approval(media)
        for records, version in [((), '0.4.130'), ((approval,), '0.4.112'), ((approval, approval), '0.4.111')]:
            with self.subTest(version=version), patch.object(releases, 'APPROVED_RELEASES', records), self.assertRaises(ValueError):
                approved_endpoint_msi(media, version)
        with patch.object(releases, 'APPROVED_RELEASES', (approval,)):
            for changed in (b'INERT TEST DATA', b'short'):
                media.write_bytes(changed)
                with self.assertRaises(ValueError):
                    approved_endpoint_msi(media, '0.4.111')

    def test_management_zip_contains_exact_same_cohort_downloads_at_package_root(self):
        from guarddesk import endpoint_msi_release as releases

        run, receipt, stage = self.package_fixture()
        build = json.loads(receipt.read_bytes())
        pin = '2' * 64
        build['signatures'] = {'publisher_sha256': pin}
        for name in ('GuardDesk.exe', 'GuardDeskAgent.exe', '_internal/GuardDeskMIS.exe', '_internal/GuardDeskService.exe'):
            executable = receipt.parent / 'product/GuardDesk' / name
            executable.parent.mkdir(exist_ok=True)
            executable.write_bytes(b'inert fixture')
            build['files'][name] = {'sha256': digest(executable)}
        build.update(endpoint_files={'agent.bin': '1' * 64})
        receipt.write_text(json.dumps(build), encoding='utf-8')
        pool = self.root / 'msi-downloads'
        pool.mkdir()
        approvals = {}
        for number in range(2):
            path = pool / f'{number}'
            path.mkdir()
            media = path / 'GuardDesk-Agent-0.4.111-x64.msi'
            media.write_bytes(f'inert fixture {number}'.encode('ascii'))
            record = {**self.manual_msi_approval(media), 'grant_sha256': str(number) * 64}
            approvals[releases.package_name(record)] = media, record
            (path / 'receipt.json').write_text(json.dumps({'site': record, 'artifact': media.name,
                                                         'timestamped': True, 'defender': {'passed': True}}))

        def compile_owned(args, **kwargs):
            self.assertIn('/resource:' + str(run / 'manual-endpoint-msi-downloads') + ',manual-endpoint-msi-downloads', args)
            self.assertNotIn(b'.msi', (run / 'center-files.txt').read_bytes())
            (run / 'GuardDeskCenterPrepare.exe').write_bytes(b'inert test helper')

        signer = Mock(publisher=pin, timestamp=True)
        signer.sign_build_file.return_value = {'tested': True}
        with patch('build_endpoint_msi.verify_handoff'), patch('endpoint_msi_contract.verify_package_site') as verify, \
                patch('management_package.subprocess.run', side_effect=compile_owned):
            candidate, proof = package(self.root, stage, run, receipt, '0.4.111', '001', os.environ.copy(), signer=signer,
                                       endpoint_msi_pool=pool)
        self.assertEqual(verify.call_count, 2)
        for call in verify.call_args_list:
            self.assertEqual(call.kwargs['runtime_files'], build['endpoint_files'])
        self.assertEqual(proof['manual_endpoint_msi_downloads']['count'], 2)
        with zipfile.ZipFile(candidate) as archive:
            self.assertIn('本包已包含核准的 Agent MSI。', archive.read('README-Management.txt').decode('utf-8-sig'))
            self.assertEqual(json.loads(archive.read(releases.DOWNLOAD_CATALOG)), [row for _, row in approvals.values()])
            self.assertEqual([name for name in archive.namelist() if name.endswith('.msi')], list(approvals))
            for name, (artifact, _) in approvals.items():
                self.assertEqual(archive.read(name), artifact.read_bytes())

    def test_different_artifact_for_same_site_blocks_even_when_file_digest_is_unique(self):
        from guarddesk import endpoint_msi_release as releases
        media = self.root / 'manual.msi'
        media.write_bytes(b'inert test data')
        approval = self.manual_msi_approval(media)
        second = {**approval, 'server': 'https://MANUAL.example/', 'bytes': 23, 'sha256': 'b' * 64}
        with patch.object(releases, 'APPROVED_RELEASES', (approval, second)), self.assertRaises(releases.ManualInstallerError):
            approved_endpoint_msi(media, approval['version'])
        second['server'] = 'https://another.example'
        with patch.object(releases, 'APPROVED_RELEASES', (approval, second)):
            self.assertEqual(approved_endpoint_msi(media, approval['version']), approval)

    def test_changed_msi_during_packaging_stops_before_passing_receipt(self):
        from guarddesk import endpoint_msi_release as releases
        run, receipt, stage = self.package_fixture()
        media = self.root / 'manual.msi'
        media.write_bytes(b'inert test data')
        approval = self.manual_msi_approval(media)
        def compile_and_replace(*args, **kwargs):
            (run / 'GuardDeskCenterPrepare.exe').write_bytes(b'inert test helper')
            media.write_bytes(b'INERT TEST DATA')
        with patch.object(releases, 'APPROVED_RELEASES', (approval,)), \
                patch('endpoint_msi_contract.verify_package_site'), \
                patch('management_package.subprocess.run', side_effect=compile_and_replace):
            with self.assertRaisesRegex(ValueError, 'approved release digest'):
                package(self.root, stage, run, receipt, '0.4.111', '001', os.environ.copy(), endpoint_msi=media)
        self.assertFalse((run / 'package.json').exists())

    def test_site_verification_failure_stops_packaging_before_compilation(self):
        from guarddesk import endpoint_msi_release as releases
        run, receipt, stage = self.package_fixture()
        media = self.root / 'manual.msi'
        media.write_bytes(b'inert test data')
        record = self.manual_msi_approval(media)
        with patch.object(releases, 'APPROVED_RELEASES', (record,)), \
                patch('endpoint_msi_contract.verify_package_site', side_effect=ValueError('site mismatch')), \
                patch('management_package.subprocess.run') as compiler:
            with self.assertRaisesRegex(ValueError, 'site mismatch'):
                package(self.root, stage, run, receipt, record['version'], '001', os.environ.copy(), endpoint_msi=media)
        compiler.assert_not_called()
        self.assertFalse(list(run.glob('*.zip')))
    def test_packaging_rechecks_baseline_contract_before_compiler(self):
        run,receipt,stage=self.package_fixture()
        (self.root/'CURRENT-BASELINE.json').write_text('{"version":"0.4.109","revision":"001"}')
        with patch('management_package.subprocess.run') as compiler:
            with self.assertRaisesRegex(ValueError,'baseline contract differs'):
                package(self.root,stage,run,receipt,'0.4.111','001',os.environ.copy())
        compiler.assert_not_called();self.assertFalse(list(run.glob('*.zip')))
    def test_lock_is_exclusive_and_released_after_error(self):
        with self.assertRaisesRegex(RuntimeError,'OWNED'):
            with build_lock(self.root):
                with self.assertRaisesRegex(ValueError,'Another'): 
                    with build_lock(self.root):pass
                raise RuntimeError('OWNED')
        with build_lock(self.root):pass
    def test_failed_command_stops_and_does_not_use_previous_receipt(self):
        run=self.root/'runtime/run';run.mkdir();report={'stages':[]}
        (self.root/'runtime/prior.json').write_text('{"passed":true}')
        p=Pipeline(self.root,run,Path(sys.executable),self.root,os.environ.copy(),report)
        with self.assertRaisesRegex(ValueError,'failed'):p.new('owned-failure','*.json',[sys.executable,'-c','raise SystemExit(7)'])
        self.assertFalse(report['stages'][0]['passed']);self.assertFalse((self.root/'dist').exists())
    def test_new_receipt_selection_rejects_zero_or_ambiguous(self):
        folder=self.root/'runtime';old=set(folder.glob('*.json'))
        with self.assertRaises(ValueError):one_new(folder,'*.json',old)
        for name in ('a.json','b.json'):(folder/name).write_text('{}')
        with self.assertRaises(ValueError):one_new(folder,'*.json',old)
    def test_passing_gate_requires_explicit_boolean(self):
        path=self.root/'runtime/a.json';path.write_text('{"passed":1}')
        with self.assertRaises(ValueError):passing(path)
    def test_publish_checks_hash_and_preserves_existing(self):
        candidate=self.root/'runtime/candidate.zip';candidate.write_bytes(b'OWNED')
        out=self.root/'dist/out.zip'
        with self.assertRaises(ValueError):publish(candidate,out,'0'*64)
        self.assertFalse(out.exists());publish(candidate,out,digest(candidate));self.assertEqual(out.read_bytes(),b'OWNED')
        with self.assertRaises(ValueError):publish(candidate,out,digest(candidate))
        self.assertEqual(out.read_bytes(),b'OWNED')
    def test_archive_tamper_and_traversal_fail(self):
        expected={'data.txt':hashlib.sha256(b'GOOD').hexdigest()}
        for kind in ('content','traversal','duplicate','sums'):
            path=self.root/('owned-'+kind+'.zip')
            with zipfile.ZipFile(path,'x') as z:
                z.writestr('data.txt',b'BAD' if kind=='content' else b'GOOD')
                z.writestr('SHA256SUMS.txt',b'' if kind=='sums' else (expected['data.txt']+'  data.txt\n').encode())
                if kind=='traversal':z.writestr('../escape',b'bad')
                if kind=='duplicate':z.writestr('DATA.TXT',b'GOOD')
            with self.subTest(kind=kind),self.assertRaises(ValueError):verify_zip(path,expected)
    def cache(self):
        origin=self.root/'origin';origin.mkdir();source=self.root/'source'
        (source/'native/remote/webrtc').mkdir(parents=True)
        (source/'owned.cpp').write_text('OWNED_SOURCE');lock={}
        (source/'native/remote/owned.cpp').write_text('OWNED_SOURCE')
        for kind in ('CMake','WebRTC','service'):
            folder=origin/kind;folder.mkdir();artifact=folder/'Release';artifact.mkdir()
            name='GuardDeskService.exe' if kind=='service' else 'owned.exe';(artifact/name).write_bytes(b'OWNED_BINARY')
            body={'passed':True,'sources':{'owned.cpp':digest(source/'owned.cpp')},'stages':[0,0] if kind=='service' else [{'exit':0}],
                'source_stable':True,'sources_stable':True,'revision':'owned','artifacts':{name:{'sha256':digest(artifact/name)}},'sha256':digest(artifact/name)}
            receipt=folder/'receipt.json';receipt.write_text(json.dumps(body));lock[kind]={'receipt':kind+'/receipt.json',
                'sha256':digest(receipt),'artifacts':kind+'/Release','revision':'owned'}
        return origin,lock
    def test_cache_is_explicit_and_no_copy_until_all_hashes_match(self):
        origin,lock=self.cache();(origin/'WebRTC/Release/owned.exe').write_bytes(b'TAMPER')
        with self.assertRaisesRegex(ValueError,'hash mismatch'):prepare(self.root,self.root/'source',origin,lock)
        self.assertFalse((self.root/'runtime/native-input-cache').exists())
    def test_cache_stale_source_and_receipt_are_rejected(self):
        origin,lock=self.cache();changed=copy.deepcopy(lock);changed['CMake']['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'receipt mismatch'):prepare(self.root,self.root/'source',origin,changed)
        (self.root/'source/owned.cpp').write_text('NEW_SOURCE')
        with self.assertRaisesRegex(ValueError,'source changed'):prepare(self.root,self.root/'source',origin,lock)
    def test_cache_escape_rejected(self):
        origin,lock=self.cache();lock['CMake']['receipt']='../CURRENT-BASELINE.json'
        with self.assertRaisesRegex(ValueError,'escaped'):prepare(self.root,self.root/'source',origin,lock)
    def test_cmd_is_ascii_crlf_and_runs_actual_help_from_other_directory(self):
        root=Path(__file__).resolve().parents[2];cmd=root/'Build-Management.cmd';raw=cmd.read_bytes()
        self.assertTrue(raw.isascii());self.assertNotIn(b'\x08',raw);self.assertNotIn(b'\n',raw.replace(b'\r\n',b''))
        for cp in (437,950,65001):
            command=f'chcp {cp}>nul & call "{cmd}" --help'
            result=subprocess.run('cmd.exe /d /s /c "'+command+'"',cwd=self.root,capture_output=True,timeout=60)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertIn(b'--version',result.stdout);self.assertNotIn(b'not recognized',result.stdout+result.stderr)
if __name__=='__main__':unittest.main()
