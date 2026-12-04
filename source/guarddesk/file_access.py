"""Ordinary file-open/read filters; legacy-compatible reserved policy rules.

These rules filter ordinary open/read observations only. They never change
Defender, application execution, file writes, upload evidence or warnings.
"""
import collections
import ctypes
import math
import ntpath
import os
import time
from .application_exclusions import validate_exclusions,process_path

PREFIX='@guarddesk:file-access:v1:'
PROCESS=PREFIX+'process:'
SERVICES=PREFIX+'include-services'
ALL_ACCESSES=PREFIX+'include-background'
INTERVAL=PREFIX+'interaction-seconds:'
ACCESS_SECOND = 'process_file_access_second'
ACCESS_BURST = 'process_file_access_burst'


def options(rules):
    programs=[];include=False;mode='interactive';seconds=30;interval_seen=False
    for value in rules:
        if value==SERVICES:include=True
        elif value==ALL_ACCESSES:
            if mode=='all':raise ValueError('文件存取記錄方式只能設定一次')
            mode='all'
        elif value.startswith(INTERVAL):
            raw=value[len(INTERVAL):]
            if interval_seen or not raw.isascii() or not raw.isdecimal() or str(int(raw))!=raw or not 5<=int(raw)<=600:raise ValueError('互動有效秒數須為 5～600 的整數，且只能設定一次')
            seconds=int(raw);interval_seen=True
        elif value.startswith(PROCESS):programs.append(value[len(PROCESS):])
        elif value.startswith('@guarddesk:file-access:'):raise ValueError('檔案讀取排除設定版本或格式不正確')
    validate_exclusions(programs,allow_directories=False)
    if any('{' in p or '}' in p for p in programs):raise ValueError('讀取排除程式請使用精確檔名或路徑，不使用使用者路徑模板')
    return {'exclude_services':not include,'exclude_processes':programs,'mode':mode,'interaction_seconds':seconds}


def background_path(path,image):
    """Exact known cache layouts, only ordinary access; no extension guesses."""
    from .file_exclusions import normalized_path
    if not isinstance(path,str) or not path:return False
    p=normalized_path(path);process=ntpath.basename(image).casefold() if isinstance(image,str) else ''
    # Explicit Windows/profile caches. A business document called History or
    # Cache elsewhere must survive. General policy exclusions still apply.
    if '\\appdata\\roaming\\microsoft\\windows\\themes\\' in p:return True
    if any(marker in p for marker in ('\\appdata\\local\\microsoft\\windows\\inetcache\\','\\appdata\\local\\microsoft\\windows\\webcache\\')):return True
    if process in ('chrome.exe','msedge.exe','brave.exe'):
        profiles=('\\google\\chrome\\user data\\','\\microsoft\\edge\\user data\\','\\bravesoftware\\brave-browser\\user data\\','\\edge_profile\\','\\chrome_profile\\')
        for marker in profiles:
            if marker not in p:continue
            tail=p.split(marker,1)[1].split('\\')
            if len(tail)>=2 and (tail[0]=='default' or tail[0].startswith('profile ')):
                name=tail[1]
                if name in ('history','history1','history-journal','cookies','network','cache','code cache','gpucache','session storage','local storage','sessions','preferences','secure preferences','visited links','web data','web data-journal'):return True
    return False


def shell_metadata_stream(path):
    if not isinstance(path,str) or path[-4:].lower()!='data':
        return False
    # Match the named stream on the leaf, never a regular .Metadata file,
    # its base document, or unrelated alternate streams.
    stream=ntpath.basename(path).partition(':')[2].lower()
    return stream.removeprefix('$').removesuffix(':$data')=='{3d0ce612-fdee-43f7-8aca-957bec0ccba0}.metadata'


def windows_explorer_image(image):
    return (isinstance(image, str) and bool(image)
            and process_path(image) == process_path(ntpath.join(os.environ.get('SystemRoot', r'C:\Windows'), 'explorer.exe')))


def windows_explorer(details):
    return details.get('process_identity_status') == 'creation_time_checked' and windows_explorer_image(details.get('process'))


def shell_shortcut_access(details):
    path = details.get('path')
    return (isinstance(path, str) and path[-4:].lower() == '.lnk'
            and details.get('source') == 'windows_etw_file_io'
            and details.get('evidence') in ('completed_native_read', 'completed_native_open')
            and windows_explorer(details))


def security_shortcut_access(kind, details):
    """Security 4656/4663 supply the image path and requested/used access mask."""
    event_id = {'file.open_requested':4656, 'file.opened':4663}.get(kind)
    if (event_id is None or details.get('source') != 'windows_security'
            or details.get('windows_event_id') != event_id or type(details.get('record_id')) is not int
            or details['record_id'] <= 0 or not isinstance(details.get('path'),str)
            or not details['path'].lower().endswith('.lnk') or not windows_explorer_image(details.get('process'))):
        return False
    try:
        mask = int(details['access_mask'],0)
    except (KeyError,TypeError,ValueError):
        return False
    return mask > 0 and not mask & ~0x120089


def reason(details,rules,settings=None):
    path=details.get('path','')
    if isinstance(path,str):
        drive,tail=ntpath.splitdrive(ntpath.normpath(path))
        if drive and (tail=='\\' or (drive.startswith('\\\\') and not tail)):return 'directory'
        if shell_metadata_stream(path):
            return 'shell_metadata_stream'
    if details.get('object_type')=='directory':return 'directory'
    if background_path(path,details.get('process')):return 'known_background_cache'
    settings=options(rules) if settings is None else settings
    if details.get('process_identity_status')=='creation_time_checked':
        if settings['exclude_services'] and type(details.get('process_session_id')) is int and details['process_session_id']==0:return 'noninteractive_service'
        image=details.get('process')
        if isinstance(image,str) and image:
            image=process_path(image)
            base=process_path(os.environ.get('ProgramFiles',r'C:\Program Files')+r'\GuardDeskPilot')
            if image in (base+r'\usbcontrol\guarddesk.exe',base+r'\updater\guarddesk.exe'):return 'guarddesk_component'
            for rule in settings['exclude_processes']:
                if (image==process_path(rule) if ntpath.basename(rule)!=rule else ntpath.basename(image)==rule.casefold()):return 'excluded_process'
    return None


def excluded_event(kind,severity,details,rules):
    return kind=='file.opened' and severity=='info' and reason(details,rules) is not None


def attributes(path):
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.GetFileAttributesW.argtypes=[ctypes.c_wchar_p];api.GetFileAttributesW.restype=ctypes.c_uint32
    value=api.GetFileAttributesW(path)
    return None if value==0xffffffff else value


class Filter:
    def __init__(self,context=None):
        self.cache=collections.OrderedDict();self.window=0;self.queries=0;self.context=context
        self.rules_snapshot=None;self.settings=None
        self.profiles_root=ntpath.normcase(ntpath.join(os.environ.get('SystemDrive','C:')+'\\','Users'))

    def policy_options(self,rules):
        # One immutable policy snapshot per collector, not a path/event cache.
        # Compare contents so in-place MIS changes and explicit clears apply on
        # the very next observation. Invalid replacements never poison a cache.
        snapshot=tuple(rules)
        if snapshot!=self.rules_snapshot:
            settings=options(snapshot)
            self.rules_snapshot=snapshot;self.settings=settings
        return self.settings

    def capture_open_context(self,details,rules,occurred):
        settings = self.policy_options(rules)
        if self.context is not None and settings['mode'] == 'interactive':
            why, context = self.context.classify(details,occurred,settings['interaction_seconds'])
            if why is None:
                details.update(context)

    def check(self,details,rules,occurred=None):
        if details.get('process_id')==os.getpid():return 'collector_self'
        if shell_shortcut_access(details):return 'shell_shortcut'
        settings=self.policy_options(rules)
        why=reason(details,rules,settings)
        if why:return why
        evidence = details.get('evidence')
        identified = details.get('process_identity_status') == 'creation_time_checked'
        image = details.get('process')
        if evidence == 'completed_native_open' and windows_explorer(details):
            return 'shell_open_without_read'
        if self.context is not None and settings['mode']=='interactive':
            if '_interaction_key' not in details:
                why,context=self.context.classify(details,occurred if occurred is not None else time.time(),settings['interaction_seconds'])
                session = details.get('process_session_id')
                if (why == 'context_unavailable' and evidence == 'completed_native_read' and
                        identified and image and type(session) is int and session > 0):
                    details['interaction'] = 'unconfirmed'
                elif why:
                    return why
                else:
                    details.update(context)
        else:details['interaction']='not_assessed'
        if details.get('object_type')=='file':return None
        path=details['path']
        # Directory listing can also return bytes. For the local profiles
        # root use the bounded attribute check below when ETW omitted its type.
        if evidence=='completed_native_read':
            if ntpath.normcase(path).rstrip('\\')!=self.profiles_root:
                details['object_type']='file'
                return None
        if path.startswith('\\\\'):return 'object_type_unconfirmed'
        now=time.monotonic()
        while self.cache and now-next(iter(self.cache.values()))[0]>2:self.cache.popitem(last=False)
        cached=self.cache.get(path)
        if cached is not None:value=cached[1]
        else:
            if now-self.window>=1:self.window=now;self.queries=0
            if self.queries>=64:return 'type_query_budget'
            self.queries+=1
            try:value=attributes(path)
            except OSError:value=None
            self.cache[path]=(now,value)
            while len(self.cache)>512:self.cache.popitem(last=False)
        if value is None:return 'object_type_unconfirmed'
        if value&0x10:return 'directory'
        details['object_type']='file';details['object_type_evidence']='post_event_attributes'
        return None


class OpenReducer:
    """Consolidate native opens associated with the same input generation.

    One logical open per (process birth, path, session logon, last-input tick).
    New input and a new native open remain a separate observation. No inference
    merges different processes/files, and a trace gap discards all associations.
    """
    def __init__(self):self.seen=collections.OrderedDict();self.merged=0
    def gap(self):self.seen.clear()
    def admit(self,details):
        interaction=details.pop('_interaction_key',None)
        if interaction is None:return True
        born=details.get('process_created')
        if type(born) not in (int,float):return True
        key=(details['process_id'],born,ntpath.normcase(details['path']),tuple(interaction))
        now=time.monotonic()
        read = details.get('evidence') == 'completed_native_read'
        while self.seen and now-next(iter(self.seen.values()))[0]>600:self.seen.popitem(last=False)
        if key in self.seen:
            _, previous_read = self.seen.pop(key)
            if previous_read or not read:
                self.seen[key] = (now,previous_read)
                self.merged += 1
                return False
        self.seen[key]=(now,read)
        while len(self.seen)>4096:self.seen.popitem(last=False)
        details['deduplication']='process_file_input_generation'
        return True


def access_identity(details):
    """Fields shared by ordinary native reads with no confirmed user interaction."""
    pid, born = details.get('process_id'), details.get('process_created')
    session, image = details.get('process_session_id'), details.get('process')
    path, user = details.get('path'), details.get('user')
    if (details.get('source') == 'windows_etw_file_io'
            and details.get('process_identity_status') == 'creation_time_checked'
            and type(pid) is int and pid > 0 and type(born) in (int, float) and math.isfinite(born)
            and type(session) is int and session >= 0 and isinstance(image, str) and image
            and isinstance(path, str) and path and (user is None or isinstance(user, str))
            and details.get('interaction') in ('unconfirmed', 'not_assessed')
            and details.get('evidence') in ('completed_native_read', 'completed_native_open')):
        return (pid, born, session, image, path, user, details['evidence'], details['interaction'])
    return None


def summarize_access(parts):
    """Each part is one occupied wall-clock second of this verified observation."""
    first, start, _, _ = parts[0]
    count = sum(part[3] for part in parts)
    first = dict(first, deduplication=ACCESS_SECOND if len(parts)==1 else ACCESS_BURST)
    if count > 1:
        first = dict(first, access_observations=count, last_access_observed=parts[-1][2])
    return first, start


class AccessBursts:
    """Count separate native opens without claiming how many times a person opened a file."""
    window = 1.0
    capacity = 128

    def __init__(self, emit, clock=time.monotonic, *, retain_seconds=False):
        self.emit = emit
        self.retain_seconds = retain_seconds
        self.clock = clock
        self.pending = collections.OrderedDict()

    def finish(self, key):
        seconds, _ = self.pending[key]
        parts = [seconds[s] for s in sorted(seconds)]
        first, start = summarize_access(parts)
        if len(parts) > 1 and self.retain_seconds:
            self.emit(first, start, kind='file.opened', access_parts=parts)
        else:
            self.emit(first, start, kind='file.opened')
        del self.pending[key]

    def tick(self, force=False):
        now = self.clock()
        while self.pending:
            key = next(iter(self.pending))
            if not force and self.pending[key][-1] > now:
                break
            self.finish(key)

    def add(self, details, occurred):
        key = access_identity(details)
        if key is None:
            self.emit(details, occurred, kind='file.opened')
            return
        group = self.pending.get(key)
        now = self.clock()
        second = math.floor(occurred)
        if group:
            parts, deadline = group
            earliest = min(occurred, parts[min(parts)][1])
            latest = max(occurred, parts[max(parts)][2])
            if now < deadline and latest - earliest < self.window:
                first, start, last, count = parts.get(second, (details, occurred, occurred, 0))
                parts[second] = (details if occurred < start else first, min(start, occurred), max(last, occurred), count+1)
                return
            self.finish(key)
        if len(self.pending) >= self.capacity:
            self.finish(next(iter(self.pending)))
        self.pending[key] = ({second: (details, occurred, occurred, 1)}, now + self.window)
