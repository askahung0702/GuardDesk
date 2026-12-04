'use strict';
const todayTaipei=()=>new Date(Date.now()+8*3600000).toISOString().slice(0,10);
const nextTaipeiDay=day=>new Date(new Date(day+'T00:00:00+08:00').getTime()+86400000+8*3600000).toISOString().slice(0,10);
let auditCategory='',auditKind='',auditStart=todayTaipei()+'T00:00',auditEnd=nextTaipeiDay(todayTaipei())+'T00:00';
let auditDateMode='today',auditDefaultDay=todayTaipei();
// The event label catalog also describes historical and incomplete evidence.
// Keep it for rows/exports, but do not advertise every label as a current action.
let auditAdvancedActions=false;
const auditSupplementalActions=new Set([
  'file.open_requested','file.delete_requested','file.rename_from','file.rename_to',
  'web.upload_gap','file.modified','file.web_handoff'
]);
const executableAccessLabels=new Map([
  ['file.opened','執行檔存取（開啟／讀取）'],
  ['file.open_requested','執行檔開啟請求（歷史）']
]);
function auditActionLabel(kind,category){
  if(category==='applications'&&executableAccessLabels.has(kind))return executableAccessLabels.get(kind);
  return kinds[kind]||kind;
}
function auditActionMatches(kind,category){
  if(!category)return true;
  if(category==='documents')return kind.startsWith('file.')||kind.startsWith('web.upload_');
  if(category==='applications'&&executableAccessLabels.has(kind))return true;
  const prefix={applications:'application.',web:'web.',uploads:'web.upload_',files:'file.',remote:'remote.'}[category];
  return !!prefix&&kind.startsWith(prefix);
}
function auditActionOptions(category,selected,advanced=false){
  const eligible=Object.keys(kinds).filter(k=>auditActionMatches(k,category));
  const option=k=>`<option value="${esc(k)}" ${selected===k?'selected':''}>${esc(auditActionLabel(k,category))}</option>`;
  let html='<option value="">全部操作</option>';
  const regular=eligible.filter(k=>!auditSupplementalActions.has(k));
  if(category==='documents'){
    for(const [prefix,label] of [['file.','檔案操作'],['web.upload_','網站上傳階段']]){
      const items=regular.filter(k=>k.startsWith(prefix));
      if(items.length)html+=`<optgroup label="${label}">${items.map(option).join('')}</optgroup>`;
    }
  }else html+=regular.map(option).join('');
  const supplemental=eligible.filter(k=>auditSupplementalActions.has(k)&&(advanced||selected===k));
  // Pin an existing selection when collapsing; never silently broaden a query.
  if(supplemental.length)html+=`<optgroup label="${advanced?'歷史／進階證據':'目前查詢（歷史／進階）'}">${supplemental.map(option).join('')}</optgroup>`;
  return html;
}
function auditActionField(){
  const extra=Object.keys(kinds).some(k=>auditSupplementalActions.has(k)&&auditActionMatches(k,auditCategory));
  return `<div class="audit-action-filter"><select name="kind" aria-label="操作類型">${auditActionOptions(auditCategory,auditKind,auditAdvancedActions)}</select>${extra?`<label class="audit-action-extra"><input type="checkbox" data-audit-advanced-actions ${auditAdvancedActions?'checked':''}>歷史／進階動作</label>`:''}</div>`;
}
document.addEventListener('change',event=>{
  if(!event.target.matches('[data-audit-advanced-actions]'))return;
  auditAdvancedActions=event.target.checked;
  const select=event.target.closest('form').querySelector('[name=kind]');
  select.innerHTML=auditActionOptions(auditCategory,select.value,auditAdvancedActions);
});
const documentProgramNames=new Map([
  ['winword.exe','Microsoft Word'],['excel.exe','Microsoft Excel'],['powerpnt.exe','Microsoft PowerPoint'],
  ['pdfxedit.exe','PDF-XChange Editor'],['acrord32.exe','Adobe Acrobat Reader'],['acrobat.exe','Adobe Acrobat'],
  ['chrome.exe','Google Chrome'],['msedge.exe','Microsoft Edge'],['firefox.exe','Firefox'],
  ['swriter.exe','LibreOffice Writer'],['soffice.bin','LibreOffice'],['soffice.exe','LibreOffice'],
  ['notepad.exe','記事本'],['explorer.exe','Windows 檔案總管']
]);
function documentProgramCell(e){
  const d=e.details||{}, path=typeof d.process==='string'?d.process:'';
  if(!e.kind.startsWith('file.'))return esc(path||(d.process_id?'PID '+d.process_id+'（程式身分未確認）':'—'));
  const name=path.split(/[\\/]/).pop(), base=name.toLowerCase();
  let label=documentProgramNames.get(base)||name||'程式未確認', note='';
  if((e.kind==='file.opened'||e.kind==='file.open_requested')&&(!name||base==='explorer.exe')){
    const target=d.source_path||d.path||'';
    label=/\.docx$/i.test(target)?'Word 文件 · 開啟程式未確認':'開啟程式未確認';
    if(name)note='觀察到 Windows 檔案總管存取';
  }
  if(!name&&d.process_id)note='PID '+d.process_id;
  return `<span data-process-path="${esc(path)}" title="${esc(path)}">${esc(label)}</span>${note?'<small>'+esc(note)+'</small>':''}`;
}
function groupedAuditRows(rows, columns, renderRow) {
  const groups=[], active=new Map();
  for(const e of rows){
    const d=e.details||{};
    let identity, gap=false, access=false;
    if(auditSort==='occurred' && e.device_id && e.kind==='agent.audit_gap' && (d.reason||d.channel)){
      gap=true;
      identity=[e.device_id,e.kind,e.severity,d.source,d.reason,d.channel,d.root];
    }else if(auditSort==='occurred' && e.device_id && e.kind.startsWith('web.upload_') && d.source==='browser_webrequest' && d.upload_id){
      identity=[e.device_id,'upload',d.browser,d.user,d.upload_id];
    }else if(e.device_id && e.kind==='file.opened' && auditCategory==='documents' && e.severity==='info' && d.source==='windows_etw_file_io' &&
        d.process_identity_status==='creation_time_checked' && d.process && Number.isInteger(d.process_id) &&
        Number.isFinite(d.process_created) && Number.isInteger(d.process_session_id) && d.path &&
        ['completed_native_read','completed_native_open'].includes(d.evidence) &&
        ['unconfirmed','not_assessed'].includes(d.interaction) && !d.access_observations){
      access=true;
      identity=[e.device_id,e.kind,e.severity,d.process_id,d.process_created,d.process_session_id,d.process,d.user,d.path,d.evidence,d.interaction,Math.floor(e.occurred)];
    }
    const key=identity && JSON.stringify(identity);
    let group=key && active.get(key);
    if(!group || (gap && Math.abs(e.occurred-group.rows[0].occurred)>60)){
      group={rows:[],gap,access};groups.push(group);
      if(key)active.set(key,group);
    }
    group.rows.push(e);
  }
  return groups.map(({rows:items,gap,access})=>{
    const e=items[0];
    if(items.length===1 || access)return renderRow(e);
    const times=items.map(item=>item.occurred);
    const label=gap?'缺漏警示':'網站檔案上傳';
    const reason=gap?(e.details.reason||e.details.channel):[...new Set(items.map(item=>kinds[item.kind]||item.kind))].join('、');
    const summary=`${esc(e.device_name)} · ${label} · 本頁 ${items.length} 筆 · ${date(Math.min(...times))} ～ ${date(Math.max(...times))} · ${esc(reason)}`;
    return `<tr><td colspan="${columns}"><details data-audit-evidence-group><summary>${summary}</summary><table class="detailed-audit" aria-label="${label}原始紀錄"><tbody>${items.map(renderRow).join('')}</tbody></table></details></td></tr>`;
  }).join('');
}
// End audit action catalog.
Object.assign(kinds,{'web.upload_started':'網站檔案上傳請求','web.upload_response':'上傳請求收到 HTTP 回應','web.upload_failed':'上傳連線失敗','web.upload_redirected':'上傳請求轉址','web.upload_interrupted':'未觀察到上傳結束','web.upload_gap':'網站上傳稽核缺漏'});
Object.assign(kinds,{'file.web_handoff':'檔案交付網站（原生研究版）','file.written':'檔案寫入','file.saved':'文件儲存'});
const uploadLabels={request_observed:'已觀察到檔案請求',http_response_completed:'HTTP 回應完成；網站是否保存未知',network_failed:'網路傳送失敗',completion_not_observed:'未觀察到完成'};
function uploadNotice(){return '<div class="notice"><strong>網站檔案上傳稽核 · 擴充 0.5.0／免設定部署需 0.4.59</strong><p>被動記錄 Chrome／Edge 實際上傳請求提供的檔案完整路徑、目的網址、使用者與時間。管理中心 0.4.59 起沿用既有 Server 位址自動準備擴充發布；既有端點自一般／原生元件 0.4.59 起，可經集中派送接收擴充部署設定。新裝端點完成註冊後，請核對中心的擴充部署設定與瀏覽器連線狀態。集中更新由既有受保護原生工作處理相同簽署授權；保留公司既有憑證。仍需等待瀏覽器接受並回報擴充實際連線。一般瀏覽紀錄仍免擴充。完整路徑僅採瀏覽器直接提供的證據，不以讀檔＋瀏覽時間猜測。混合表單若僅提供檔名，會標示「檔名候選關聯」，不代表已確認完整來源檔案；僅選取而未送出不記為上傳。File／ArrayBuffer／切片若保留選檔物件關聯，可列為「頁面 metadata 候選」，沒有完整路徑且頁面能干擾；多筆相同請求、Worker、串流、重新編碼及 WebSocket 可能無法識別。HTTP 2xx 不代表網站已成功保存檔案；此功能不阻擋上傳、不收集檔案內容。</p>'+(user.role==='admin'?'<button type="button" class="secondary" data-browser-package>下載企業擴充部署套件</button><button type="button" class="secondary" data-browser-publication>擴充部署狀態／進階設定</button>':'')+'</div>';}
function uploadAuditTable(rows){return `<div class="table-wrap"><table class="detailed-audit"><thead><tr>${auditSortHeader('occurred','時間（台北）')}${auditSortHeader('device','端點／使用者')}${auditSortHeader('kind','上傳狀態')}${auditSortHeader('upload_path','本機來源完整路徑')}${auditSortHeader('url','目的網址')}<th></th></tr></thead><tbody>${groupedAuditRows(rows,6,e=>`<tr><td>${date(e.occurred)}</td><td>${esc(e.device_name)}<small>${esc(e.details.user||'來源未提供')}</small></td><td>${esc(kinds[e.kind]||e.kind)}<small>${e.details.correlation==='page_body_metadata_candidate'?'頁面 metadata 候選；完整路徑未提供 · ':e.details.correlation==='selected_filename_candidate'?'檔名候選關聯；完整路徑未提供 · ':''}${esc(uploadLabels[e.details.outcome]||e.details.reason||'')}${e.details.status_code?' · HTTP '+esc(e.details.status_code):''}</small></td><td class="full-path">${esc(e.details.source_path||e.details.file_name||'瀏覽器未提供')}<small>${['filename_only','selected_filename_match','page_body_metadata_candidate'].includes(e.details.path_evidence)?'只有檔名，非完整路徑':''}${e.details.files_truncated?' · 檔案／路徑資料超過上限':''}</small></td><td class="full-path">${esc(e.details.url||'—')}${e.details.site_origin?'<small>發起網站：'+esc(e.details.site_origin)+'</small>':''}${e.details.url_truncated?'<small>網址過長；僅保留網站來源</small>':''}</td><td><button class="text-button" data-action="event" data-id="${e.id}">明細</button></td></tr>`)}</tbody></table></div>`;}
Object.assign(kinds,{'application.started':'應用程式啟動','application.stopped':'應用程式停止','application.blocked':'應用程式已阻擋','application.audit_would_block':'應用程式觀察模式命中','file.moved':'文件移動','file.renamed':'文件重新命名','web.page_title':'網頁標題','remote.requested':'遠端協助請求','remote.approved':'使用者同意遠端協助','remote.closed':'遠端協助結束','remote.permission_changed':'遠端人員授權異動'});
Object.assign(fieldNames,{application_audit:'應用程式啟停稽核',application_audit_exclusions:'啟停日誌排除清單',application_control:'應用程式管制'});
moduleGuides.appcontrol={short:'記錄程式啟停，使用黑／白名單及 MSI 安裝限制。',example:'黑名單可指定程式路徑或 SHA-256；先在測試端點驗證後再指派到群組。',scope:'機器層 AppLocker EXE／MSI 控制；個人指派不適用。MSI 限制不涵蓋所有 EXE／Store 安裝。',note:'須更新管理員背景工作。既有公司 AppLocker 規則會拒絕覆寫，交由 MIS 核對。白名單仍保留 Windows、Program Files 及管理員維運入口。',audience:'群組或端點'};
moduleGuides.apps={short:'記錄程式啟動／停止，可由 MIS 排除指定程式日誌。',example:'將 conhost.exe、docker.exe 加入排除清單，或填完整路徑限縮範圍；其他程式照常記錄。',scope:'只影響一般啟停日誌，不會禁止程式執行；阻擋、安全告警與檔案事件保留。',note:'原生收集元件須更新至 0.4.27 才能在來源停收；Server 先過濾新到達事件。應用程式執行管制另有獨立模組，不會由此覆寫。',audience:'全部端點、群組或單一端點'};
function applicationRuleRow(r={name:'',collection:'Exe',type:'path',value:''}){return `<tr class="application-rule"><td><input class="app-name" aria-label="程式規則名稱" value="${esc(r.name)}" required maxlength="120"></td><td><select class="app-collection" aria-label="程式類別"><option value="Exe" ${r.collection==='Exe'?'selected':''}>EXE 執行檔</option><option value="Msi" ${r.collection==='Msi'?'selected':''}>MSI 安裝檔</option></select></td><td><select class="app-type" aria-label="比對方式"><option value="path" ${r.type==='path'?'selected':''}>路徑</option><option value="sha256" ${r.type==='sha256'?'selected':''}>AppLocker SHA-256</option></select></td><td><input class="app-value" aria-label="程式規則目標" value="${esc(r.value)}" required placeholder="C:\\Apps\\app.exe 或 SHA-256"></td><td><button type="button" class="text-button" data-app-remove>移除</button></td></tr>`;}
function applicationAuditFields(p){return `<label class="toggle-label">記錄應用程式啟動／停止<input name="application_audit" type="checkbox" ${p.application_audit?'checked':''}></label><p class="help">記錄使用者、程式完整路徑、PID、父程式及 Windows 事件時間；不收集可能含密碼的命令列。需管理員背景工作及 Windows Process Creation／Termination 稽核。</p><label>一般程式停止紀錄<select name="application_stop_mode"><option value="all">記錄所有程式停止</option><option value="selected" ${p.application_stop_mode==='selected'?'selected':''}>僅記錄指定程式停止</option></select></label><label>記錄停止的指定程式（每行一個檔名或完整路徑）<textarea name="application_stop_programs" rows="3">${esc((p.application_stop_programs||[]).join('\n'))}</textarea></label><p class="help">選擇「僅記錄指定程式停止」並留空可只記錄啟動。下方啟停排除清單優先，程式阻擋與安全警示仍保留。</p><label>不記錄啟動／停止的程式（每行一個）<textarea name="application_audit_exclusions" rows="4" placeholder="conhost.exe&#10;docker.exe">${esc((p.application_audit_exclusions||[]).join('\n'))}</textarea></label><button class="secondary" type="button" data-app-exclusion-preset>＋ 加入 conhost.exe、docker.exe</button><p class="help">由 MIS 決定，可套用全部端點、群組或單一電腦；最多 100 項。填檔名會排除所有路徑下的同名程式；填完整 Windows 程式路徑可限縮範圍；資料夾路徑須以反斜線結尾，會排除其下含子資料夾的 .exe／.com。預設包含 C:&#92;Windows&#92;System32&#92;，可由 MIS 移除；不含 SysWOW64。不支援萬用字元、磁碟根目錄、網路資料夾、環境變數或命令參數。只省略一般啟停事件，不會禁止程式執行；程式阻擋、異常告警、檔案與外發日誌保留。Server 0.4.27 起過濾新到達事件，精確檔名／程式路徑的原生來源停收需 0.4.27；資料夾排除需更新原生元件到含此功能的新版並取得策略，舊元件先由新中心過濾新到達紀錄；既有歷史保留。</p>`;}
function applicationControlFields(p){const c=p.application_control||{enabled:false,mode:"denylist",block_msi:false,rules:[]};return `<label class="toggle-label">啟用應用程式管制<input name="app_control_enabled" type="checkbox" ${c.enabled?'checked':''}></label><label>管制方式<select name="app_control_mode"><option value="denylist" ${c.mode==='denylist'?'selected':''}>黑名單 — 禁止下列程式</option><option value="allowlist" ${c.mode==='allowlist'?'selected':''}>白名單 — 核准清單加上系統／已安裝程式基準</option></select></label><label class="toggle-label">禁止一般員工執行 MSI／MSP 安裝<input name="app_block_msi" type="checkbox" ${c.block_msi?'checked':''}></label><p class="help">此選項保留 Administrators／SYSTEM 安裝權；EXE 安裝程式須另加黑名單或採白名單。Store／MSIX、腳本與本機管理員防繞過尚不在此管制範圍。</p><div class="table-wrap"><table><thead><tr><th>名稱</th><th>類別</th><th>比對</th><th>完整路徑／雜湊</th><th></th></tr></thead><tbody id="application-rules">${c.rules.map(applicationRuleRow).join('')}</tbody></table></div><button class="secondary" type="button" data-app-add>＋ 新增程式規則</button><p class="help">路徑也可用 *\\app.exe；改名可避開檔名規則，需固定檔案時請用 AppLocker SHA-256（以 app-file-info 取得，不能直接貼一般 Get-FileHash 的結果）。黑名單規則包含管理員，請勿封鎖維運工具。套用成功須另做實際啟動測試；不會強制結束已開啟的程式。</p>`;}
function auditQuery(csv=false){const selected=page==='audit';const q=new URLSearchParams({q:selected?search:'',severity:selected?severity:'',device:selected?auditDevice:'',category:selected?auditCategory:'',kind:selected?auditKind:'',offset:String(csv?0:selected?offset:0),limit:csv?'5000':'50'});for(const [key,value] of [['start',auditStart],['end',auditEnd]])if(selected&&value)q.set(key,String(new Date(value+':00+08:00').getTime()/1000));if(selected&&auditPerson!==null){q.set('person_filter','1');q.set('person',auditPerson);q.set('file_action',auditReportAction);}if(selected&&auditReportDevice!==null&&auditReportDevice===auditDevice)q.set('file_action',auditReportAction);if(selected&&auditEndExclusive)q.set('end_exclusive','1');if(selected){q.set('sort',auditSort);q.set('direction',auditSortDirection);}return q.toString();}
function detailRows(e){const d=e.details;return [['事件',auditActionLabel(e.kind,page==='audit'?auditCategory:'')],['發生時間（台北）',date(e.occurred)],['中心接收時間（台北）',date(e.received)],['端點',e.device_name],['使用者／人員',d.user||d.operator||d.actor||'來源未提供'],['程式完整路徑',d.process||((e.kind.startsWith('application.'))?d.path:'')||'來源未提供'],['來源／文件完整路徑',d.source_path||d.path||'—'],['檔名（只有候選時無完整路徑）',d.file_name||'—'],['移動／重新命名目的地',d.destination_path||'—'],['發起網站',d.site_origin||'—'],['網站網域',d.domain||'—'],['實際請求網址',d.url||'—'],['網頁標題',d.title||'來源未提供'],['上傳關聯編號',d.upload_id||'—'],['上傳結果',uploadLabels[d.outcome]||d.outcome||'—'],['HTTP 狀態',d.status_code||'—'],['回應／轉址網址',d.response_url||d.redirect_url||'—'],['檔案清單與路徑證據',d.files?JSON.stringify(d.files):'—'],['瀏覽器／設定檔',[d.browser,d.profile].filter(Boolean).join(' / ')||'來源未提供'],['PID／父 PID',[d.process_id,d.parent_process_id].filter(Boolean).join(' / ')||'—'],['觀察來源／關聯依據',[d.source,d.correlation].filter(Boolean).join(' / ')||'—']];}
function eventDescription(e){return `${level(e.severity)}<div class="event-details">${detailRows(e).map(([k,v])=>`<div class="key-row"><span>${esc(k)}</span><strong class="full-path">${esc(v)}</strong></div>`).join('')}</div><details><summary>原始事件與稽核雜湊</summary><pre>${esc(JSON.stringify(e,null,2))}</pre></details>`;}
function detailedAudit(){const rows=events.items;const tabs=[['','全部'],['applications','應用程式'],['web','網頁瀏覽'],['uploads','網站檔案上傳'],['documents','文檔操作'],['remote','遠端協助']];return heading('DETAILED AUDIT','詳細日誌','日誌通常約每 5 秒回傳；預設台北當天、每頁最多 50 筆；點擊欄名切換整份結果的排序；預設依發生時間由新到舊。無關鍵字且預設排序的第一頁每 15 秒更新；編輯條件時暫停。','<button class="secondary" data-action="integrity">驗證稽核鏈</button>')+auditPersonNotice()+`<div class="section-tabs">${tabs.map(([v,n])=>`<button data-audit-category="${v}" class="${auditCategory===v?'active':''}">${n}</button>`).join('')}</div>${auditCategory==='web'?browserAuditNotice():auditCategory==='uploads'?uploadNotice():auditCategory==='documents'?documentAuditNotice():''}${['documents','uploads'].includes(auditCategory)?documentDiagnosticsButton():''}<section class="card"><form id="search-form" class="toolbar audit-toolbar">${endpointSearchField('audit-device','device',auditDevice,{allowAll:true})}<input name="q" aria-label="搜尋事件" placeholder="帳號、程式、文件路徑或網址" value="${esc(search)}">${auditActionField()}<select name="severity" aria-label="風險等級"><option value="">所有等級</option>${['info','warning','critical'].map(s=>`<option value="${s}" ${severity===s?'selected':''}>${{info:'一般',warning:'注意',critical:'高風險'}[s]}</option>`).join('')}</select><label>起始（台北）<input name="start" type="datetime-local" value="${auditStart}"></label><label>結束（台北，不含此刻）<input name="end" type="datetime-local" value="${auditEnd}"></label><button class="secondary">搜尋</button><button type="button" class="secondary" data-query-clear>清除關鍵字</button><button type="button" class="secondary" data-audit-today>今天</button><button type="button" class="secondary" data-audit-all-dates>全部日期</button><button type="button" class="secondary" data-action="csv">匯出 CSV</button></form>${auditCategory==='web'?browserAuditTable(rows):auditCategory==='uploads'?uploadAuditTable(rows):`<div class="table-wrap"><table class="detailed-audit"><thead><tr>${auditSortHeader('occurred','發生時間（台北）')}${auditSortHeader('device','端點／使用者')}${auditSortHeader('kind','操作')}${auditSortHeader('process','應用程式')}${auditSortHeader('path','文件完整路徑／網址')}${auditSortHeader('destination','目的地／網頁標題')}<th></th></tr></thead><tbody>${groupedAuditRows(rows,7,e=>`<tr><td>${date(e.occurred)}<small>接收 ${date(e.received)}</small></td><td>${esc(e.device_name)}<small>${esc(e.details.user||e.details.operator||e.details.actor||'來源未提供')}</small></td><td>${esc(auditActionLabel(e.kind,auditCategory))}<small>${level(e.severity)}</small>${documentEvidence(e)}</td><td class="full-path">${documentProgramCell(e)}</td><td class="full-path">${esc(e.details.source_path||e.details.path||(e.details.correlation==='page_body_metadata_candidate'?e.details.file_name:'')||e.details.url||e.details.domain||'—')}${e.kind.startsWith('web.upload_')&&(e.details.source_path||e.details.correlation==='page_body_metadata_candidate')?'<small>目的網址：'+esc(e.details.url||'來源未提供')+'</small>':''}</td><td class="full-path">${esc((e.kind==='file.web_handoff'?e.details.site_origin:e.details.destination_path||e.details.title)||'—')}</td><td><button class="text-button" data-action="event" data-id="${e.id}">明細</button></td></tr>`)}</tbody></table></div>`}${events.query_pending?'<div class="empty" data-query-empty>正在準備查詢結果…</div>':!rows.length?empty('沒有符合的日誌',auditCategory==='uploads'?'需啟用網站檔案上傳稽核、設定企業發布來源並等待 Chrome／Edge 擴充 0.5.0 連線。僅讀取檔案或選取後未送出不會視為上傳。':auditCategory==='web'?'請更新一般 Agent 至 0.4.12，啟用網址稽核並重新開啟一般網頁。免安裝擴充；無痕／未保存的紀錄不涵蓋。':'可調整分類、端點、操作與時間範圍。'):''}<div class="pagination"><span>共 ${events.total} 筆</span><button class="secondary" data-action="prev" ${offset===0?'disabled':''}>上一頁</button><button class="secondary" data-action="next" ${offset+rows.length>=events.total?'disabled':''}>下一頁</button></div></section><p class="help">0.4.24 起不再保存新的檔案內容或屬性變更；既有歷史紀錄保留供查詢。未安裝的收集器不會產生日誌。目錄通知不提供使用者／程式時明確標示缺少；跨磁碟移動不能僅憑新增＋刪除斷定目的地。網址敏感憑證參數會遮蔽。</p>`;}
document.addEventListener('click',async e=>{const category=e.target.closest('[data-audit-category]');if(category){auditCategory=category.dataset.auditCategory;const fields=auditCategory==='web'?['occurred','device','user','browser','title','url']:auditCategory==='uploads'?['occurred','device','kind','upload_path','url']:['occurred','device','kind','process','path','destination'];if(!fields.includes(auditSort)){auditSort='occurred';auditSortDirection='desc';}if(!['files','documents'].includes(auditCategory)){auditReportDevice=null;auditPerson=null;}auditKind='';offset=0;await refresh();}if(e.target.closest('[data-claude-temp-preset]')){
    const field=e.target.closest('form').querySelector('[name=file_excludes]');
    if(field.disabled)return;
    const rule=String.raw`C:\Users\{user}\.claude.json.tmp.*`;
    const lines=field.value.split('\n').map(s=>s.trim()).filter(Boolean);
    if(!lines.some(s=>s.toLowerCase()===rule.toLowerCase()))lines.push(rule);
    field.dataset.literalRules=JSON.stringify(JSON.parse(field.dataset.literalRules||'[]').filter(s=>s.toLowerCase()!==rule.toLowerCase()));
    field.value=lines.join('\n');field.dispatchEvent(new Event('input',{bubbles:true}));
  }if(e.target.closest('[data-app-exclusion-preset]')){const form=e.target.closest('form'),field=form.querySelector('[name=application_audit_exclusions]'),lines=field.value.split('\n').map(v=>v.trim()).filter(Boolean);for(const name of ['conhost.exe','docker.exe'])if(!lines.some(v=>v.toLowerCase()===name))lines.push(name);field.value=lines.join('\n');}if(e.target.closest('[data-app-add]'))$('#application-rules').insertAdjacentHTML('beforeend',applicationRuleRow());e.target.closest('[data-app-remove]')?.closest('tr').remove();});


function browserHistoryLabel(d){const s=d.inventory?.collectors?.browser_history;if(!s)return '尚未回報；請更新一般 Agent 至 0.4.12';const names={collecting:'收集中',partial:'部分設定檔待重試',no_profiles:'未找到標準 Chrome／Edge 紀錄',disabled:'策略已停用',waiting_policy:'等待策略',failed:'收集器失敗',interactive_user_required:'需要互動使用者 Agent'};return (names[s.status]||s.status)+(s.profiles?.length?' · '+s.profiles.map(p=>`${p.browser} ${p.profile}：${p.status==='collecting'?'可讀取':p.status==='pending'?'等待輪詢':'鎖定／無權限／格式不支援'}`).join('；'):'')+(s.profiles_truncated?' · 超過 64 個設定檔上限':'');}
function browserAuditNotice(){const devices=state.devices.filter(d=>!auditDevice||d.id===auditDevice);return `<div class="notice"><strong>免擴充瀏覽紀錄 · Agent 0.4.12 起</strong><p>依有效策略讀取 Chrome／Edge 已保存的造訪時間與網域；詳細模式另含網址與標題；約每 10 秒輪詢；鎖定快照至少間隔 30 秒（多設定檔輪流處理），另加瀏覽器寫入、回傳及畫面更新延遲。無痕、未保存／讀取前已刪除的紀錄與自訂資料目錄不涵蓋；鎖定資料庫的快照上限為 64 MiB，瀏覽器持續寫入時會延後重試。啟用前歷史不回補；不是即時上傳攔截。Agent 0.4.111 起一般網址只收已保存瀏覽紀錄，搭配擴充 0.5.1 停止重複收取導航與標題；擴充保留上傳稽核與網站限速。此變更不調整端點網頁載入流程，既有重複歷史仍保留。</p>${devices.map(d=>`<div>${esc(d.name)}：${esc(browserHistoryLabel(d))}${d.inventory?.collectors?.browser_history?.checked_at?' · 最後檢查 '+date(d.inventory.collectors.browser_history.checked_at):''}</div>`).join('')}</div>`;}
function browserAuditTable(rows){return `<div class="table-wrap"><table class="detailed-audit browser-audit"><thead><tr>${auditSortHeader('occurred','時間（台北）')}${auditSortHeader('device','電腦／目前群組')}${auditSortHeader('user','使用者')}${auditSortHeader('browser','瀏覽器／設定檔')}${auditSortHeader('title','標題')}${auditSortHeader('url','網域／網址')}<th></th></tr></thead><tbody>${rows.map(e=>{const d=state.devices.find(d=>d.id===e.device_id);const group=state.groups?.find(g=>g.id===d?.group_id);return `<tr><td>${date(e.occurred)}<small>接收 ${date(e.received)}</small></td><td>${esc(e.device_name)}<small>${esc(group?.name||'未分組')}</small></td><td>${esc(e.details.user||'來源未提供')}</td><td>${esc(e.details.browser||'來源未提供')}<small>${esc(e.details.profile||'')}${e.details.source==='browser_history'?' · 已保存瀏覽紀錄':e.details.source==='browser_extension'?' · 擴充':''}</small></td><td class="full-path">${esc(e.details.title||(e.details.domain&&!e.details.url?'僅記網域':'來源未提供'))}</td><td class="full-path">${esc(e.details.url||e.details.domain||'—')}${e.details.site_origin?'<small>發起網站：'+esc(e.details.site_origin)+'</small>':''}${e.details.url_truncated?'<small>網址過長；僅保留網站來源</small>':''}</td><td><button class="text-button" data-action="event" data-id="${e.id}">明細</button></td></tr>`;}).join('')}</tbody></table></div>`;}

document.addEventListener('click',async event=>{if(event.target.closest('[data-query-clear]')){search='';const field=$('#search-form [name=q]');if(field)field.value='';offset=0;queryAutoPaused=false;await refresh();}});

// Sorting applies to the entire filtered snapshot; the Server owns page order.
let auditSort='occurred',auditSortDirection='desc',auditExportController=null;
function auditSortHeader(field,label){const active=auditSort===field;return `<th aria-sort="${active?(auditSortDirection==='asc'?'ascending':'descending'):'none'}"><button type="button" class="audit-sort-button ${active?'active':''}" data-audit-sort="${field}" title="${field==='device'?'依電腦名稱排序':field==='kind'?'依操作類型代碼排序':'點擊切換升冪／降冪'}">${label}<span aria-hidden="true">${active?(auditSortDirection==='asc'?' ↑':' ↓'):' ↕'}</span></button></th>`;}
document.addEventListener('click',async event=>{
  const button=event.target.closest('[data-audit-sort]');if(!button||button.disabled)return;
  // Apply the visible draft before changing sort, so criteria never disappear.
  const form=$('#search-form');if(!validateEndpointSearches(form))return;if(form){const f=new FormData(form);if((f.get('start')||'')!==auditStart||(f.get('end')||'')!==auditEnd)auditDateMode='custom';search=f.get('q')||'';severity=f.get('severity')||'';auditDevice=f.get('device')||'';auditKind=f.get('kind')||'';auditStart=f.get('start')||'';auditEnd=f.get('end')||'';auditEndExclusive=true;}
  const field=button.dataset.auditSort;auditSortDirection=auditSort===field?(auditSortDirection==='asc'?'desc':'asc'):(field==='occurred'?'desc':'asc');auditSort=field;offset=0;
  await refresh();
});
async function downloadAuditCSV(button){
  if(!validateEndpointSearches($('#search-form')))return;
  if(auditExportController){toast('匯出正在處理中，請稍候');return;}
  button.disabled=true;const label=button.textContent;button.textContent='匯出中…';
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),35000);auditExportController=controller;
  const requestID=[...crypto.getRandomValues(new Uint8Array(16))].map(n=>n.toString(16).padStart(2,'0')).join('');const requestUser=user;
  controller.signal.addEventListener('abort',()=>fetch('/api/audit/search/cancel',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':requestUser.csrf},body:JSON.stringify({request_id:requestID}),keepalive:true}).catch(()=>{}),{once:true});
  try{const q=new URLSearchParams(auditQuery(true));q.set('request_id',requestID);const response=await fetch('/api/events.csv?'+q,{signal:controller.signal});
    if(!response.ok){const value=await response.json();throw new Error(value.error||'匯出失敗');}
    if(!response.headers.get('Content-Type')?.startsWith('text/csv'))throw new Error('匯出尚未完成，請先完成畫面查詢後再試');
    const url=URL.createObjectURL(await response.blob()),link=document.createElement('a');link.href=url;link.download='guarddesk-audit.csv';link.click();setTimeout(()=>URL.revokeObjectURL(url),10000);toast('已匯出目前條件及排序的前 5,000 筆以內事件');
  }catch(error){toast(error.name==='AbortError'?'匯出等待逾時，請縮小範圍後重試':error.message);}
  finally{clearTimeout(timer);if(auditExportController===controller)auditExportController=null;button.disabled=false;button.textContent=label;}
}

function fileWriteEvidence(d){
 const parts=[];
 if(d.written_bytes>0)parts.push('已完成資料寫入 '+d.written_bytes+' 位元組');
 if(d.size_updates){
  const system=d.process_id===0||d.process_id===4;
  parts.push(system?'系統回報長度操作，實際長度變化未確認':'已完成長度設定：'+d.file_size_after+' 位元組');
 }
 if(d.overwrite_opens)parts.push('已完成覆寫／替換開啟');
 if(d.process_id===0||d.process_id===4)parts.push('原始應用程式未確認');
 if(d.collection_interrupted)parts.push('收集期間中斷，僅含已觀察部分');
 return parts.join('；');
}
function documentEvidence(e){const d=e.details||{};let label='';if(e.kind==='file.web_handoff')label=d.evidence==='browser_file_attached'?(d.integration==='verified_native_connector'?'已驗證程序來源的原生附加檔案證據；網站來自同筆請求，未觀察網路傳送或網站保存':'瀏覽器原生附加檔案證據（隔離研究）；網站來自同筆請求，未觀察網路傳送或網站保存'):'自有接收程式已接受拖放；網站由接收端提供，尚未驗證 Chrome／Edge；未觀察網路傳送';if(e.kind==='file.written')label=fileWriteEvidence(d);if((e.kind==='file.saved'||e.kind==='file.created')&&['same_directory_replacement','temporary_file_published'].includes(d.evidence))label=(d.evidence==='same_directory_replacement'?'同目錄檔案替換':'暫存檔已改為正式檔名')+'，已合併 '+Number(d.observations)+' 筆觀察'+(d.process?'；應用程式取自暫存檔寫入紀錄':'');if(e.kind==='file.copy_candidate')label='同程序已完成部分讀寫範圍關聯；未確認整份複製／內容相同';if(e.kind==='file.open_requested')label='僅提出存取請求';if(e.kind==='file.opened')label=d.evidence==='completed_native_open'?'程序已成功開啟既有路徑；未證明讀取內容或人工開啟':d.evidence==='completed_native_read'?'程序已完成檔案讀取；可能來自背景程式，不代表員工手動開啟或閱讀':'Windows ReadData／ListDirectory 權限已使用；不代表人工閱讀';if(e.kind==='file.opened'&&d.interaction==='unconfirmed'&&d.evidence==='completed_native_read')label='程序已實際讀取檔案，使用者互動未確認';if(e.kind==='file.opened'&&d.interaction==='recent_input_foreground')label='最近輸入與前景程式關聯；'+(d.evidence==='completed_native_read'?'已完成讀取':'已成功開啟')+'，未證明人工閱讀';if(e.kind==='file.opened'&&Number.isSafeInteger(d.access_observations)&&d.access_observations>1)label+=' · 合併 '+d.access_observations+' 筆存取觀察';if(e.kind.startsWith('web.upload_'))label=(d.correlation==='page_body_metadata_candidate'?'頁面 metadata 候選；未確認完整來源；':d.correlation==='selected_filename_candidate'?'檔名候選關聯；':'瀏覽器請求證據；')+'網站保存結果未知'+(d.upload_id?' · 關聯 '+d.upload_id:'');return label?'<small class="muted">'+esc(label)+'</small>':'';}
function documentAuditNotice(){return '<div class="notice"><strong>文檔操作：檔案事件與網站上傳證據</strong><p>一般檔案稽核啟用後，讀取與複製候選沿用相同範圍及「額外排除資料夾／檔案的完整路徑」，不必另建自訂項目。自動原生讀取需元件 0.4.51，不掃描檔案樹或逐檔設定 SACL；元件 0.4.54 起預設只記最近輸入與前景程式關聯的普通開啟，同次開啟合併一次；可在一般策略切回完整程序存取，不代表人工閱讀。複製是部分讀寫關聯候選，不能當作確定整份複製。網站上傳仍需擴充提供實際請求證據；請求、回應、失敗及轉址為不同階段，不代表多次成功上傳。</p><details><summary>文件開啟、編輯與儲存會顯示什麼？</summary><p>符合收集範圍、排除設定及互動條件的開啟／讀取，顯示「檔案存取（程序開啟／讀取）」，可查看檔案路徑與來源提供的程式、使用者；不代表已閱讀或已修改。輸入文字本身不會直接產生事件；觀察到成功寫入且確認程式身分時，顯示「檔案寫入」。不限檔案類型，也涵蓋符合檔案稽核範圍與排除設定的背景或服務寫入。系統會合併連續寫入。支援合併的新版端點會依檔案識別碼與同目錄改名順序，把同一次替換儲存整理成正式檔名的一筆「文件儲存」或「發現新檔案」。適用各種檔案類型；配對證據不足時會分別列出觀察到的操作。寫入只證明程序完成寫入，不代表按下儲存鍵、內容已落盤或修改哪些文字；舊的內容／屬性變更仍停收。需更新中心與原生元件後才有新寫入紀錄。歷史／進階動作保留舊紀錄、請求、不完整名稱配對及診斷證據的查詢。</p></details></div>';}

function browserDispatchReadiness(d){const labels={publication_required:'中心尚未完成自動發布；請確認中心版本、連線設定及發布狀態',publication_unavailable:'擴充發布檔案或簽署來源不可用，請 MIS 核對',center_upgrade_required:'請先更新管理中心，才可集中派送擴充部署',policy_written_await_browser:'企業政策已寫入；等待瀏覽器接受並連線',host_ready_await_extension:'Native Host 已備妥；等待擴充實際連線',deployment_failed:'部署驗證或權限失敗；已保留既有設定',audit_disabled:'網站稽核已停用',installation_not_selected:'尚未選定正式端點安裝',host_registration_pending:'Native Host 尚未就緒',trusted:'GuardDesk CA 已在 Windows 全機信任；仍待瀏覽器連線驗收',trust_failed:'CA 信任驗證或權限失敗；請 MIS 核對原中心簽章及指紋',trust_authorization_unavailable:'尚未收到原中心 CA 信任授權；外部來源由 MIS 管理'};const user=d.inventory?.collectors?.browser_deployment,native=d.extended_status?.browser_deployment;return [['一般 Agent 部署',user],['原生政策部署',native],['瀏覽器 HTTPS 信任',native?.tls_trust]].filter(([,s])=>s).map(([title,s])=>'<div class="key-row"><span>'+title+'</span><strong>'+esc(labels[s.status]||'等待新版回報')+'</strong></div>').join('');}
function documentReadinessPanel(d){const states={native_adapter_missing:'尚缺可部署的瀏覽器原生接入元件；Agent 更新不會自動接通',native_source_starting:'原生交付來源啟動中',awaiting_native_event:'原生來源執行中；尚未收到可驗證的交付事件',native_event_observed:'已收到原生交付事件；不代表所有設定檔都已涵蓋',native_queue_retry:'原生交付佇列交易失敗；保留待補送並重試',native_source_retry:'原生交付來源已中止；等待重試',native_stopping:'原生交付來源停止中；尚未確認退出',collecting_reads_without_context:'已收集可辨識程序的實際讀取，使用者互動尚未確認',interaction_context_unavailable:'互動情境尚未就緒；普通開啟暫不列入，請核對元件或切回完整程序存取',collecting_no_active_session:'目前無可互動工作階段；等待登入／解除鎖定',backlog_full:'文件讀取／複製待補送已達上限；缺漏數已保留',collecting_native_reads_limited:'原生讀取收集中；部分磁碟不支援，涵蓋不完整',collecting_native_reads:'一般檔案原生讀取收集中（沿用策略與排除）',policy_scope_conflict:'文件目錄超出原檔案策略範圍；請 MIS 核對',stopped:'收集器已停止',provisioning:'指定範圍稽核布建中',monitoring_periodic:'指定範圍已掃描；定期檢查新檔案',monitoring_with_gaps:'指定範圍有略過或錯誤；請核對診斷',collecting_candidates:'原生讀寫關聯收集中（未確認整份複製）',restoring:'正撤回自身稽核設定',restore_conflict:'撤回遇到外部變更；已保留',restored:'已撤回管理設定',capacity_reached:'已達稽核容量上限',failed_or_conflict:'布建失敗或政策衝突；請 MIS 核對',paused_busy:'端點忙碌，暫停布建',waiting_retry:'等待原生收集器重試',trace_failed:'原生追蹤工作失敗',disabled:'策略停用',worker_not_reported:'尚未取得新版原生工作回報',stale:'回報已逾時；請確認元件或瀏覽器是否仍在執行',existing_sacl_only:'僅收集既有 SACL 範圍；未替所有文件建立 SACL',audit_policy_missing:'Windows File System 成功稽核未啟用',prerequisite_check_failed:'無法驗證 Windows 稽核權限',compatibility_paused:'相容性例外已暫停',collector_failed:'Windows 事件收集失敗，請檢查原生工作',not_available:'一般檔案複製收集器尚未提供',agent_not_reported:'尚未取得新版 Agent 回報',host_registration_failed:'Native Host 註冊失敗或身分衝突；請 MIS 核對',awaiting_extension:'尚未觀察到擴充連線；需要 MIS 部署或開啟瀏覽器',connected_limited:'擴充已連線；只涵蓋可識別檔案的瀏覽器請求'};const r=d.document_audit||{};const config=r.configuration;const assignment=config?'<p class="help" data-document-general>'+ (config.status==='disabled'?'一般檔案稽核已停用。':'沿用「策略與指派」的一般檔案稽核：'+(config.scope==='all_local'?'本機固定磁碟（0.4.142 起也收 SMB／DFS 文件開啟）':'指定管理目錄')+'；額外排除路徑繼續適用，不需要另建自訂設定。原生元件需 0.4.51；設定啟用不代表端點已開始收集。')+'</p>':'';return '<section class="notice"><strong>文檔能力就緒狀態</strong>'+assignment+[['read','檔案讀取'],['copy','一般檔案複製'],['handoff','檔案交付網站（原生）'],['upload','網站檔案上傳（擴充）']].map(([key,label])=>'<div class="key-row"><span>'+label+'</span><strong>'+esc(states[r[key]?.status]||'尚未回報')+(key==='read'&&r[key]?.provisioning?.managed_objects>0?'<small>已管理 '+Number(r[key].provisioning.managed_objects||0)+' 個檔案；錯誤 '+Number(r[key].provisioning.errors||0)+'</small>':'')+(key==='read'&&r[key]?.filtered_access?'<small>已依設定略過：'+Object.entries({shell_open_without_read:'檔案總管僅開啟路徑',shell_metadata_stream:'檔案屬性資料流',context_unavailable:'互動情境不足',background_or_idle:'背景／閒置',session_inactive:'鎖定／離線工作階段',known_background_cache:'已知快取',guarddesk_component:'GuardDesk 元件',noninteractive_service:'系統／服務',collector_self:'收集器自身',directory:'資料夾／磁碟',excluded_process:'指定程式',object_type_unconfirmed:'類型無法確認',type_query_budget:'類型查詢超出本輪預算'}).filter(([code])=>Number(r[key].filtered_access[code])>0).map(([code,label])=>label+' '+Number(r[key].filtered_access[code])).join('、')+'</small>':'')+(r[key]?.unsupported_volumes?'<small>無法收集的固定磁碟：'+Number(r[key].unsupported_volumes)+' 個</small>':'')+(r[key]?.error?'<small>'+esc(r[key].error)+'</small>':'')+(r[key]?.provisioning?.last_error?'<small>'+esc(r[key].provisioning.last_error)+'</small>':'')+(key==='read'&&r[key]?.collector_status==='collector_failed'?'<small>Windows 事件收集失敗；布建完成不代表已收到讀取事件</small>':'')+'</strong></div>').join('')+browserDispatchReadiness(d)+'<p class="help">擴充連線不代表每個設定檔都已部署，也不涵蓋無痕模式或所有切片上傳。讀取事件不證明使用者已閱讀；網站 HTTP 回應不證明檔案保存成功。</p></section>';}

document.addEventListener('click',async event=>{const button=event.target.closest('[data-browser-package]');if(!button||button.disabled)return;button.disabled=true;try{const response=await fetch('/api/browser-deployment-package',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':user.csrf},body:'{}'});if(!response.ok){const error=await response.json();throw new Error(error.error||'部署套件產生失敗');}if(!response.headers.get('Content-Type')?.startsWith('application/zip'))throw new Error('部署套件格式不正確');const url=URL.createObjectURL(await response.blob()),link=document.createElement('a');link.href=url;link.download='GuardDesk-Browser-Enterprise.zip';link.click();setTimeout(()=>URL.revokeObjectURL(url),10000);toast('已產生部署套件；需由 MIS 設定發布來源');}catch(error){toast(error.message);}finally{button.disabled=false;}});

function documentDiagnosticsButton(){return uploadReadinessSummary()+'<div class="toolbar"><button type="button" class="secondary" data-document-diagnostics>檢查所選端點收集狀態</button><span class="help">先選一台端點；只查最新狀態，不掃描歷史日誌。</span></div>';}
document.addEventListener('click',async event=>{
  const button=event.target.closest('[data-document-diagnostics]');if(!button||button.disabled)return;
  const form=$('#search-form');if(!validateEndpointSearches(form))return;
  const id=form?form.querySelector('[name=device]').value:auditDevice;
  if(!id){toast('請先選擇一台端點，再檢查收集狀態');return;}
  const label=button.textContent;button.disabled=true;button.textContent='檢查中…';
  try{
    const result=await api('/api/device-detail?device_id='+encodeURIComponent(id)),d=result.device;
    dialog('文件與上傳收集狀態 · '+d.name,documentReadinessPanel(d)+'<p class="help">一般 Agent：'+esc(d.inventory?.agent_version||'尚未回報')+'；原生工作：'+esc(d.extended_status?.worker_version||'尚未回報')+'。啟用或修復後只收集新的動作；不補造之前未觀察到的開啟或上傳紀錄。</p>');
  }catch(error){toast(error.message);}finally{button.disabled=false;button.textContent=label;}
});

function uploadReadinessSummary(){
 const devices=state.devices.filter(d=>!auditDevice||d.id===auditDevice),now=Date.now()/1000;
 const ready=devices.filter(d=>{const s=d.inventory?.collectors?.document_upload;return s?.status==='connected_limited'&&now-s.checked_at>=0&&now-s.checked_at<180;});
 return '<div class="notice" data-upload-readiness><strong>網站上傳收集：'+ready.length+' / '+devices.length+' 台最近觀察到擴充連線</strong><p>尚未連線／未回報 '+(devices.length-ready.length)+' 台；空白結果可能是收集器未就緒。連線仍不代表所有格式、設定檔與 ChatGPT 已驗收。可選端點檢查詳細狀態。</p></div>';
}
document.addEventListener('click',async e=>{
 if(!e.target.closest('[data-browser-publication]'))return;
 try{const s=await api('/api/browser-publication');dialog('企業擴充發布設定',
  '<p>管理中心會沿用既有 Server 位址自動準備發布；正常安裝與集中派送不必填寫下方表單。以下只供 MIS 檢查與進階修復。</p><p data-publication-state>'+esc(s.status==='publication_required'?'自動發布尚未完成；請核對中心準備狀態、原連線設定、資料目錄權限與原金鑰。':'已匯入擴充 '+s.extension_version+'；瀏覽器安裝、HTTPS 信任與實際連線待驗收。')+'</p><p>自動準備：'+esc(({blocked_by_release_preparation:'原版本準備失敗；請先在 Agent 集中更新核對原簽署金鑰、版本與目錄權限，不是持續等待',stopped:'準備已停止；請重新啟動原管理中心',connection_required:'缺少原 Server 連線包',automatic_preparation_failed:'未完成；請核對原連線設定、資料目錄權限與原金鑰',preparing:'準備中',not_packaged:'請使用完整管理中心成品',published_await_browser_acceptance:'發布檔已準備；等待瀏覽器接受與連線'})[s.automatic_preparation?.status]||'請查看上方發布狀態')+'</p>'+
  '<details><summary>進階：自訂或修復發布來源</summary><form id="browser-publication-create"><label>企業 HTTPS 更新站台<input name="base_url" type="url" required value="'+esc(s.settings?.chrome_update_url?.replace(/updates\.xml$/,'')||s.suggested_base_url||'')+'" placeholder="https://公司Server:8787/browser-extension/"></label><label class="publication-confirm"><input type="checkbox" name="confirm_company_identity" required>首次建立公司擴充身分並由 Server 保管私鑰；之後沿用相同身分與來源。同來源的 GuardDesk CA 信任由 0.4.59 安裝器／受保護原生工作依公司簽署授權處理；外部來源仍需 MIS 核定信任。</label><button class="primary">建立／更新公司擴充發布</button></form><p class="help">此操作不需要商店帳號；新 ID 會顯示在下方。舊 Native Host 身分保留相容；既有端點更新一般／原生元件至 0.4.58 後，也會從既有受信任中心接收簽署部署設定，不必由員工重裝。私鑰只存 Server 的 BrowserSigner 私人目錄，請依公司金鑰流程備份；不會交給員工或放進安裝包。已存在的外部發布身分不會被替換。</p>'+'<details><summary>進階：使用外部簽署金鑰／匯入發布包</summary><p class="help">選用外部簽署：以新版 GuardDesk.exe browser-release --output 新目錄 --base-url https://公司Server:8787/browser-extension/ --signer-key 受控私鑰.pem 產生發布套件，再匯入下方。加 --encrypted-key 可互動輸入金鑰密碼。金鑰不會上傳；外部匯入須匹配身分；不會安裝根憑證。瀏覽器必須信任 HTTPS 憑證，自架強制安裝須符合公司 AD／企業管理條件。</p>'+
  (s.settings?'<p>公司擴充 ID：'+esc(s.extension_id)+'；來源：'+esc(s.settings.chrome_update_url)+'</p>':'')+
  '<form id="browser-publication-form"><label>簽署後的 GuardDesk-Browser-Publication.zip<input type="file" name="publication" accept=".zip" required></label><button class="primary">匯入發布套件</button></form></details></details><p class="help">新端點完成註冊後，請核對擴充部署狀態。既有端點集中更新一般／原生元件至 0.4.59 即可接收部署及同來源 CA 信任授權，保留原身分與佇列。政策寫入後仍須等待瀏覽器接受並回報連線。來源變更須另外核對遷移，不自動覆寫公司設定。</p>');
 }catch(error){toast(error.message);}
});
document.addEventListener('submit',async e=>{
 if(e.target.id!=='browser-publication-form')return;e.preventDefault();const form=e.target,button=form.querySelector('button'),file=form.elements.publication.files[0];
 if(!file||file.size>2*1024*1024){toast('請選擇 2 MiB 以內的企業擴充發布 ZIP');return;}
 button.disabled=true;button.textContent='驗證並匯入中…';
 try{const r=await fetch('/api/browser-publication',{method:'POST',headers:{'Content-Type':'application/zip','X-CSRF-Token':user.csrf,'X-GuardDesk-Authorize':'browser-publication'},body:file});const result=await r.json();if(!r.ok)throw new Error(result.error);form.parentNode.querySelector('[data-publication-state]').textContent='已匯入擴充 '+result.extension_version+'；請在端點核對瀏覽器 HTTPS 信任與實際連線。';toast('發布檔已驗證；端點安裝及實際上傳待驗收');}
 catch(error){toast(error.message);}finally{button.disabled=false;button.textContent='匯入發布套件';}
});

document.addEventListener('submit',async e=>{
 if(e.target.id!=='browser-publication-create')return;e.preventDefault();const form=e.target,button=form.querySelector('button');button.disabled=true;button.textContent='建立並驗證中…';
 try{const response=await fetch('/api/browser-publication/create',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':user.csrf,'X-GuardDesk-Authorize':'browser-publication'},body:JSON.stringify({base_url:form.elements.base_url.value,confirm_company_identity:form.elements.confirm_company_identity.checked})});const s=await response.json();if(!response.ok)throw new Error(s.error);form.parentNode.querySelector('[data-publication-state]').textContent='公司擴充 ID：'+s.extension_id+'；版本 '+s.extension_version+' 已發布。請在端點核對瀏覽器 HTTPS 信任、擴充連線及實際上傳。';toast('已建立公司擴充發布；尚未替員工端點安裝');}
 catch(error){toast(error.message);}finally{button.disabled=false;button.textContent='建立／更新公司擴充發布';}
});
