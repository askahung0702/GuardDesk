'use strict';
let fleetGroup='all',fleetQuery='',policyTab='baseline',editingSet=null,assignmentDraft=null,pendingAssignment=null;
let detailData=null,detailTab='basic',detailPrincipal='',auditDevice='';
const fleetSelection=new Set(),collapsedGroups=new Set();
const moduleKeys={export:['mode','allow_export','blocked_extensions','keywords','max_export_mb'],usb:['usb_mode'],files:['file_audit'],browser:['browser_audit','browser_visit_detail','browser_upload_mode'],upload:['upload_rules'],apps:['application_audit','application_audit_exclusions','application_stop_mode','application_stop_programs'],appcontrol:['application_control','application_publishers'],website:['website_control']};
const moduleNames={export:'受控外發',usb:'USB 儲存',files:'檔案稽核',browser:'網址稽核',upload:'上傳限制',apps:'應用程式啟停稽核',appcontrol:'應用程式執行管制',website:'網站存取管制'};
const fieldNames={mode:'外發模式',allow_export:'允許外發',blocked_extensions:'禁止副檔名',keywords:'敏感字詞',max_export_mb:'外發大小上限',usb_mode:'USB 儲存',file_audit:'檔案稽核',browser_audit:'網址稽核',browser_visit_detail:'瀏覽紀錄內容',browser_upload_mode:'網站檔案上傳稽核',application_stop_mode:'程式停止紀錄',application_stop_programs:'記錄停止的指定程式',upload_rules:'上傳限制'};
Object.assign(kinds,{'group.saved':'群組已更新','group.deleted':'群組已刪除','device.moved':'端點已移組','policy_set.published':'具名策略已發布','policy_set.archived':'策略集已封存','assignment.saved':'策略已指派','assignment.deleted':'策略指派已移除'});
function groupPath(id){return state.groups.find(g=>g.id===id)?.path.join(' / ')||'未分組';}
function descendants(id){const ids=new Set([id]);let added=true;while(added){added=false;for(const g of state.groups){if(ids.has(g.parent_id)&&!ids.has(g.id)){ids.add(g.id);added=true;}}}return ids;}
function groupOptions(selected='',exclude=null){const blocked=exclude?descendants(exclude):new Set();return `<option value="">未分組／頂層</option>`+state.groups.filter(g=>!blocked.has(g.id)).map(g=>`<option value="${esc(g.id)}" ${g.id===selected?'selected':''}>${esc(g.path.join(' / '))}</option>`).join('');}
function selectedFleet(){const ids=descendants(fleetGroup);return state.devices.filter(d=>(fleetGroup==='revoked'?d.revoked:!d.revoked)&&(fleetGroup==='all'||fleetGroup==='revoked'||(fleetGroup==='unassigned'?!d.group_id:ids.has(d.group_id)))&&`${d.name} ${d.registered_name||''} ${d.department} ${d.inventory.user_accounts?.join(' ')||''}`.toLowerCase().includes(fleetQuery.toLowerCase()));}
const installationIssues={
  publisher_expired:'公司簽署憑證已到期，請核對換證計畫',
  quarantined:'主程式已隔離', restored_pending:'已還原，等待恢復', revoked:'已撤銷', paused:'只回報心跳',
  publisher:'發行者指紋異常', enrollment:'安裝信任資料異常', root:'電腦根憑證庫缺少公司憑證',
  signature:'主程式驗章未通過', broker_signature:'獨立更新器缺檔或驗章未通過', stopped:'主服務已停止',
  identity_error:'更新器身分驗證失敗', refresh_failed:'更新器維護失敗或已回復',
  refresh_timeout:'更新器維護逾時', refreshing:'更新器維護中', refresh_pending:'等待更新器維護檢查', broker_error:'更新器回報異常',
  old_broker:'更新器版本落後', legacy:'舊版更新器待移轉', unknown_broker:'更新器未回報',
  unknown_version:'元件版本未齊', different_version:'目前版本與目標不一致', stale:'等待近期心跳與元件回報',
  usb_invalid:'USB 管理紀錄損壞或不完整', usb_unreadable:'USB 管理紀錄讀取失敗',
  native_silent:'更新器在線，原生元件回報過期', native_stale:'原生元件回報過期',
  usb_failed:'USB 回報失敗', usb_pending:'等待 USB 正常回報', trust_unknown:'安裝信任待確認'
};
function installationBadge(h){
  if(!h)return '';
  if(h.verified)return '<span class="badge good">版本與信任已核對</span>';
  const reason=h.issues?.map(key=>installationIssues[key]).find(Boolean)||'等待檢查';
  return '<span class="badge '+(h.review?'warning':'')+'">'+esc(reason)+'</span>';
}
function installationAdvice(items){
  if(items.some(k=>['quarantined','restored_pending'].includes(k)))
    return '保留隔離與事件紀錄，暫停派送並交資安審查。先確認處置結果，再核對服務、一般心跳及 USB 回報。';
  if(items.includes('stopped'))return '請 MIS 核對主服務停止原因、原端點身分及防護紀錄。服務未確認恢復前暫停派送。';
  if(items.some(k=>['signature','broker_signature','identity_error','legacy'].includes(k)))
    return '先由 MIS 核對程式來源、原端點身分及三項元件簽章。若缺檔、未簽署或驗章失敗，停止移轉並交資安審查。請勿強制覆寫或重新註冊。';
  if(items.includes('root'))return '請 MIS 先核對核准的憑證指紋與來源，透過公司群組原則佈建，或在符合維護條件時使用公司核准的互動式 MSI。等候電腦憑證庫與簽章重新回報後再派送。';
  if(items.some(k=>['publisher','enrollment'].includes(k)))
    return '請 MIS 查核防護紀錄、原站台和簽章。確認無隔離、檔案完整且來源獲核准後，以公司核准的互動式 MSI 維護原端點。保留原身分、群組、策略與待補送資料，完成後重查。';
  if(items.includes('usb_invalid'))return '請 MIS 保留 USB 原始備份與管理紀錄，核對公司群組原則和登錄現值。確認修復並取得正常回報後再派送。';
  if(items.includes('usb_unreadable'))return '請 MIS 查核受保護的 USB 管理紀錄路徑與讀取權限，保留現有管制。';
  if(items.includes('native_silent'))return '更新器在線，但原生元件的 USB 回報已過期。預約會保留，請核對服務和 USB 管理紀錄。';
  if(items.some(k=>['refresh_failed','refresh_timeout','old_broker','broker_error'].includes(k)))
    return '核對更新器維護紀錄和最後回報時間。若維護失敗或持續落後，請 MIS 查核安裝來源與簽章，避免反覆派送。';
  if(items.includes('usb_failed'))return '原生元件回報失敗，請 MIS 查核服務與 USB 策略回讀。';
  return '等待近期心跳、USB 回讀和獨立更新器回報。舊版未提供的資料須由 MIS 另行核對，不能據此認定缺少憑證。';
}
function installationPanel(d){
  const h=d.update_health;
  if(!h||d.revoked||d.heartbeat_only)return '';
  const states={ok:'已核對',invalid:'檢查失敗',missing:'缺少',unknown:'未確認'};
  const items=h.issues||[];
  const versions=[['一般 Agent',h.main,d.last_seen],['原生元件',h.native,h.native_received],['獨立更新器',h.broker,h.broker_received]];
  const checks=[['publisher','發行者指紋'],['root','本機電腦根憑證'],['signature','主程式簽章'],['broker_signature','獨立更新器簽章'],['enrollment','安裝信任資料']];
  const instructions=installationAdvice(items);
  const days=h.publisher_expires?Math.ceil((h.publisher_expires-Date.now()/1000)/86400):null;
  const notice=days===null?'未回報':days<=0?'已到期':days<=90?'剩 '+days+' 天':'有效';
  return '<section class="notice" aria-label="版本與安裝信任"><h3>版本與安裝信任　'+installationBadge(h)+'</h3>'+
    (h.connection_hint?'<p><strong>部分連線</strong>　一般心跳已超過 90 秒，其他元件最近聯繫於 '+esc(safeDate(d.last_contact))+'。</p><p>'+esc(h.connection_hint)+'</p>':'')+
    versions.map(([name,v,at])=>'<div class="key-row"><span>'+name+'</span><strong>'+esc(v||'版本未知')+' · '+esc(safeDate(at))+'</strong></div>').join('')+
    '<details'+(h.review?' open':'')+'><summary>安裝檢查 · 隨原生元件回報</summary>'+
    checks.map(([key,name])=>'<div class="key-row"><span>'+name+'</span><strong>'+esc(states[h.checks?.[key]]||'未確認')+'</strong></div>').join('')+
    '<div class="key-row"><span>公司簽署憑證到期日</span><strong>'+esc(h.publisher_expires?safeDate(h.publisher_expires)+' · '+notice:notice)+'</strong></div>'+
    '</details>'+(h.verified?'':'<p>'+esc(items.map(k=>installationIssues[k]).filter(Boolean).join('、'))+'</p><p>'+esc(instructions)+'</p>')+
    '<small>安裝檢查由端點提供，不能用來判定 Defender 隔離原因。</small>'+
    '<button type="button" class="text-button" data-action="detail-refresh-security" data-id="'+esc(d.id)+'">重查中心最新回報</button></section>';
}
function fleetRows(){const rows=selectedFleet();return rows.length?`<div class="table-wrap"><table class="fleet-table"><thead><tr>${user.role==='admin'?'<th>選取</th>':''}<th>端點 / 帳號</th><th>群組</th><th>狀態</th><th>設定接收</th><th>收集器</th><th></th></tr></thead><tbody>${rows.map(d=>`<tr>${user.role==='admin'?`<td><input type="checkbox" data-select-device="${esc(d.id)}" aria-label="選取 ${esc(d.name)}" ${fleetSelection.has(d.id)?'checked':''}></td>`:''}<td><strong>${esc(d.name)}</strong><small>${esc(d.inventory.user_accounts?.join(', ')||'尚未回報帳號')}</small></td><td>${esc(groupPath(d.group_id))}</td><td>${status(d,true)}<small>最後心跳 ${relative(d.last_seen)}</small>${d.availability==='partial'?`<small>其他元件 ${relative(d.last_contact)}，詳見端點明細</small>`:''}${d.update_health?.review?`<small>${installationBadge(d.update_health)}</small>`:""}</td><td><span class="badge ${d.policy_received?'good':'warning'}">${d.policy_received?'已接收':'待確認'} v${d.expected_version}</span><small>${d.policy_conflicts?'同序覆寫 '+d.policy_conflicts+' 項':'目前回報 v'+d.policy_version}</small></td><td>${esc(usbControlLabel(d))}<small>待補送 ${Number(d.inventory.outbox?.pending||0)} 筆</small></td><td><button class="text-button" data-action="device" data-id="${esc(d.id)}">端點明細 →</button></td></tr>`).join('')}</tbody></table></div>`:empty('此範圍沒有端點','可切換群組、搜尋條件，或註冊新的 Agent。');}
function treeNodes(parent=null){return state.groups.filter(g=>g.parent_id===parent).map(g=>{const count=state.devices.filter(d=>!d.revoked&&descendants(g.id).has(d.group_id)).length;const children=state.groups.some(c=>c.parent_id===g.id);return `<li><div class="tree-node ${fleetGroup===g.id?'selected':''}">${children?`<button class="tree-toggle" data-action="fleet-collapse" data-id="${esc(g.id)}" aria-label="展開或收合 ${esc(g.name)}">${collapsedGroups.has(g.id)?'▸':'▾'}</button>`:'<span class="tree-spacer"></span>'}<button data-action="fleet-group" data-id="${esc(g.id)}" class="tree-label" title="${esc(g.path.join(' / '))}"><span>▣</span><span>${esc(g.name)}</span><b>${count}</b></button></div>${children&&!collapsedGroups.has(g.id)?`<ul>${treeNodes(g.id)}</ul>`:''}</li>`;}).join('');}
function devices(){if(!['all','unassigned','revoked',...state.groups.map(g=>g.id)].includes(fleetGroup))fleetGroup='all';const group=state.groups.find(g=>g.id===fleetGroup);return heading('ENDPOINT EXPLORER','端點裝置','以組織群組管理電腦，查看有效策略、收集器與離線待補送狀態。',enrollButton()+(user.role==='admin'?'<button class="secondary" data-action="purge-jobs">資料清除進度</button>':''))+`<div class="fleet-layout"><section class="card group-panel"><div class="card-heading"><h2>組織群組</h2>${user.role==='admin'?'<button class="text-button" data-action="fleet-new-group">＋ 新增</button>':''}</div><div class="group-tree"><button class="tree-root ${fleetGroup==='all'?'selected':''}" data-action="fleet-group" data-id="all">◈ 全部端點 <b>${state.devices.filter(d=>!d.revoked).length}</b></button><ul>${treeNodes()}</ul><button class="tree-root ${fleetGroup==='unassigned'?'selected':''}" data-action="fleet-group" data-id="unassigned">未分組 <b>${state.devices.filter(d=>!d.revoked&&!d.group_id).length}</b></button><button class="tree-root ${fleetGroup==='revoked'?'selected':''}" data-action="fleet-group" data-id="revoked">已撤銷端點 <b>${state.devices.filter(d=>d.revoked).length}</b></button></div><div class="tree-help">群組可建立多層結構。選取群組會包含其子群組；端點每次屬於一個主要群組。</div></section><section class="card"><div class="card-heading"><div><h2>${esc(group?group.path.join(' / '):fleetGroup==='all'?'全部端點':fleetGroup==='unassigned'?'未分組':'已撤銷端點')}</h2><p>策略接收與原生控制生效是不同狀態，請開啟端點明細確認。</p></div>${group&&user.role==='admin'?`<div class="actions"><button class="secondary" data-action="fleet-edit-group" data-id="${group.id}">編輯群組</button><button class="secondary" data-action="fleet-assign-group" data-id="${group.id}">指派策略</button></div>`:''}</div><div class="toolbar"><input id="fleet-search" aria-label="搜尋端點、部門、Windows 帳號、IP 或 MAC" placeholder="搜尋端點、部門、Windows 帳號、IP 或 MAC" maxlength="200" value="${esc(fleetQuery)}">${user.role==='admin'?`<button class="secondary" id="fleet-move-button" data-action="fleet-move" ${fleetSelection.size?'':'disabled'}>移動已選端點 (${fleetSelection.size})</button>`:''}</div><div id="fleet-rows">${fleetRows()}</div></section></div>`;}
function groupDialog(id=null){const group=state.groups.find(g=>g.id===id);dialog(group?'編輯群組':'建立群組',`<form id="group-form" data-id="${esc(group?.id||'')}"><label>群組名稱<input name="name" maxlength="80" required value="${esc(group?.name||'')}"></label><label>父群組<select name="parent_id">${groupOptions(group?.parent_id||(state.groups.some(g=>g.id===fleetGroup)?fleetGroup:''),group?.id)}</select></label><div class="actions"><button type="submit" class="primary">儲存群組</button>${group?`<button type="button" class="danger" data-action="fleet-delete-group" data-id="${group.id}">刪除空群組</button>`:''}</div><p class="help">刪除前須移出子群組、端點並移除指派。移動父群組也會改變後代端點的繼承來源。</p></form>`);$('#group-form').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.target);try{const saved=await api('/api/groups',{id:group?.id,revision:group?.revision,name:f.get('name'),parent_id:f.get('parent_id')||null});fleetGroup=saved.id;$('#dialog').close();await refresh();toast('群組已儲存');}catch(error){toast(error.message);}});}
function moveDialog(ids){const rows=state.devices.filter(d=>ids.includes(d.id));dialog('移動端點群組',`<p>此次將移動 ${rows.length} 台端點，並重新計算群組策略。</p><form id="move-form"><label>目的群組<select name="group_id">${groupOptions(rows.length===1?rows[0].group_id:'')}</select></label><button class="primary">確認移動</button></form>`);$('#move-form').addEventListener('submit',async e=>{e.preventDefault();try{await api('/api/devices/move-many',{group_id:new FormData(e.target).get('group_id')||null,items:rows.map(d=>({id:d.id,revision:d.management_revision}))});fleetSelection.clear();$('#dialog').close();await refresh();toast('端點已移組，等待 Agent 取得新設定');}catch(error){toast(error.message);}});}
function policyTabs(){return `<div class="section-tabs" role="tablist">${[['baseline','全域預設'],['sets','具名策略集 ('+state.policy_sets.length+')'],['assignments','策略指派 ('+state.assignments.length+')']].map(([id,name])=>`<button role="tab" aria-selected="${policyTab===id}" class="${policyTab===id?'active':''}" data-action="policy-tab" data-tab="${id}">${esc(name)}</button>`).join('')}</div>`;}
function policy(){return policyTabs()+(policyTab==='baseline'?baselinePolicy():policyTab==='sets'?(editingSet?policySetEditor():policySetLibrary()):assignmentWorkspace());}
function setModules(p){return Object.entries(moduleKeys).filter(([,keys])=>keys.some(key=>key in p.overrides||(p.operations||[]).some(op=>op.path.split('.')[0]===key))).map(([id])=>moduleNames[id]);}
function policySetLibrary(){return heading('POLICY LIBRARY','具名策略集','為不同部門或工作情境建立可重用的設定；未指派的策略不會套用。',user.role==='admin'?'<button class="primary" data-action="set-new">＋ 建立策略集</button>':'')+(state.policy_sets.length?`<div class="policy-library">${state.policy_sets.map(p=>`<article class="card policy-set-card"><div class="card-body"><div class="library-top"><span class="badge ${p.enabled?'good':''}">${p.enabled?'啟用':'停用'}</span><span class="muted">v${p.revision}</span></div><h2>${esc(p.name)}</h2><p class="muted">${esc(p.description||'未填寫說明')}</p><div class="module-chips">${setModules(p).map(n=>`<span class="badge">${n}</span>`).join('')}</div><p class="help">${p.assignment_count} 個指派 · ${p.user_compatible?'可指派個人':'適用群組／端點'}<br>${date(p.created)} · ${esc(p.actor)}</p><div class="actions"><button class="secondary" data-action="set-edit" data-id="${p.id}">${user.role==='admin'?'編輯':'檢視'}</button><button class="text-button" data-action="set-history" data-id="${p.id}">版本紀錄</button>${user.role==='admin'?`<button class="text-button" data-action="set-assign" data-id="${p.id}">指派 →</button>`:''}</div></div></article>`).join('')}</div>`:card('建立第一份策略集','',empty('尚無具名策略集','例如：USB 唯讀、工程部外發規則、個人網址稽核。')));}
const moduleGuides={
  website:{short:'禁止造訪指定網站，支援允許例外及可重用分類。',example:'選擇雲端儲存分類，再指派給部門電腦。',scope:'限受管理 Chrome／Edge；桌面同步程式需另設應用程式規則。',note:'不需擴充；既有公司政策衝突會保留。登錄讀回後仍須驗證瀏覽器實際效果。',audience:'群組或端點'},
  export:{short:'檢查外發文件的敏感字詞、副檔名與大小。',example:'限制含「機密」文字或 .key 檔案經受控入口外發；先用觀察模式留紀錄，確認後再切換阻擋。',scope:'只作用於 GuardDesk 受控外發入口（export 指令），不會自動攔截所有程式、USB 複製或網站上傳。',note:'觀察模式只記錄風險，仍允許外發；要實際阻擋，須選阻擋模式。敏感字詞目前只檢查純文字。',audience:'群組、端點或個別帳號'},
  usb:{short:'設定 USB 儲存磁碟可讀寫、唯讀或禁止讀寫。',example:'若要禁止隨身碟讀寫，只勾選 USB 儲存，將下方模式選為「禁止讀取與寫入」。',scope:'針對 Windows 可卸除儲存磁碟，不包含鍵盤、滑鼠等所有 USB 裝置。',note:'端點須完成管理員安裝；既有裝置可能需重新插拔。「允許」會還原公司既有基準。',audience:'群組或端點'},
  files:{short:'記錄文件開啟、新增、刪除與移動；可由 MIS 指定開發資料排除。',example:'稽核本機及 SMB／DFS 共用文件的開啟，同時排除 Windows、開機相關路徑及指定的額外資料夾。',scope:'預設涵蓋本機固定磁碟，Agent 0.4.142 起也記錄 SMB／DFS 文件開啟。可選擇只收註冊資料夾；此模組記錄操作，不會因此禁止編輯文件。',note:'自動原生讀取需元件 0.4.51，沿用同一稽核範圍與排除，不需額外自訂項目；收集缺漏會回報警示。',audience:'群組或端點'},
  browser:{short:'分別設定一般瀏覽與網站檔案上傳的稽核。',example:'一般瀏覽僅記網域，或只啟用網站檔案上傳稽核。',scope:'Chrome／Edge 已保存的一般瀏覽紀錄。網站上傳另需支援的擴充。',note:'詳細模式會收集網址路徑、查詢字串與標題。分開啟停需升級端點；舊 Agent 遇到分開設定時會暫停兩項收集。',audience:'群組、端點或個別帳號'},
  upload:{short:'依網站、應用程式或帳號設定上傳速率上限。',example:'可將 uploads.example.com 或 OneDrive.exe 的上傳速率限制為 1000 Kbit/s（1 Mbit/s）。',scope:'網站規則限制該網域的全部傳出連線位元組（含 HTTPS 握手與請求），低速率仍會影響該網站操作；只作用於經本機代理的流量；程式與帳號規則使用 Windows QoS。三種類型可同時設定。',note:'這裡限制傳輸速率，不是單一檔案的大小門檻。請在端點明細確認代理／QoS 狀態。',audience:'群組或端點；帳號速率可在規則內指定'}
};
function policySetEditor(){
  const existing=selectedEditorSet(),readonly=user.role!=='admin';
  const p=policyEditorValues(existing);
  const fields={export:exportFields(p),...endpointModuleFields(p)};
  fields.website+=categoryRefsFields('website_blocked',existing)+categoryRefsFields('website_allowed',existing);
  fields.appcontrol+=categoryRefsFields('application_deny',existing);
  const active=new Set(existing?Object.entries(moduleKeys).filter(([,keys])=>keys.some(k=>k in existing.overrides||(existing.operations||[]).some(op=>op.path.split('.')[0]===k))).map(([key])=>key):[]);
  const options=Object.keys(moduleKeys).map(key=>`<label class="module-option ${active.has(key)?'selected':''}" data-module-option="${key}"><input type="checkbox" name="module_${key}" data-module-toggle="${key}" aria-controls="set-module-${key}" aria-expanded="${active.has(key)}" ${active.has(key)?'checked':''}><span class="module-option-copy"><span class="module-option-title"><strong>${moduleNames[key]}</strong><span class="module-option-state">${active.has(key)?'已加入':'未加入'}</span></span><small>${moduleGuides[key].short}</small></span></label>`).join('');
  const panels=Object.keys(moduleKeys).map(key=>{const g=moduleGuides[key],selected=active.has(key);return `<section id="set-module-${key}" class="module-settings-panel" data-module-panel="${key}" role="region" aria-labelledby="set-module-title-${key}" ${selected?'':'hidden'}><div class="module-settings-heading"><div><h3 id="set-module-title-${key}">${moduleNames[key]}設定</h3><p>${g.short}</p></div><span class="badge good">此策略負責設定</span></div><div class="module-settings-layout"><fieldset class="module-settings-fields" aria-label="${moduleNames[key]}設定選項" ${selected&&!readonly?'':'disabled'}>${fields[key]}</fieldset><div class="module-guide"><h4>使用範例</h4><p>${g.example}</p><h4>作用範圍</h4><p>${g.scope}</p><h4>套用對象</h4><p>${g.audience}</p><div class="module-guide-note">${g.note}</div></div></div></section>`;}).join('');
  return heading('POLICY EDITOR',existing?.id?'編輯策略集':'建立策略集','先選擇要管理的模組，再設定該模組的規則。','<button class="secondary" data-action="set-back">返回策略集</button>')+`<form id="set-form" class="card form-card"><fieldset ${readonly?'disabled':''}><div class="set-metadata"><label>策略名稱<input name="set_name" maxlength="100" required value="${esc(existing?.name||'')}"></label><label>說明<input name="set_description" maxlength="1000" value="${esc(existing?.description||'')}"></label><label class="toggle-label">啟用此策略集<input type="checkbox" name="set_enabled" ${!existing||existing.enabled?'checked':''}></label></div><h2>1. 選擇此策略要管理的模組</h2><p class="help module-inheritance-help"><strong>勾選才會顯示設定，並由此策略覆寫。</strong>未勾選代表沿用全域或其他繼承策略，並不是關閉該功能。</p><div class="module-picker set-module-picker">${options}</div><h2 class="module-settings-step">2. 設定已選模組</h2><p id="set-module-summary" class="help" aria-live="polite"></p><div id="set-module-empty" class="module-empty" ${active.size?'hidden':''}>請先勾選上方模組，對應的設定與功能說明會顯示在這裡。</div><div class="editor-fields">${panels}</div></fieldset><div class="form-actions"><span class="help">${existing?.id?`目前 v${existing.revision} · 發布新版本會影響 ${existing.assignment_count} 個指派`:'儲存後請到策略指派選擇目標'}<br>勾選模組不會立即套用；策略集須啟用並完成指派後，才會由 Agent 接收。</span>${readonly?'':'<button class="primary" type="submit">發布策略集</button>'}</div>${existing?.id&&!readonly?`<button class="text-button" type="button" data-action="set-archive" data-id="${existing.id}">封存此策略集</button>`:''}</form>`;
}
function syncSetModules(form){
  const selected=[];
  for(const key of Object.keys(moduleKeys)){
    const checkbox=form.querySelector(`[name="module_${key}"]`),active=checkbox.checked;
    const panel=form.querySelector(`[data-module-panel="${key}"]`),option=form.querySelector(`[data-module-option="${key}"]`);
    panel.hidden=!active;panel.querySelector('fieldset').disabled=!active||user.role!=='admin';
    checkbox.setAttribute('aria-expanded',String(active));option.classList.toggle('selected',active);
    option.querySelector('.module-option-state').textContent=active?'已加入':'未加入';
    if(active)selected.push(moduleNames[key]);
  }
  form.querySelector('#set-module-empty').hidden=selected.length>0;
  form.querySelector('#set-module-summary').textContent=selected.length?`此策略將覆寫 ${selected.length} 個模組：${selected.join('、')}。未選模組繼續沿用其他策略。`:'尚未選擇模組。';
  const button=form.querySelector('button[type="submit"]');if(button)button.disabled=!selected.length;
}
function targetOptions(kind,selected=''){if(kind==='global')return '<input name="target_id" value="" type="hidden"><p class="help">套用至全部有效端點。</p>';if(kind==='group')return `<label>群組<select name="target_id">${state.groups.map(g=>`<option value="${g.id}" ${g.id===selected?'selected':''}>${esc(g.path.join(' / '))}</option>`).join('')}</select></label>`;if(kind==='device')return `<label>單一端點<select name="target_id">${state.devices.filter(d=>!d.revoked).map(d=>`<option value="${d.id}" ${d.id===selected?'selected':''}>${esc(d.name)} · ${esc(groupPath(d.group_id))}</option>`).join('')}</select></label>`;return `<label>Windows 帳號<input name="target_id" required value="${esc(selected)}" list="known-users" placeholder="DOMAIN\\account"><datalist id="known-users">${state.known_users.map(name=>`<option value="${esc(name)}"></option>`).join('')}</datalist></label>`;}
function assignmentWorkspace(){const draft=assignmentDraft||{},kind=draft.target_type||'group';const available=state.policy_sets.filter(p=>kind!=='user'||p.user_compatible);return heading('POLICY ASSIGNMENTS','策略指派','群組會向下繼承，端點可有個別設定；有效策略可在端點明細追溯。')+(user.role==='admin'?`<form id="assignment-form" class="card form-card"><h2>建立指派</h2><div class="assignment-grid"><label>策略集<select name="set_id" required>${available.map(p=>`<option value="${p.id}" ${p.id===draft.set_id?'selected':''}>${esc(p.name)} · v${p.revision}${p.enabled?'':'（已停用）'}</option>`).join('')}</select></label><label>指派給<select name="target_type">${[['global','全部端點'],['group','群組（含子群組）'],['device','單一端點'],['user','個別 Windows 帳號']].map(([v,label])=>`<option value="${v}" ${kind===v?'selected':''}>${label}</option>`).join('')}</select></label><div id="assignment-target">${targetOptions(kind,draft.target_id)}</div><label>同層優先序（較高者優先）<input name="priority" type="number" min="0" max="1000" value="${draft.priority??100}" required></label></div><button class="primary" ${available.length?'':'disabled'}>預覽影響範圍 →</button><p class="help">順序：全域預設 → 全域指派 → 父群組 → 子群組 → 端點；個人可用設定最後覆寫。同層同優先序以後建立的指派優先，端點明細會提示衝突。</p></form>`:'')+card('目前指派',`${state.assignments.length} 個紀錄`,state.assignments.length?`<div class="table-wrap"><table><thead><tr><th>策略集</th><th>對象</th><th>優先序</th><th>建立時間</th><th></th></tr></thead><tbody>${state.assignments.map(a=>`<tr><td><strong>${esc(a.set_name)} · v${a.set_revision}</strong><small>${a.enabled&&a.set_enabled?'啟用':'停用'}</small></td><td>${{global:'全域',group:'群組',device:'端點',user:'個人'}[a.target_type]} · ${esc(a.target_label)}</td><td>${a.priority}</td><td>${date(a.created)}</td><td>${user.role==='admin'?`<button class="text-button" data-action="assignment-delete" data-id="${a.id}">移除指派</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:empty('尚未指派策略','全域預設仍持續有效；建立策略集後可指定群組、端點或帳號。'));}
function audit(){return detailedAudit();}
const safeDate=value=>value?date(value):'尚未回報';
function simpleValue(key,value){if(key==='browser_visit_detail')return value==='detailed'?'詳細網址與標題':'僅網域';if(key==='browser_upload_mode')return {follow:'隨瀏覽開關',enabled:'獨立啟用',disabled:'停用'}[value];if(key==='application_stop_mode')return value==='selected'?'僅指定程式':'所有程式';if(key==='website_control')return (value.enabled?'啟用':'停用')+' · '+value.browsers.join(' / ')+' · 封鎖 '+value.blocked.length+'／例外 '+value.allowed.length;if(key==='application_publishers')return value.map(x=>x.name).join('、')||'未設定';if(key==='usb_mode')return {allow:'允許／還原基準',read_only:'唯讀',block:'禁止讀寫'}[value]||value;if(key==='mode')return value==='enforce'?'阻擋':'觀察';if(key==='max_export_mb')return value+' MiB';if(key==='file_audit')return (value.enabled?'啟用':'停用')+' · '+(value.scope==='all_local'?'本機磁碟與網路文件開啟（0.4.142 起）':'註冊資料夾')+'；額外排除：'+(value.exclude_paths.map(path=>path==='@guarddesk:development-cache:v1'?'開發工具產物與快取':path==='@guarddesk:hidden-files:v1'?'隱藏檔案／資料夾':path===fileAccessAll?'完整程序存取（診斷）':path.startsWith(fileAccessInterval)?'互動有效秒數：'+path.slice(fileAccessInterval.length):path===fileAccessServices?'保留系統服務讀取（診斷）':path.startsWith(fileAccessProcess)?'讀取排除程式：'+path.slice(fileAccessProcess.length):fileExclusionText(path)).join('、')||'無');if(key==='upload_rules')return value.length?value.map(r=>({domain:'網站',app:'程式',user:'帳號'}[r.type]||r.type)+' '+r.target+'：'+r.rate_kbps+' Kbit/s').join('；'):'未設定規則';if(Array.isArray(value))return value.join('、')||'未設定';if(typeof value==='boolean')return value?'啟用':'停用';return String(value);}
function effectiveView(p){return `<div class="notice"><strong>有效策略 v${p.version}</strong> · ${esc(p.group_path.join(' / ')||'未分組')}<br>設定來源可逐欄追溯。這裡表示伺服器計算結果，實際原生控制狀態請查看基本資料。</div>${p.conflicts.length?`<div class="conflict-note">偵測到 ${p.conflicts.length} 個同層同優先序覆寫：${p.conflicts.map(c=>`${esc(fieldNames[c.field]||c.field)}：${esc(c.previous)} → ${esc(c.winner)}`).join('；')}</div>`:''}<div class="table-wrap"><table><thead><tr><th>設定</th><th>有效值</th><th>來源策略 / 版本</th><th>指派範圍</th></tr></thead><tbody>${Object.entries(p.body).map(([key,value])=>{const source=p.field_sources[key];return `<tr><td>${esc(fieldNames[key]||key)}</td><td class="policy-value">${esc(simpleValue(key,value))}</td><td><strong>${esc(source.name)}</strong><small>v${source.revision} · 優先序 ${source.priority}</small></td><td>${esc(source.scope)}</td></tr>`;}).join('')}</tbody></table></div><h3 class="subheading">策略計算順序</h3><ol class="source-list">${p.sources.map(source=>`<li><strong>${esc(source.name)} · v${source.revision}</strong><span>${esc(source.scope)} · ${source.fields.length} 個欄位${source.assigned_at?' · '+date(source.assigned_at):''}</span></li>`).join('')}</ol>`;}
function usbControlLabel(d){
  const n=d.native_usb;if(!n)return d.inventory.collectors?.windows?.usb?.status||'尚未安裝 USB 背景工作';
  if(n.status==='restored')return '已還原公司基準／背景工作已移除';
  if(!n.fresh)return 'USB 背景工作逾時未回報';
  if(n.status==='failed')return 'USB 套用失敗';
  if(!n.matches_policy)return '等待同步新 USB 策略';
  return n.verified_readback?'登錄設定已核對，待 USB 插拔驗收':'USB 設定核對失敗';
}
function usbControlNotice(d){
  const n=d.native_usb;
  if(!n)return `<div class="notice"><strong>USB 尚未由背景工作控制</strong><br>若一般 Agent 沒有管理員權限，僅指派策略不會限制 USB。請在受管端點的解壓目錄執行 <code>Install-Endpoint.cmd</code>，並完成 Windows 管理員驗證。它只安裝 USB 控制，不啟用全磁碟稽核。</div>`;
  return `<div class="notice"><strong>USB 原生控制：${esc(usbControlLabel(d))}</strong><br>目標：${esc(simpleValue('usb_mode',n.expected_mode))} · 背景工作回報：${esc(simpleValue('usb_mode',n.usb_mode))}<br>最後回報：${date(n.received)} · Deny_Read=${esc(String(n.registry?.Deny_Read??'未設定'))}／Deny_Write=${esc(String(n.registry?.Deny_Write??'未設定'))}${n.error?'<br>錯誤：'+esc(n.error):''}<br>設定讀回核對不等於實體 USB 已通過測試。請安全退出後重新插入，確認可讀取且無法新增／修改文件。${!n.fresh?'背景工作未即時回報，請檢查端點排程與連線。':''}</div>`;
}
function detailBasic(){const d=detailData.device,a=d.inventory;const collectors=a.collectors||{},outbox=a.outbox||{};const windows=collectors.windows||{};return `<div class="detail-summary"><div><span class="muted">連線</span>${status(d)}</div><div><span class="muted">有效設定</span><strong>${d.policy_received?'已接收':'尚未確認'} v${detailData.effective_policy.version}</strong></div><div><span class="muted">離線待補送</span><strong>${Number(outbox.pending||0)} 筆</strong></div><div><span class="muted">USB 原生控制</span><strong>${esc(usbControlLabel(d))}</strong></div></div>${usbControlNotice(d)}${documentReadinessPanel(d)}<div class="detail-columns"><section><h3>裝置資訊</h3>${[['端點名稱',d.name],...((d.registered_name&&d.registered_name!==d.name)?[['原註冊名稱',d.registered_name]]:[]),['群組',detailData.effective_policy.group_path.join(' / ')||'未分組'],['Windows 帳號',(a.user_accounts||[]).join(', ')||'尚未回報'],['作業系統',a.os||'尚未回報'],['Agent 版本',a.agent_version||'尚未回報'],['部署範圍',a.machine_agent?.scope==='all_logged_on_users'?'全機（各登入帳號）':'使用者安裝／尚未回報全機模式'],['本次回報帳號',a.agent_account||'尚未回報'],['IP 位址',(a.network_addresses||[]).join(', ')||d.last_address],['管理中心看到的來源位址',d.last_address||'尚未回報'],['MAC',a.mac_address||'尚未回報'],['開機時間',safeDate(a.boot_time)],['最後心跳',safeDate(d.last_seen)],['安裝／註冊',safeDate(d.enrolled_at)]].map(([name,value])=>`<div class="key-row"><span>${name}</span><strong>${esc(value)}</strong></div>`).join('')}</section><section><h3>收集器與容量</h3>${[['端點程序 CPU',collectors.performance?.cpu_machine_percent==null?'等待下一次取樣':collectors.performance.cpu_machine_percent+'%（整機容量）'],['程序私有記憶體',collectors.performance?.private_bytes==null?'尚未回報':(collectors.performance.private_bytes/1048576).toFixed(1)+' MiB'],['程序工作集',collectors.performance?.working_set_bytes==null?'尚未回報':(collectors.performance.working_set_bytes/1048576).toFixed(1)+' MiB'],['取樣範圍',collectors.performance?.process_scope==='server_and_agent_demo'?'本機示範含管理中心程序':'Agent 程序；不含 USB 背景工作／瀏覽器 host／PowerShell'],['USB 原生控制',usbControlLabel(d)],['USB 背景工作私有記憶體',d.native_usb?.resources?.private_bytes==null?'尚未回報':(d.native_usb.resources.private_bytes/1048576).toFixed(1)+' MiB'],['應用程式啟停稽核',d.extended_status?.process_audit?.status||'尚未安裝新版背景工作'],['應用程式管制',d.extended_status?.application_control||d.extended_status?.status||'尚未回報'],['應用程式收集器回報',safeDate(d.extended_status?.received)],['Chrome／Edge 瀏覽紀錄',browserHistoryLabel(d)],['瀏覽紀錄檢查時間',safeDate(collectors.browser_history?.checked_at)],['檔案 Security 稽核',collectors.security_log?.status||'尚未回報'],['原生目錄監看',collectors.directory_notifications?.status==='machine_worker_owned'?'由全機元件收集':collectors.directory_notifications?.active===undefined?'尚未啟動':collectors.directory_notifications.active+' 個磁碟／目錄'],['網站限速代理',collectors.website_proxy?.status||'尚未啟動'],['Windows QoS',windows.qos?.status||windows.status||'尚未回報'],['磁碟可用',a.disk_free===undefined?'尚未回報':(a.disk_free/1073741824).toFixed(1)+' GiB'],['最早待補送',safeDate(outbox.oldest_pending)]].map(([name,value])=>`<div class="key-row"><span>${name}</span><strong>${esc(value)}</strong></div>`).join('')}<div class="notice">not_installed／requires_admin／failed 均表示需要處理；「已接收」不代表 USB 或 QoS 已實機驗收。</div></section></div><details><summary>檢視原始資產與診斷資料</summary><pre>${esc(JSON.stringify(a,null,2))}</pre></details>`;}
function defenderIncidentPanel(d){
  const incident=d.defender_incident;
  if(!incident) return '';
  const labels={
    quarantined:'主程式已被 Defender 隔離',
    restored_pending:'主程式已還原，等待服務與心跳恢復',
    recovered:'已確認主服務與心跳恢復',
    unknown:'無法確認主程式的 Defender 隔離紀錄'
  };
  const heading=labels[incident.state];
  if(!heading) return '';
  const rows=[
    ['Defender 隔離時間',incident.quarantined_at],
    ['Defender 還原時間',incident.restored_at],
    ['中心確認恢復時間',incident.recovered_at]
  ].filter(([,value])=>Number.isFinite(value)&&value>0)
    .map(([label,value])=>`<div class="key-row"><span>${label}</span><strong>${esc(date(value))}</strong></div>`);
  const lastRestore=incident.last_restore_seen_at;
  if(Number.isFinite(lastRestore) && lastRestore>0 && lastRestore!==incident.restored_at){
    const label=lastRestore<incident.quarantined_at?'此檔案前次還原時間':'曾記錄此檔案還原，與本次隔離的關聯待確認';
    rows.push(`<div class="key-row"><span>${label}</span><strong>${esc(date(lastRestore))}</strong></div>`);
  }
  const service={running:'執行中',stopped:'已停止',unknown:'無法確認'}[incident.service_state];
  if(service) rows.push(`<div class="key-row"><span>最近回報的主服務狀態</span><strong>${service}</strong></div>`);
  if(incident.read_status==='unknown' && incident.state!=='unknown')
    rows.push('<p>最近一次無法完整查閱 Defender 紀錄，以上保留先前已確認的處置。</p>');
  return `<section class="notice" aria-label="Defender 診斷"><h3>${d.revoked?'撤銷前的最後診斷 · ':''}${heading}</h3>${rows.join('')}<button class="text-button" data-action="detail-refresh-security" data-id="${esc(d.id)}">重新讀取診斷</button></section>`;
}
function detailModeNotice(d){
  if(d.heartbeat_only){
    const applied = d.mode_ack === d.mode_revision;
    return '<div class="notice"><strong>只回報心跳</strong><p>' +
      (applied ? '管理員元件已回報解除 GuardDesk 管控。' : '中心已暫停收錄活動，等待端點管理員元件回報解除管控。') +
      ' 群組與策略指派保留，恢復後會套用當時有效的策略。</p></div>';
  }
  if(d.mode_revision && d.mode_ack !== d.mode_revision)
    return '<div class="notice">已要求恢復正常，等待端點管理員元件接收策略。</div>';
  return '';
}
function renderDetail(){if(!['basic','effective'].includes(detailTab))detailTab='basic';const d=detailData.device;dialog(d.name,`<div class="detail-heading"><div><span class="muted">${esc(detailData.effective_policy.group_path.join(' / ')||'未分組')}</span><p class="help">${esc(d.id)} · 最後一般心跳 ${esc(safeDate(d.last_seen))} · 最後元件聯絡 ${esc(safeDate(d.last_contact))} · 連續離線 ${d.offline_days==null?'尚無資料':d.availability==='offline'&&d.offline_days===0?'未滿 1 天':d.offline_days+' 天'}${d.last_offline_seconds?' · 上次離線 '+(d.last_offline_seconds<86400?'未滿 1 天':Math.floor(d.last_offline_seconds/86400)+' 天'):''}</p></div>${user.role==='admin'?`<div class="actions"><button class="secondary" data-action="detail-move">移動群組</button><button class="secondary" data-action="detail-assign">指派策略</button><button class="secondary" data-action="detail-heartbeat-mode" data-id="${esc(d.id)}" ${d.revoked?'disabled':''}>${d.heartbeat_only?'恢復正常':'只回報心跳'}</button><button class="text-button" data-action="purge-retire" data-id="${esc(d.id)}">直接退役並清除中心資料</button></div>`:''}</div><div class="section-tabs">${[['basic','基本資料'],['effective','有效策略與來源']].map(([key,name])=>`<button data-action="detail-tab" data-tab="${key}" class="${key===detailTab?'active':''}">${name}</button>`).join('')}</div>${defenderIncidentPanel(d)}${detailTab==="basic"?installationPanel(d):""}${detailModeNotice(d)}${uninstallPanel(d,true)}${detailTab==='basic'?(d.heartbeat_only?'<p>最後心跳 '+esc(safeDate(d.last_seen))+'</p>':detailBasic()):detailTab==='effective'?`<label class="principal-preview">預覽個人設定<select id="detail-principal"><option value="">機器設定</option>${[...new Set([...(d.inventory.user_accounts||[]),...(detailPrincipal?[detailPrincipal]:[])])].map(name=>`<option value="${esc(name)}" ${name===detailPrincipal?'selected':''}>${esc(name)}</option>`).join('')}</select></label>${effectiveView(detailData.preview_policy)}`:detailBasic()}`,true);$('#detail-principal')?.addEventListener('change',async e=>{detailPrincipal=e.target.value;await loadDetail(d.id);});}
async function loadDetail(id){detailData=await api('/api/device-detail?device_id='+encodeURIComponent(id)+(detailPrincipal?'&principal='+encodeURIComponent(detailPrincipal):''));renderDetail();}
async function showDeviceDetail(id){detailTab='basic';detailPrincipal='';await loadDetail(id);}
function bindManagement(){
  const setForm=$('#set-form');
  if(setForm){syncSetModules(setForm);setForm.addEventListener('change',e=>{if(e.target.matches('[data-module-toggle]'))syncSetModules(setForm);});}
  $('#fleet-search')?.addEventListener('input',e=>{fleetQuery=e.target.value;fleetPage=0;reloadFleetRows();});
  $('#set-form')?.addEventListener('submit',submitPolicySet);
  const assignmentForm=$('#assignment-form');
  assignmentForm?.querySelector('[name=target_type]').addEventListener('change',e=>{const f=new FormData(assignmentForm);assignmentDraft={set_id:f.get('set_id'),target_type:e.target.value,priority:Number(f.get('priority'))};render();});
  assignmentForm?.addEventListener('submit',e=>submitPolicyAssignment(e).catch(error=>toast(error.message)));
}
document.addEventListener('change',e=>{const checkbox=e.target.closest('[data-select-device]');if(!checkbox)return;checkbox.checked?fleetSelection.add(checkbox.dataset.selectDevice):fleetSelection.delete(checkbox.dataset.selectDevice);const b=$('#fleet-move-button');if(b){b.disabled=!fleetSelection.size;b.textContent=`移動已選端點 (${fleetSelection.size})`;}});
document.addEventListener('click',async e=>{
  const b=e.target.closest('[data-action]');if(!b||b.disabled)return;const action=b.dataset.action;
  if(!/^(fleet-|policy-tab|set-|assignment-|detail-)/.test(action))return;
  b.disabled=true;
  try{
    if(action==='detail-refresh-security' && b.dataset.id===detailData.device.id) await loadDetail(b.dataset.id);
    if(action==='detail-heartbeat-mode'){
      const d=detailData.device;
      if(d.id!==b.dataset.id)return;
      await api('/api/devices/heartbeat-mode',{device_id:d.id,enabled:!d.heartbeat_only,revision:d.mode_revision});
      await refresh();
      await loadDetail(d.id);
      toast(d.heartbeat_only?'已要求恢復正常':'已要求只回報心跳');
    }
    if(action==='fleet-group'){fleetGroup=b.dataset.id;fleetSelection.clear();render();}
    if(action==='fleet-collapse'){collapsedGroups.has(b.dataset.id)?collapsedGroups.delete(b.dataset.id):collapsedGroups.add(b.dataset.id);render();}
    if(action==='fleet-new-group')groupDialog();
    if(action==='fleet-edit-group')groupDialog(b.dataset.id);
    if(action==='fleet-delete-group'){const g=state.groups.find(g=>g.id===b.dataset.id);await api('/api/groups/delete',{id:g.id,revision:g.revision});fleetGroup='all';$('#dialog').close();await refresh();toast('空群組已刪除');}
    if(action==='fleet-move')moveDialog([...fleetSelection]);
    if(action==='fleet-assign-group'){page='policy';policyTab='assignments';assignmentDraft={target_type:'group',target_id:b.dataset.id};render();}
    if(action==='policy-tab'){policyTab=b.dataset.tab;editingSet=null;render();}
    if(action==='set-new'){templateDraft=null;editingSet='new';render();}
    if(action==='set-edit'){editingSet=b.dataset.id;render();}
    if(action==='set-back'){editingSet=null;render();}
    if(action==='set-assign'){policyTab='assignments';assignmentDraft={set_id:b.dataset.id,target_type:state.groups.length?'group':'global'};render();}
    if(action==='set-history')await policyHistory(b.dataset.id);
    if(action==='set-archive'){const p=state.policy_sets.find(p=>p.id===b.dataset.id);dialog('封存策略集',`<p>封存「${esc(p.name)}」。若仍有指派，請先移除指派或改用停用。</p><button class="danger" data-action="set-archive-confirm" data-id="${p.id}">確認封存</button>`);}
    if(action==='set-archive-confirm'){const p=state.policy_sets.find(p=>p.id===b.dataset.id);await api('/api/policy-sets/archive',{id:p.id,revision:p.revision});$('#dialog').close();editingSet=null;await refresh();toast('策略集已封存，版本紀錄仍保留');}
    if(action==='assignment-confirm'){await api('/api/assignments',pendingAssignment);pendingAssignment=null;assignmentDraft=null;$('#dialog').close();await refresh();toast('指派已建立，等待 Agent 接收');}
    if(action==='assignment-delete'){const a=state.assignments.find(a=>a.id===b.dataset.id);dialog('移除策略指派',`<p>移除「${esc(a.set_name)}」對「${esc(a.target_label)}」的指派，將重新使用其他繼承設定。</p><button class="danger" data-action="assignment-delete-confirm" data-id="${a.id}">確認移除</button>`);}
    if(action==='assignment-delete-confirm'){const a=state.assignments.find(a=>a.id===b.dataset.id);await api('/api/assignments/delete',{id:a.id,revision:a.revision});$('#dialog').close();await refresh();toast('指派已移除');}
    if(action==='detail-tab'&&['basic','effective'].includes(b.dataset.tab)){detailTab=b.dataset.tab;renderDetail();}
    if(action==='detail-move'){const row=detailData.device;const local=state.devices.find(d=>d.id===row.id);if(local)local.management_revision=row.management_revision;moveDialog([row.id]);}
    if(action==='detail-assign'){page='policy';policyTab='assignments';assignmentDraft={target_type:'device',target_id:detailData.device.id};$('#dialog').close();render();}
  }catch(error){toast(error.message);}finally{b.disabled=false;}
});

function uninstallPanel(d,readOnly=false){
 const j=d.uninstall;if(!j)return '';
 const full=j.mode==='remove_files_v1';const stages={pending:'等待',working:'處理中',ready:'完成',failed:'需處理'};
 const labels={closed:'已結束失敗工作，Agent 尚未移除',queued:'等待端點連線（尚未執行）',running:'處理中',failed:full?'未完成，請檢查；不自動重做刪除':'需要處理／會重試',completed:full?'Agent 程式、執行資料及啟動項目已清除':'原生工作已移除、一般 Agent 已停止（檔案保留）',expired:'未執行已過期'};
 const phases={queued:'尚未接收',prepared:'還原控制／準備獨立清理元件',deleting:'已停止 Agent，正在清除檔案',complete:'端點回報清除完成',review_required:'清理未完成，需查看本機移除報告'};
 const c=j.cleanup;const extra=full&&c?`<p>${esc(phases[c.phase]||c.phase)}${c.winerror!==null?' · Windows '+esc(c.winerror):''}</p>${c.phase==='complete'?`<p>${c.helper_cleanup==='reboot_pending'?'臨時移除程式已排定下次重新開機清除；不會自動重新開機。':'Agent 已移除；臨時移除程式尚未確認清除。'}保留少量移除報告，中心資料仍保留。</p>`:''}`:'';
 const auditChoice=c?.keep_process_audit?(c.phase==='complete'?'已依 MIS 指定保留 Windows 程序建立與終止稽核設定。':'MIS 已指定保留 Windows 目前的程序建立與終止稽核設定。'):'';
 const cause=j.error==='PROCESS_AUDIT_CONFLICT'?'Windows 程序建立或終止稽核已變更，還原已停止。':j.error;
 const closeAction=!readOnly&&user.role==='admin'&&c?.can_close_audit_conflict?'<button class="secondary" data-action="uninstall-close-conflict">核對程序稽核衝突並結案</button>':'';
 return `<div class="notice"><strong>遠端解除安裝：${esc(labels[j.status]||j.status)}</strong><p>一般 Agent：${esc(stages[j.main]||j.main)} · 管理員元件：${esc(stages[j.native]||j.native)} · 發起人：${esc(j.actor)}</p>${j.status==='closed'?'':extra}${auditChoice?`<p>${esc(auditChoice)}</p>`:''}${cause?`<p>${esc(cause)}</p>`:''}${closeAction}${readOnly?'':`<button class="secondary" data-action="uninstall-refresh" data-id="${esc(d.id)}">重新整理移除狀態</button>`}</div>`;
}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-action]');if(!b)return;try{
if(b.dataset.action==='uninstall-refresh')await loadDetail(b.dataset.id);
if(b.dataset.action==='uninstall-close-conflict'){
 const d=detailData.device,j=d.uninstall;
 dialog('核對移除工作並結案',`<p>端點 ${esc(d.name)} · 工作 <code>${esc(j.id)}</code></p><p>請在端點核對此工作的 prepare-error.json 有程序稽核衝突，並確認獨立清理尚未啟動。結案後可更新 Agent，再建立新的移除工作。</p><form id="close-conflict-form"><label>輸入端點完整名稱<input name="confirm_name" required autocomplete="off"></label><label><input type="checkbox" name="verified" required>我已核對同一筆工作的本機紀錄，確認因程序稽核衝突停止，清理尚未啟動</label><button type="submit" class="secondary">結束此筆失敗工作</button></form>`);
 $('#close-conflict-form').addEventListener('submit',async event=>{
   event.preventDefault();
   const f=new FormData(event.target);
   try{await api('/api/devices/uninstall/close-audit-conflict',{device_id:d.id,job_id:j.id,confirm_name:f.get('confirm_name'),verified_audit_conflict:f.has('verified')});await loadDetail(d.id);}
   catch(error){toast(error.message);}
 });
}
if(b.dataset.action==='uninstall-device'){
 const d=detailData?.device?.id===b.dataset.id?detailData.device:state.devices.find(x=>x.id===b.dataset.id);
 const supports=(d.inventory?.capabilities||[]).includes('remote_remove_files_v1');
 const canKeep=supports&&d.native_usb?.removal_keep_process_audit===true;
 const auditOption=canKeep?'<label><input type="checkbox" name="keep_process_audit">依 MIS 要求保留目前的 Windows 程序建立與程序終止稽核設定</label>':'<p class="help">如需保留公司現行程序稽核設定，請先更新端點管理員元件並等待其回報。</p>';
 dialog('指定端點遠端解除安裝',`<p>目標：<strong>${esc(d.name)}</strong>。完整移除會還原本產品管理的控制，停止 GuardDesk 服務、排程與程序，清除全機與各帳號下的 Agent 程式、身分、設定及未送出資料；不做完整備份。保留使用者文件、既有外部備份及中心資料。</p><p>端點須連線且安裝支援完整移除的配套新版 Agent。尚未開始的工作 24 小時後過期；程序占用、控制還原衝突或中斷會回報未完成，不以離線判定成功。獨立移除程式可能保留至下次重新開機，不自動重開機。</p>${supports?'':'<p class="notice">此端點尚未回報完整移除能力。請先更新 Agent，或使用通用移除包；目前仍可選擇保留檔案的舊解除安裝。</p>'}<form id="uninstall-form"><label>移除方式<select name="mode"><option value="remove_files_v1" ${supports?'selected':'disabled'}>完整移除 Agent 與檔案（不備份）</option><option value="retain_files" ${supports?'':'selected'}>停止並解除安裝，保留檔案</option></select></label><div id="uninstall-audit-option" ${supports?'':'hidden'}>${auditOption}</div><label>輸入端點完整名稱確認<input name="confirm_name" required autocomplete="off"></label><label>移除原因<textarea name="reason" required maxlength="300"></textarea></label><label><input type="checkbox" name="acknowledge_no_backup">我確認完整移除會刪除本機所有舊 Agent 身分及未送出資料，無完整備份可還原</label><button class="danger" type="submit">建立此端點的移除工作</button></form>`);
 const uninstallForm=$('#uninstall-form');
 uninstallForm.elements.mode.addEventListener('change',()=>{$('#uninstall-audit-option').hidden=uninstallForm.elements.mode.value!=='remove_files_v1';});
 uninstallForm.addEventListener('submit',async event=>{event.preventDefault();try{const form=new FormData(event.target);const mode=form.get('mode');await api('/api/devices/uninstall',{device_id:d.id,confirm_name:form.get('confirm_name'),reason:form.get('reason'),mode,keep_process_audit:mode==='remove_files_v1'&&form.has('keep_process_audit'),acknowledge_no_backup:form.has('acknowledge_no_backup')});await loadDetail(d.id);toast('已建立移除工作；請核對清除結果，端點離線不代表完成');}catch(error){toast(error.message);}});
}
}catch(error){toast(error.message);}});

Object.assign(kinds,{'device.uninstall_conflict_closed':'管理員已核對程序稽核衝突並結束移除工作','device.uninstall_requested':'管理員已要求移除此端點','device.uninstall_status':'端點移除狀態更新','agent.uninstall_prepared':'一般 Agent 已準備移除並補送日誌'});

function purgeFeedback(message,failed=false){
  let box=$('#purge-feedback');
  if(!box){box=document.createElement('div');box.id='purge-feedback';box.className='notice';$('#dialog-content').append(box);}
  box.hidden=false;box.setAttribute('role',failed?'alert':'status');box.setAttribute('aria-live','polite');box.textContent=message;
}
async function purgeJobs(){
  const data=await api('/api/devices/purge');
  const phases={events:'清除日誌與索引',days:'清除分日原文',relations:'清除端點關聯',sort_scan:'核對共用排序資料',sort_cleanup:'清除專屬排序資料',finish:'移除端點身分'};
  dialog('端點資料清除進度',`<p>分批背景執行；Server 重啟後續跑。已刪除的資料無法取消或還原。</p>${data.jobs.map(j=>`<section class="notice"><strong>${j.state==='completed'?'已完成':j.state==='paused'?'已暫停':j.state==='queued'?'已退役，排隊清除':esc(phases[j.phase]||j.phase)}</strong><p>端點 ${esc(j.device_id)} · 已刪除 ${Number(j.removed)} 筆日誌</p><p>${esc(j.error||'')}</p>${j.state==='paused'?`<button class="secondary" data-action="purge-retry" data-id="${esc(j.id)}">修復原因後繼續</button>`:''}</section>`).join('')||'<p>尚無清除工作。</p>'}<button class="secondary" data-action="purge-jobs">重新整理進度</button><p class="help">保留：${data.retains.map(esc).join('；')}。刪除後資料庫空白頁供後續重用，檔案大小不一定立即縮小；不是磁碟鑑識抹除。</p>`);
}

document.addEventListener('click',async event=>{
  const b=event.target.closest('[data-action]');if(!b||!b.dataset.action.startsWith('purge-')||b.disabled)return;
  b.disabled=true;
  try{
    if(b.dataset.action==='purge-jobs')await purgeJobs();
    if(b.dataset.action==='purge-retry'){await api('/api/devices/purge/retry',{id:b.dataset.id});await purgeJobs();}
    if(b.dataset.action==='purge-device'){
      const p=await api('/api/devices/purge/preview?device_id='+encodeURIComponent(b.dataset.id));
      dialog('永久刪除端點及中心資料',`<p>目標：<strong>${esc(p.name)}</strong><br><code>${esc(p.device_id)}</code></p><p>將刪除：${p.deletes.map(esc).join('；')}。</p><p>仍保留：${p.retains.map(esc).join('；')}。不會清除端點本機檔案，也不等於鑑識抹除。</p><p>開始後憑證立即失效；清除無法取消。重新安裝會建立新端點身分。先完成解除安裝或本機移除並撤銷，再操作此項。</p><form id="purge-form"><label>輸入端點完整名稱確認<input name="confirm_name" required autocomplete="off"></label><label class="publication-confirm"><input type="checkbox" name="acknowledge_scope" required><span>我已核對刪除範圍及保留項目，確認永久刪除</span></label><div id="purge-feedback" class="notice" role="status" aria-live="polite" hidden></div><button class="danger" type="submit">永久刪除此端點的中心資料</button><button class="secondary" type="button" data-action="purge-jobs">查看資料清除進度</button></form>`);
      $('#purge-form').addEventListener('submit',async e=>{
        e.preventDefault();const button=e.target.querySelector('button[type=submit]');if(button.disabled)return;button.disabled=true;let accepted=false;
        purgeFeedback('正在建立清除工作，請稍候。');
        try{const f=new FormData(e.target);await api('/api/devices/purge',{device_id:p.device_id,confirm_name:f.get('confirm_name'),acknowledge_scope:f.has('acknowledge_scope')});accepted=true;purgeFeedback('清除工作已建立，舊憑證已撤銷。');fleetSelection.delete(p.device_id);await refresh();await purgeJobs();toast('背景清除已開始，可在資料清除進度查看');}
        catch(error){purgeFeedback((accepted?'工作已建立，但讀取進度未完成：':'未收到工作建立成功的回覆：')+error.message+'。請點「查看資料清除進度」確認。',true);toast(error.message);}finally{button.disabled=accepted;}
      });
    }
  }catch(error){if($('#dialog').open)purgeFeedback(error.message,true);toast(error.message);}finally{b.disabled=false;}
});
document.addEventListener('click',async event=>{
  const b=event.target.closest('[data-action="purge-retire"]');if(!b||b.disabled)return;
  b.disabled=true;
  try{
    const p=await api('/api/devices/purge/retire-preview?device_id='+encodeURIComponent(b.dataset.id));
    dialog('直接退役並清除中心資料',`<p>目標：<strong>${esc(p.name)}</strong><br><code>${esc(p.device_id)}</code></p><p>不等待解除安裝或端點回報，立即停用舊憑證，再清除該身分的中心日誌、指派與相關紀錄。若有其他清除工作，會排隊自動接續。</p><p>這不會移除本機 Agent、還原 Windows 控制，或停止本機已開始的更新／動作；尚未補送的資料將不再接收。端點檔案請另用本機清除工具處理。</p><p>保留：${p.retains.map(esc).join('；')}。</p><form id="retire-form"><label>輸入端點完整名稱確認<input name="confirm_name" required autocomplete="off"></label><label class="publication-confirm"><input type="checkbox" name="acknowledge_scope" required><span>確認永久刪除此端點的中心資料</span></label><label class="publication-confirm"><input type="checkbox" name="acknowledge_no_uninstall" required><span>確認不等待解除安裝／未補送資料，本機程式需另行處理</span></label><div id="purge-feedback" class="notice" role="status" aria-live="polite" hidden></div><button class="danger" type="submit">確認直接退役並清除</button><button class="secondary" type="button" data-action="purge-jobs">查看資料清除進度</button></form>`);
    $('#retire-form').addEventListener('submit',async e=>{
      e.preventDefault();const button=e.target.querySelector('button[type=submit]');if(button.disabled)return;button.disabled=true;let accepted=false;
      purgeFeedback('正在退役端點並建立清除工作，請稍候。');
      try{const f=new FormData(e.target);const job=await api('/api/devices/purge/retire',{device_id:p.device_id,confirm_name:f.get('confirm_name'),acknowledge_scope:f.has('acknowledge_scope'),acknowledge_no_uninstall:f.has('acknowledge_no_uninstall')});accepted=true;purgeFeedback(job.state==='queued'?'舊憑證已撤銷，已排隊清除。':'舊憑證已撤銷，已建立清除工作。');fleetSelection.delete(p.device_id);await refresh();await purgeJobs();toast(job.state==='queued'?'端點已退役，資料已排隊清除':'端點已退役，資料清除已開始');}
      catch(error){purgeFeedback((accepted?'端點已退役，但讀取進度未完成：':'未收到退役成功的回覆：')+error.message+'。請查看資料清除進度。',true);toast(error.message);}finally{button.disabled=accepted;}
    });
  }catch(error){if($('#dialog').open)purgeFeedback(error.message,true);toast(error.message);}finally{b.disabled=false;}
});
Object.assign(kinds,{'device.retired_without_uninstall':'管理員直接退役端點（未驗證解除安裝）','device.purge_requested':'管理員要求永久刪除端點資料','device.purge_completed':'端點中心資料清除完成'});
