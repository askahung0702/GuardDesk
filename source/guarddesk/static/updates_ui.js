let updatesData={releases:[],jobs:[],presence:[]},updatesDirty=false;
let updatesFilter={q:'',state:'all',release:'',group:''},updatesPageNumber=1,updatesFilterDirty=false;
function updatesQueryString(){return new URLSearchParams({...updatesFilter,page:String(updatesPageNumber)}).toString();}
function captureUpdatesDraft(){
 const job=$('#update-job'),filter=$('#update-progress-filter'),upload=$('#update-import');
 if(!job)return null;
 return {job:updatesDirty?Object.fromEntries(new FormData(job)):null,filter:filter?Object.fromEntries(new FormData(filter)):null,file:updatesDirty?upload?.querySelector('[name=release]')?.files[0]:null,authorize:updatesDirty&&upload?.querySelector('[name=authorize]')?.checked,advanced:updatesDirty&&$('#advanced-release-import')?.open};
}
function restoreUpdatesDraft(d){
 if(!d)return;
 for(const [form,values] of [[$('#update-job'),d.job],[$('#update-progress-filter'),d.filter]])if(form&&values)for(const [key,value] of Object.entries(values)){const field=form.elements.namedItem(key);if(!field)continue;if(field.type==='checkbox')field.checked=value==='on';else if(field.type!=='file')field.value=value;}
 const upload=$('#update-import');if(upload){upload.querySelector('[name=authorize]').checked=Boolean(d.authorize);if(d.file){const transfer=new DataTransfer();transfer.items.add(d.file);upload.querySelector('[name=release]').files=transfer.files;}}
 if($('#advanced-release-import'))$('#advanced-release-import').open=Boolean(d.advanced);
 restoreEndpointSearches($('#update-job'));syncUpdateTarget($('#update-job'));
 if($('#update-cancel-waiting')&&updatesFilterDirty)$('#update-cancel-waiting').disabled=true;
}
function releaseOptions(){return updatesData.releases.filter(r=>r.deployment?.scope!=='server_only').map(r=>`<option value="${r.id}" ${r.id===updatesData.latest_release_id?'selected':''}>v${esc(r.version)}${r.id===updatesData.latest_release_id?' · 最新可用':''}${r.id===updatesData.bundled_release?.release_id?' · Server 隨附':''}</option>`).join('');}
function bundledVersionCard(){
 if(updatesData.bundled_release?.status==='remote_trial_manual_only')return card('遠端測試安裝包','獨立測試中心', '<div class="card-body"><p id="bundled-release-state" data-status="remote_trial_manual_only">此中心提供指定的遠端測試安裝包，請從「端點裝置」下載。集中更新尚未開放；安裝後仍需驗證遠端、UAC 與公司防護。</p></div>');
 const b=updatesData.bundled_release||{status:'not_packaged'},errors={missing_manifest:'隨附版本清單遺失，請重新放入完整管理中心程式。',integrity_failed:'隨附程式與版本清單不一致，請重新放入完整管理中心程式。',version_conflict:'相同版本已有不同成品，請確認管理中心與原發布版本。',signing_unavailable:'所內更新簽章資料遺失，請還原原有更新金鑰。',repository_full:'版本保留數已滿，請 MIS 歸檔舊版本。',storage_failed:'更新套件儲存異常，請檢查資料磁碟及原套件。',preparation_failed:'隨附版本尚未準備成功，請檢查管理中心資料目錄後重試。'};
 errors.source_not_private='請 MIS 確認管理中心程式目錄及上層目錄的擁有者與寫入權限後重試。';
 const diagnostic=b.diagnostic,reasons={untrusted_owner:'擁有者不受信任',untrusted_write:'其他帳戶可改寫此位置',permission_unreadable:'無法讀取安全資訊',null_dacl:'缺少存取控制',invalid_acl:'存取控制格式異常',acl_too_large:'存取控制超出上限',path_too_deep:'目錄層數超出上限',source_too_large:'來源檔案數超出上限'};
 const message=b.status==='server_only'?'此版本僅更新管理中心，既有 Agent 不需派送。':b.status==='ready'?'已就緒，可直接選擇端點派送。':b.status==='preparing'?'正在驗證並準備隨附版本，完成後會自動加入目標版本。':b.status==='not_packaged'?'此管理中心未含隨附版本，請使用完整管理中心執行包。':errors[b.code]||'隨附版本尚未就緒，請重試。';
 const scope=updatesData.server_release,components={server:'管理中心',native:'原生元件',main:'一般 Agent',updater:'獨立更新器'};
 return card('管理中心與端點發布範圍',scope?.scope==='server_only'?'本次只更新管理中心，不建立對應的 Agent 派送版本。':'本版包含端點修正；端點版本與管理中心版本分開判斷。',`<div class="card-body">${scope?`<p data-release-scope="${esc(scope.scope)}"><strong>管理中心 v${esc(scope.version)} · ${scope.scope==='server_only'?'僅管理中心':'需要更新端點'}</strong><br>本次元件：${scope.components.map(c=>components[c]||c).map(esc).join('、')}<br>基本通訊相容最低 Agent：${esc(scope.min_compatible_agent)}${scope.required_updater?'；新版更新器容量檢查：'+esc(scope.required_updater):''}</p>`:''}<p id="bundled-release-state" data-status="${esc(b.status)}"><strong>${b.version?'v'+esc(b.version):'隨附版本'}</strong> · ${esc(message)}</p>${diagnostic?`<div class="notice"><strong>需處理的位置：<code>${esc(diagnostic.path)}</code></strong><p>${esc(reasons[diagnostic.reason]||'來源權限未通過')}。請僅檢查此位置的權限；修正後按重新準備。</p></div>`:''}<p class="help">「最新」指此 Server 已提供的可用版本。系統自動驗證與簽署套件；派送對象及時間仍由 MIS 設定。</p>${['failed','stopped'].includes(b.status)?'<button type="button" class="secondary" id="bundled-release-retry">重新準備隨附版本</button>':''}<details id="advanced-release-import"><summary>進階：手動匯入其他版本</summary><form id="update-import"><label>Windows 發布 ZIP<input type="file" name="release" accept=".zip" required></label><label class="toggle-label">我已核對來源，授權將此可執行版本用於端點更新<input type="checkbox" name="authorize" required></label><p class="help">供特殊版本或回復使用。仍為未簽章內部試用，尚未完成公司 Authenticode／Defender 正式驗收。</p><button class="primary" type="submit">匯入並授權版本</button></form></details></div>`);
}
const updateStates={queued:'等待端點／元件就緒',waiting:'等待',downloading:'下載中',verifying:'驗證簽章與內容',applying:'切換程式中',restarting:'重新啟動與健康檢查',healthy:'已確認版本運作',rolled_back:'已回復舊版',failed:'失敗，請檢查',pending:'進行中',reserved:'已預約／等候就緒',completed:'一般與原生元件完成',cancelled:'已取消'};
function updateDelivery(j){
 const r=(updatesData.updater_refresh||[]).find(r=>r.device_id===j.device_id&&r.job_id===j.id);
 const labels={active:'背景切換／健康檢查',healthy:'已完成',rolled_back:'已回復原版',failed:'維護失敗，原版保留'};
 const h=j.update_health;
 const hint=h?.connection_hint?'<small><strong>部分連線</strong> · 一般心跳 '+esc(h.main_received?date(h.main_received):'尚未回報')+' · 原生 USB '+esc(h.native_received?date(h.native_received):'尚未回報')+'</small><small>'+esc(h.connection_hint)+'</small>':'';
 const listeners=['native','main'].filter(role=>j.delivery?.connected?.[role]).map(role=>role==='native'?'原生':'一般');
 const notification=listeners.length?'等候即時通知 · '+listeners.join('、'):'暫無元件等候即時通知';
 return '<small>'+esc(j.delivery?.message||'')+'</small>'+hint+'<small>'+notification+'</small>'+
   (r?'<small>獨立更新器 v'+esc(r.version)+' · '+esc(r.state==='active'&&r.expires<Date.now()/1000?'維護回報逾時，請檢查':labels[r.state]||r.state)+'</small>':'');
}
function retryPreview(j){
 if(!j||j.status!=='failed'||j.cancel_requested!=null||j.allow_downgrade||!j.device_id||!j.release_id||
    !updatesData.releases?.some(r=>r.id===j.release_id))return null;
 return {device_ids:[j.device_id],release_id:j.release_id,allow_downgrade:false,legacy_preflight_confirmed:false};
}
function updaterCell(item){
 const h=item.update_health;
 const last=h?.broker_received?'最後回報 '+date(h.broker_received):'尚無獨立回報';
 const status=item.status==='completed'?(item.verified?'<span class="badge good">目前驗收通過</span>':'<small>尚未確認整機符合此版</small>'):'';
 return '<td>'+esc(h?.broker||'版本未知')+'<small>'+esc(last)+'</small>'+status+
   (h&&!item.verified?installationBadge(h):'')+'</td>';
}
function updateJobStatus(job){
 if(job.status==='pending'&&job.cancel_requested!=null)return '已登記取消，等待安全結束';
 if(job.status==='cancelled'&&job.cancel_requested!=null)return '已取消後續派送';
 return updateStates[job.status]||job.status;
}
function updateJobRow(j){
 const open=['pending','reserved'].includes(j.status);
 const switching=['native','main'].some(role=>['applying','restarting'].includes(j.components[role]?.state));
 const expired=open&&!switching&&j.expires<=Date.now()/1000;
 const requested=j.cancel_requested!=null;
 const actions=open&&!expired&&!requested&&j.delivery?.code!=='updater_refresh';
 const cells=['native','main'].map(role=>{
  const c=j.components[role];
  const stopped=requested&&['queued','waiting','downloading','verifying'].includes(c?.state);
  const label=stopped?'已停止後續派送':updateStates[c?.state]||c?.state||'等待';
  return `<td>${esc(label)}<small>${c?.state==='restarting'?'目標版本，尚待確認 · ':''}${esc(c?.version||'')}${c?.error?' · '+esc(c.error):''}</small></td>`;
 }).join('');
 const notify=actions&&j.expires>Date.now()/1000?`<button class="secondary" data-update-notify="${esc(j.id)}">立即通知</button>`:'';
 const cancel=actions?`<button class="secondary" data-update-cancel="${esc(j.id)}" data-switching="${switching}">${switching?'登記取消':'取消工作'}</button>`:'';
 return `<tr data-update-job="${esc(j.id)}"><td><strong>${esc(j.name)}</strong><small>v${esc(j.version)} ${j.allow_downgrade?'· 允許回復':''}</small></td>
  <td>${esc(date(j.not_before))}</td>${cells}${updaterCell(j)}
  <td>${esc(expired?'已過期':updateJobStatus(j))}${requested?`<small>取消登記時間 ${esc(date(j.cancel_requested))}</small>`:''}${updateDelivery(j)}
  <button type="button" class="text-button" data-action="device" data-id="${esc(j.device_id)}">查看端點明細 →</button></td>
  <td>${notify} ${cancel}${retryPreview(j)?`<button class="secondary" data-update-recheck="${esc(j.id)}">重新預覽此端點</button>`:''}</td></tr>`;
}
function updateProgressCard(){
 const p=updatesData.progress||{total:0,page:1,pages:1,limit:50,cancel_waiting_total:0,mode:'jobs'},selected=(actual,value)=>actual===value?'selected':'';
 const choices={all:'全部工作紀錄',not_updated:'尚未更新／版本未知的端點',pending:'已送出，尚未完成',waiting:'等待中',running:'執行中',cancelling:'已登記取消，等待安全結束',completed:'一般與原生元件完成',failed:'失敗／已回復',cancelled:'已取消',expired:'已過期'};
 const filters=`<form id="update-progress-filter" class="card-body update-progress-filter"><label>電腦／帳號／部門<input name="q" maxlength="200" placeholder="搜尋電腦名稱、Windows 帳號或部門" value="${esc(updatesFilter.q)}"></label><label>查詢條件<select name="state">${Object.entries(choices).map(([v,label])=>`<option value="${v}" ${selected(updatesFilter.state,v)}>${label}</option>`).join('')}</select></label><label>目標版本<select name="release"><option value="">全部版本</option><option value="latest" ${selected(updatesFilter.release,'latest')}>最新可用版本</option>${(updatesData.history_releases||updatesData.releases).map(r=>`<option value="${r.id}" ${selected(updatesFilter.release,r.id)}>v${esc(r.version)}</option>`).join('')}</select></label><label>群組（含子群組）<select name="group"><option value="">全部群組</option><option value="unassigned" ${selected(updatesFilter.group,'unassigned')}>未分組</option>${state.groups.map(g=>`<option value="${g.id}" ${selected(updatesFilter.group,g.id)}>${esc(g.path.join(' / '))}</option>`).join('')}</select></label><div class="actions"><button class="primary" type="submit">搜尋</button><button class="secondary" type="button" id="update-filter-clear">清除條件</button></div></form>`;
 let table;
 if(p.mode==='devices'){
  table=(updatesData.pending_devices||[]).length?`<div class="table-wrap"><table id="update-progress-table"><thead><tr><th>端點／帳號</th><th>部門</th><th>一般 Agent</th><th>原生元件</th><th>獨立更新器／目前檢查</th><th>最近更新工作</th></tr></thead><tbody>${updatesData.pending_devices.map(d=>`<tr data-update-device="${d.id}"><td><strong>${esc(d.name)}</strong><small>${esc((d.accounts||[]).join('、')||'尚無帳號回報')}</small></td><td>${esc(d.department||'—')}</td><td>${esc(d.main_version||'版本未知')}<small>最後回報 ${esc(date(d.main_received))}</small></td><td>${esc(d.native_version||'版本未知')}<small>${d.native_received?'最後回報 '+esc(date(d.native_received)):'尚無原生元件回報'}</small></td>${updaterCell(d)}<td>${d.latest_job?`${esc(d.latest_job.expired?'已過期':updateJobStatus(d.latest_job))}<small>目標 v${esc(d.latest_job.version)}</small>`:'尚未派送'}</td></tr>`).join('')}</tbody></table></div>`:empty('沒有尚未更新的端點',p.target_version?'版本篩選沒有落後項目。另請到群組與端點查看「整機尚未驗收」。':'請先準備可用版本。');
 }else{
  table=updatesData.jobs.length?`<div class="table-wrap"><table id="update-progress-table"><thead><tr><th>端點／版本</th><th>時間（台北）</th><th>原生元件</th><th>一般 Agent</th><th>獨立更新器／目前檢查</th><th>工作／等待原因</th><th></th></tr></thead><tbody>${updatesData.jobs.map(updateJobRow).join('')}</tbody></table></div>`:empty('沒有符合條件的更新工作','可調整條件或清除篩選。');
 }
 const first=p.total?(p.page-1)*50+1:0,last=Math.min(p.page*50,p.total);
 const paging=`<div class="card-body update-progress-pager"><span id="update-page-summary">第 ${first}–${last} 筆，共 ${p.total} 筆 · 第 ${p.page}／${p.pages} 頁 · 每頁 50 筆</span><div class="actions">${[[1,'第一頁'],[p.page-1,'上一頁'],[p.page+1,'下一頁'],[p.pages,'最後一頁']].map(([n,label],i)=>`<button type="button" class="secondary" data-update-page="${n}" ${(i<2?p.page<=1:p.page>=p.pages)?'disabled':''}>${label}</button>`).join('')}</div></div>`;
 const cancellation=p.mode==='jobs'?`<div class="card-body"><button type="button" class="danger" id="update-cancel-waiting" ${!p.cancel_waiting_total||updatesFilterDirty?'disabled':''}>取消等待工作（${p.cancel_waiting_total}）</button><p class="help">依已搜尋條件跨全部頁數取消；只處理兩個元件都尚未領取的工作。已開始下載、重試、部分完成或切換中的工作會保留。每次最多 1,000 筆，超過時請縮小版本／群組範圍。</p></div>`:`<p class="help card-body">比對目標 ${p.target_version?'v'+esc(p.target_version):'尚無可用版本'}；納入從未派送及版本未知的端點。最後回報版本不代表目前在線或所有功能已驗收。</p>`;
 return card('更新進度','每 15 秒更新，編輯時暫停。工作紀錄保留原結果，整機驗收另核對目前版本、信任與心跳。',filters+cancellation+paging+table+paging.replace('id="update-page-summary"','data-update-page-summary-bottom'));
}
async function refreshUpdateProgress(){
 const b=$('#update-progress-filter button[type=submit]');if(b){b.disabled=true;b.textContent='查詢中…';}
 try{await refresh();}finally{if(b?.isConnected){b.disabled=false;b.textContent='搜尋';}}
}
function bindUpdateProgress(){
 const form=$('#update-progress-filter');
 form?.addEventListener('input',()=>{updatesFilterDirty=true;if($('#update-cancel-waiting'))$('#update-cancel-waiting').disabled=true;});
 form?.addEventListener('change',()=>{updatesFilterDirty=true;if($('#update-cancel-waiting'))$('#update-cancel-waiting').disabled=true;});
 form?.addEventListener('submit',async event=>{event.preventDefault();updatesFilter=Object.fromEntries(new FormData(form));if(updatesFilter.state==='not_updated'&&!updatesFilter.release){updatesFilter.release='latest';form.elements.release.value='latest';}updatesPageNumber=1;updatesFilterDirty=false;await refreshUpdateProgress();});
 $('#update-filter-clear')?.addEventListener('click',async()=>{updatesFilter={q:'',state:'all',release:'',group:''};updatesPageNumber=1;updatesFilterDirty=false;form.reset();form.elements.q.value='';form.elements.state.value='all';form.elements.release.value='';form.elements.group.value='';await refreshUpdateProgress();});
 document.querySelectorAll('[data-update-page]').forEach(b=>b.addEventListener('click',async()=>{updatesPageNumber=Number(b.dataset.updatePage);await refreshUpdateProgress();}));
 $('#update-cancel-waiting')?.addEventListener('click',async event=>{
  const b=event.currentTarget,scope=updatesQueryString();b.disabled=true;
  try{
   const preview=await api('/api/updates/cancel-waiting/preview?'+scope);
   if(page!=='updates'||scope!==updatesQueryString()||updatesFilterDirty)throw Error('查詢條件已變更，請重新搜尋後再取消。');
   if(!preview.can_confirm)throw Error(preview.total>preview.max_cancel?'符合條件超過 1,000 筆，請縮小版本或群組範圍。':'目前沒有可取消的未開始工作。');
   const ids=[...preview.job_ids];
   dialog('確認取消等待工作',`<p>將取消目前搜尋範圍內、跨所有頁數的 <strong>${preview.total}</strong> 筆未開始工作。</p><p>確認時會再次檢查；期間已開始下載或切換的工作會略過，之後新建的工作也不會取消。</p><button class="danger" id="update-cancel-waiting-confirm">確認取消 ${preview.total} 筆</button>`);
   $('#update-cancel-waiting-confirm').onclick=async event=>{const confirm=event.currentTarget;confirm.disabled=true;try{const result=await api('/api/updates/cancel-waiting',{job_ids:ids,confirm:'cancel_waiting'});$('#dialog').close();toast(`已取消 ${result.cancelled} 筆，略過 ${result.skipped} 筆狀態已變更的工作。`);await refresh();}catch(e){toast(e.message);confirm.disabled=false;}};
  }catch(e){toast(e.message);}finally{if(b.isConnected&&!updatesFilterDirty)b.disabled=false;}
 });
}
function updateEndpointDescription(d){
 const presence=updatesData.presence||[],n=presence.find(p=>p.device_id===d?.id&&p.role==='native'),m=presence.find(p=>p.device_id===d?.id&&p.role==='main');
 return `一般 ${m?.version||d?.inventory?.agent_version||'未知'}／原生 ${n?.version||d?.native_usb?.worker_version||'未知'} · 更新器 ${d?.update_health?.broker||'待回報'}${n&&m?'':' · 需先升級更新元件'}`;
}
function syncUpdateTarget(form){
 if(!form)return;const box=form.querySelector('[data-update-device]');if(!box)return;
 const enabled=form.elements.target.value==='device';box.hidden=!enabled;
 for(const input of box.querySelectorAll('input'))input.disabled=!enabled;
 refreshEndpointSearches(box);
}
function setUpdateTarget(form,target){
 if(!form)return;
 if(target.startsWith('device:')){form.elements.target.value='device';form.querySelector('[data-endpoint-search]')?.endpointSearch?.setValue(target.slice(7));}
 else form.elements.target.value=target;
 syncUpdateTarget(form);
}
function updateTargetBody(target,deviceID,devices,groups){
 const active=devices.filter(d=>!d.revoked);
 if(target==='all'){if(!active.length)throw Error('目前沒有可派送的端點。');return {device_ids:active.map(d=>d.id)};}
 if(target==='device'&&active.some(d=>d.id===deviceID))return {device_ids:[deviceID]};
 if(target.startsWith('group:')&&groups.some(g=>g.id===target.slice(6)))return {group_id:target.slice(6)};
 throw Error('請選擇有效的群組，或搜尋並選定一台端點。');
}
const certificatePath='/api/updates/certificates';
const certificateStates={all:'全部',missing:'缺少憑證',warning:'即將到期',review:'需 MIS 檢查',unknown:'待回報',ok:'信任完整',active:'有工作'};
const certificatePhases={requested:'等待 MIS 核准',approved:'待互動修復及驗證',checking:'等待回報',checked:'已重查',verified:'驗證完成',failed:'修復失敗',expired:'已過期',cancelled:'已取消'};
const certificateActions={request:'發起修復',approve:'核准修復',recheck:'重新檢查',fail:'登記失敗',cancel:'取消工作'};
function certificateExpiry(r){
 if(!r.expires)return '未回報';
 const note=r.level==='expired'?'已到期':/^(30|60|90)$/.test(r.level)?r.level+' 天內到期':'';
 return esc(date(r.expires))+(note?' <strong>'+esc(note)+'</strong>':'');
}
function certificateRows(rows){
 return rows.map((r,i)=>{
  const notes=r.issues.map(key=>installationIssues[key]).filter(Boolean);
  const message=r.phase?certificatePhases[r.phase]:r.last?'上次'+certificatePhases[r.last]:'—';
  const old=r.native&&/^0\.4\.(146|147)$/.test(r.native);
  return `<tr><td><input type="checkbox" data-cert-row="${i}" aria-label="選取 ${esc(r.name)}"></td>
   <td><strong>${esc(r.name)}</strong><small>原生 ${esc(r.native||'未回報')}</small><small>${r.received?esc(date(r.received)):'未收到回報'}</small></td>
   <td><strong>${esc(certificateStates[r.status])}</strong><small>${esc(notes.join('、'))}</small></td>
   <td>${certificateExpiry(r)}</td><td>${esc(message)}<small>${r.linked?'已保留更新':''}${old&&r.ticket?' 舊版重查至少等候 10 分鐘':''}</small></td>
   <td><button class="secondary" type="button" data-cert-history="${i}">紀錄</button></td></tr>`;
 }).join('')||'<tr><td colspan="6">目前沒有符合條件的端點</td></tr>';
}
function certificateTargets(rows,indices,action){
 return indices.map(i=>rows[i]).filter(r=>{
  if(action==='request')return !r.ticket&&r.eligible;
  if(action==='approve')return r.phase==='requested'&&r.can_approve;
  if(action==='recheck')return true;
  return !!r.ticket;
 }).map(r=>({device_id:r.device_id,ticket:r.ticket}));
}
let certificateView=0;
async function certificatePanel(options={}){
 const view=++certificateView;
 const filter={state:options.state||'all',q:options.q||'',page:options.page||1};
 const reload=(changes={})=>certificatePanel({...filter,...changes}).catch(e=>toast(e.message));
 const data=await api(certificatePath+'?'+new URLSearchParams(filter));
 if(view!==certificateView)return;
 const filters=Object.entries(certificateStates).map(([id,title])=>`<option value="${id}" ${id===filter.state?'selected':''}>${title}（${data.counts[id]}）</option>`).join('');
 const actions=Object.entries(certificateActions).map(([key,title])=>`<button type="button" class="${key==='request'?'primary':'secondary'}" data-cert-action="${key}" disabled>${title}</button>`).join('');
 dialog('公司憑證管理',`<section id="cert-panel">
 <p>${data.counts.all} 台端點　·　缺少 ${data.counts.missing} 台　·　即將到期 ${data.counts.warning} 台　·　需檢查 ${data.counts.review} 台　·　進行中 ${data.counts.active} 台</p>
 <p class="notice">先發起修復，核對公司核准的發行者及原機身分後由 MIS 核准。請在原端點依核准流程執行互動式維護。中心只要求重查，不直接寫入根憑證。隔離或驗章異常需先交資安檢查。</p>
 <form id="cert-search" class="actions"><input name="q" placeholder="搜尋電腦名稱" aria-label="搜尋電腦名稱" maxlength="80" value="${esc(filter.q)}"><select name="state" aria-label="憑證狀態">${filters}</select><button class="secondary">查詢／重新整理</button></form>
 <div class="actions">${actions}</div>
 <p id="cert-feedback" role="status">${esc(options.message||'勾選本頁端點後選擇操作。到期日及即時重查需 0.4.148 以上原生元件。')}</p>
 <div class="table-wrap"><table><thead><tr><th><input type="checkbox" id="cert-all" aria-label="選取本頁"></th><th>端點與回報</th><th>安裝信任</th><th>憑證到期日</th><th>工作狀態</th><th>查詢</th></tr></thead><tbody>${certificateRows(data.rows)}</tbody></table></div>
 <div class="actions"><button id="cert-prev" class="secondary" ${data.page<=1?'disabled':''}>上一頁</button>第 ${data.page} / ${data.pages} 頁，共 ${data.total} 台<button id="cert-next" class="secondary" ${data.page>=data.pages?'disabled':''}>下一頁</button></div>
 <details><summary>取得核准的互動式維護安裝檔</summary><p>下載至 MIS 目前的電腦。下載可能會啟用本站的共用 MSI 安裝授權。只供已核對適用版本的端點使用，請保留原身分與資料。下載或按核准均不代表已完成修復。</p><button type="button" class="secondary" id="cert-download">下載本站簽署 MSI</button></details></section>`,true);
 const root=$('#cert-panel'),boxes=[...root.querySelectorAll('[data-cert-row]')];
 const buttons=[...root.querySelectorAll('[data-cert-action]')],all=$('#cert-all');
 const selected=()=>boxes.filter(b=>b.checked).map(b=>Number(b.dataset.certRow));
 const targets=key=>certificateTargets(data.rows,selected(),key);
 const sync=()=>{
  const count=selected().length;
  all.checked=!!count&&count===boxes.length;
  all.indeterminate=count>0&&count<boxes.length;
  buttons.forEach(b=>{const key=b.dataset.certAction,n=targets(key).length;b.disabled=!n;b.textContent=certificateActions[key]+(n?' ('+n+')':'');});
 };
 boxes.forEach(b=>b.onchange=sync);
 all.onchange=()=>{boxes.forEach(b=>b.checked=all.checked);sync();};
 $('#cert-search').onsubmit=e=>{e.preventDefault();const f=new FormData(e.currentTarget);reload({q:f.get('q'),state:f.get('state'),page:1});};
 $('#cert-prev').onclick=()=>reload({page:data.page-1});
 $('#cert-next').onclick=()=>reload({page:data.page+1});
 $('#cert-download').onclick=async e=>{
  const b=e.currentTarget;b.disabled=true;
  try{await downloadEndpointPackage();}catch(error){toast(error.message);}finally{b.disabled=false;}
 };
 for(const b of buttons)b.onclick=async()=>{
  const key=b.dataset.certAction,items=targets(key);
  const notes={request:'建立待核准工作，並保留既有未領取的更新預約。',approve:'我已核對原端點、公司發行者及安裝來源。修復後通過檢查的預約更新可自動接續。',recheck:'只讀檢查。舊版本等候定期回報，重試至少間隔 30 秒。',cancel:'關聯的預約更新也會取消。',fail:'將記錄失敗並取消關聯預約，不會移除端點程式。'};
  const names=items.map(t=>data.rows.find(r=>r.device_id===t.device_id).name);
  if(!items.length||!confirm(`${certificateActions[key]} · ${items.length} 台\n${names.join('、')}\n${notes[key]}`))return;
  buttons.forEach(button=>button.disabled=true);
  try{
   const result=await api(certificatePath,{action:key,confirm:key,targets:items});
   if(view===certificateView&&root.isConnected)await reload({message:`${certificateActions[key]}已受理 ${result.changed.length} 台，略過 ${result.skipped.length} 台。請核對最新狀態及工作衝突。`});
  }catch(e){toast(e.message);sync();}
 };
 for(const b of root.querySelectorAll('[data-cert-history]'))b.onclick=async()=>{
  const row=data.rows[Number(b.dataset.certHistory)];
  try{
   const result=await api(certificatePath+'?device_id='+encodeURIComponent(row.device_id));
   if(view!==certificateView||!root.isConnected)return;
   const history=result.history.map(h=>`<tr><td>${h.kind==='repair'?'修復':'重查'}<small>${esc(h.id)}</small></td><td>${esc(h.actor)}<small>${esc(date(h.created))}</small></td><td>${esc(h.approved_by||'—')}<small>${h.approved_at?esc(date(h.approved_at)):''}</small></td><td>${esc(certificatePhases[h.state])}<small>${h.finished?esc(date(h.finished)):'期限 '+esc(date(h.expires))}</small></td><td>${esc(h.job_id||'—')}</td></tr>`).join('');
   dialog(row.name+' · 最近 30 筆憑證作業',`<div class="table-wrap"><table><thead><tr><th>工作</th><th>發起者</th><th>核准者</th><th>狀態</th><th>關聯更新</th></tr></thead><tbody>${history||'<tr><td colspan="5">尚無作業</td></tr>'}</tbody></table></div><button class="secondary" id="cert-back">返回憑證管理</button>`,true);
   $('#cert-back').onclick=()=>reload();
  }catch(e){toast(e.message);}
 };
}

function updatesPage(){
 const devices=state.devices.filter(d=>!d.revoked);
 return heading('AGENT UPDATES','Agent 集中更新','先試一台，再選群組分批派送。保留端點身分、策略與離線日誌。')+
 '<div class="actions"><button type="button" id="certificate-management" class="secondary">憑證管理</button><span>檢查公司憑證、到期預警與修復工作</span></div>'+
 `<div class="notice">0.4.17 支援背景更新 Agent、原生元件與獨立更新器，端點不需逐台核准，也不會跳出桌面通知。MIS 在此授權及派送，端點驗簽、保留備份並檢查健康，失敗時回復。派送前須確認實際更新器版本、容量與保留副本；舊更新器首次升級可能需要一次性修復，不能用 Server 已更新代替端點檢查。離線時上線後處理；使用者未登入時一般 Agent 等待登入，遠端協助中暫緩更新。</div>`+
 `<div class="grid">${bundledVersionCard()}${card('派送或回復版本','排程時間以台北為準；原生與一般元件各最多兩台並行更新。',`<form id="update-job" class="card-body"><label>目標版本<select name="release_id" required><option value="">請選擇</option>${releaseOptions()}</select></label><label>端點／群組<select name="target" required><option value="all">全部端點（${devices.length} 台）</option>${state.groups.map(g=>`<option value="group:${esc(g.id)}">群組：${esc(g.path.join(' / '))}（含子群組）</option>`).join('')}<option value="device">指定端點（輸入搜尋）</option></select></label><div data-update-device hidden><label for="update-device">指定端點</label>${endpointSearchField('update-device','device_id','',{activeOnly:true})}</div><details><summary>舊更新器首次升級：單台試用確認</summary><label class="toggle-label">已完成更新前檢查及必要修復，確認本次單台可升級<input name="legacy_preflight_confirmed" type="checkbox"></label><p class="help">這是管理者確認，不代表中心已讀取端點容量；不適用群組或全體派送。</p></details><label>開始時間（台北；空白表示現在）<input type="datetime-local" name="not_before"></label><label class="toggle-label">明確允許回復到指定舊版<input type="checkbox" name="allow_downgrade"></label><button type="submit" class="primary">預覽派送</button><p class="help">只短暫重啟 Agent 相關元件，不自動重新啟動 Windows；遠端協助進行中時等待結束。</p></form>`)}</div>`+
 updateProgressCard();
}
function showUpdateDispatch(preview){
 const labels={ready:'可更新',waiting:'等候上線／回報',needs_check:'需 MIS 檢查',conflict:'工作衝突',current:'已是目標版本'};
 const counts=Object.fromEntries(Object.keys(labels).map(key=>[key,0]));
 const rows=preview.targets.map(item=>{
  counts[item.state]++;
  const broker=item.broker_version?' · 更新器 '+item.broker_version:'';
  const received=item.broker_received?' · 最後回報 '+date(item.broker_received):'';
  return `<tr><td>${esc(item.name||item.device_id)}</td><td>${esc(labels[item.state])}</td><td>${esc(item.reason+broker+received)}</td></tr>`;
 }).join('');
 const summary=Object.entries(labels).map(([key,label])=>`${label} ${counts[key]} 台`).join(' · ');
 const repairs=preview.targets.filter(item=>item.repairable).length;
 dialog('確認派送 v'+preview.version,`<p>${summary}</p><p>開始 ${esc(date(preview.not_before))} · 預約到期 ${esc(date(preview.expires))}${preview.allow_downgrade?' · 允許回復舊版':''}</p>
 <details><summary>查看 ${preview.targets.length} 台端點明細</summary><div class="table-wrap"><table><thead><tr><th>端點</th><th>狀態</th><th>原因</th></tr></thead><tbody>${rows}</tbody></table></div></details>
 ${repairs?`<label><input type="checkbox" id="reserve-cert-repairs"> 為缺少公司憑證的 ${repairs} 台另建修復工作並保留更新</label><p>請到「憑證管理」核准及追蹤。核准且端點驗證通過後才會續派。未勾選則略過。</p>`:''}
 <div class="actions"><button class="primary" id="update-dispatch-confirm" ${counts.ready+counts.waiting?'':'disabled'}>派送並預約</button><button class="secondary" id="update-dispatch-ready" ${counts.ready?'':'disabled'}>只派就緒端點</button></div>`,true);
 let chosen=null;
 const buttons=[$('#update-dispatch-confirm'),$('#update-dispatch-ready')];
 const reserve=repairs?$('#reserve-cert-repairs'):null;
 if(reserve)reserve.onchange=()=>{buttons[0].disabled=!reserve.checked&&!counts.ready&&!counts.waiting;};
 for(const [i,button] of buttons.entries()){
  button.onclick=async()=>{
   if(chosen!==null&&chosen!==i)return;
   chosen=i;
   buttons.forEach(b=>b.disabled=true);
   try{
    if(reserve)reserve.disabled=true;
    const result=await api('/api/updates/jobs',{confirm:'deploy',preview_id:preview.preview_id,ready_only:i===1,...(i===0&&reserve?.checked?{reserve_repairs:true}:{})});
    updatesDirty=false;$('#dialog').close();
    toast(`已排程 ${result.scheduled} 台，已預約 ${result.reserved} 台，略過 ${result.skipped} 台。`+(result.repairs?'其中 '+result.repairs+' 台請到憑證管理核准。':''));
    await refresh();
   }catch(e){toast(e.message);button.disabled=false;}
  };
 }
}
function bindUpdates(){
 document.querySelectorAll('[data-update-recheck]').forEach(b=>b.addEventListener('click',async()=>{
   const body=retryPreview(updatesData.jobs.find(j=>j.id===b.dataset.updateRecheck));
   if(!body){toast('工作或版本已變動，請重新整理');return;}
   b.disabled=true;
   try{showUpdateDispatch(await api('/api/updates/jobs/preview',body));}
   catch(e){toast(e.message);}finally{b.disabled=false;}
 }));
 document.querySelector('#certificate-management')?.addEventListener('click',()=>certificatePanel().catch(e=>toast(e.message)));
 bindUpdateProgress();
 document.querySelector('#bundled-release-retry')?.addEventListener('click',async event=>{event.currentTarget.disabled=true;try{await api('/api/updates/bundled/prepare',{});await refresh();}catch(e){toast(e.message);event.currentTarget.disabled=false;}});
 document.querySelectorAll('[data-update-notify]').forEach(b=>b.addEventListener('click',async()=>{b.disabled=true;try{const r=await api('/api/updates/notify',{job_id:b.dataset.updateNotify});toast(r.message);await refresh();}catch(e){toast(e.message);b.disabled=false;}}));
 const upload=document.querySelector('#update-import'),job=document.querySelector('#update-job');
 [upload,job].filter(Boolean).forEach(f=>{f.addEventListener('change',()=>updatesDirty=true);f.addEventListener('input',()=>updatesDirty=true);});
 job?.elements.target.addEventListener('change',()=>syncUpdateTarget(job));syncUpdateTarget(job);
 upload?.addEventListener('submit',async event=>{event.preventDefault();const button=upload.querySelector('button');button.disabled=true;const file=upload.querySelector('[name=release]').files[0];try{if(!file||file.size>64*1024*1024)throw Error('請選擇不超過 64 MiB 的完整發布 ZIP');const response=await fetch('/api/updates/import',{method:'POST',headers:{'Content-Type':'application/zip','X-CSRF-Token':user.csrf,'X-GuardDesk-Authorize':'update-release'},body:file});const result=await response.json();if(!response.ok)throw Error(result.error||'匯入失敗');updatesDirty=false;toast('已匯入版本 '+result.version+'，請先派送一台');await refresh();}catch(e){toast(e.message);button.disabled=false;}});
 job?.addEventListener('submit',async event=>{
  event.preventDefault();if(!validateEndpointSearches(job))return;
  const button=job.querySelector('button[type=submit]');button.disabled=true;
  try{
   const fields=new FormData(job),target=fields.get('target')||'';
   const selection=target==='all'?{all_endpoints:true}:updateTargetBody(target,fields.get('device_id')||'',state.devices,state.groups);
   const body={...selection,release_id:fields.get('release_id'),legacy_preflight_confirmed:target==='device'&&fields.get('legacy_preflight_confirmed')==='on',allow_downgrade:fields.get('allow_downgrade')==='on'};
   if(fields.get('not_before'))body.not_before=new Date(fields.get('not_before')+':00+08:00').getTime()/1000;
   showUpdateDispatch(await api('/api/updates/jobs/preview',body));
  }catch(e){toast(e.message);}finally{button.disabled=false;}
 });
 document.querySelectorAll('[data-update-cancel]').forEach(b=>b.addEventListener('click',()=>{
  const switching=b.dataset.switching==='true';
  const target=updatesData.jobs.find(j=>j.id===b.dataset.updateCancel);
  if(!target){toast('工作已變更，請重新整理。');return;}
  const note=switching?'目前元件會完成切換或回復。中心收到結果後會結束這筆工作，已完成的版本會保留。':'尚未切換時會立即取消。若確認時已進入切換，會改為登記取消，等端點安全結束。';
  dialog(switching?'登記取消後續派送':'確認取消更新',
   '<p><strong>'+esc(target.name)+' · v'+esc(target.version)+'</strong></p><p>'+note+'</p><p>只停止這筆工作的後續派送。若端點無法回報，仍需 MIS 檢查。</p><button class="danger" id="update-cancel-confirm">'+(switching?'確認登記取消':'確認取消')+'</button>');
  const confirm=document.querySelector('#update-cancel-confirm');
  confirm.onclick=async()=>{
   confirm.disabled=true;
   try{
    const result=await api('/api/updates/cancel',{job_id:b.dataset.updateCancel,defer_if_switching:true});
    document.querySelector('#dialog').close();
    if(result.message)toast(result.message);
    await refresh();
   }catch(e){toast(e.message);confirm.disabled=false;}
  };
 }));
}
