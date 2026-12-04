'use strict';
Object.assign(labels,{reports:'稽核總表',archives:'日誌備份匯出'});
const actionNames={changes:'所有異動',all:'異動與讀取',created:'新增',modified:'修改（歷史）',written:'寫入／儲存活動',deleted:'刪除',moved:'移動',renamed:'重新命名',opened:'讀取'};
let reportDateMode='today',reportDefaultDay=todayTaipei();
let reportSettings={start:todayTaipei(),end:todayTaipei(),action:'changes',device:''},reportData=null,reportChart='bar',reportPage=0;
let archiveSettings={start:todayTaipei(),end:todayTaipei(),basis:'occurred',csv:true},archiveData=null;
let retentionDraft={destination:null,keep_days:90,recipient:null};
let auditPerson=null,auditPersonLabel='',auditReportAction='changes',auditEndExclusive=true,auditReportDevice=null;
function applyDefaultQueryDates(reset=false){
  const day=todayTaipei();
  if(reset||(auditDateMode==='today'&&auditDefaultDay!==day)){auditStart=day+'T00:00';auditEnd=nextTaipeiDay(day)+'T00:00';auditEndExclusive=true;auditDateMode='today';auditDefaultDay=day;offset=0;}
  if(reset||(reportDateMode==='today'&&reportDefaultDay!==day)){reportSettings.start=day;reportSettings.end=day;reportDateMode='today';reportDefaultDay=day;reportPage=0;}
}
const palette=['#087f72','#316eae','#b67a20','#8c5ac1','#c45469','#3995a5','#697955','#7466ae'];
function reportQueryString(){return new URLSearchParams({...reportSettings,group_by:"device"}).toString();}
function reportDates(prefix,settings){return `<label>開始日期（台北）<input type="date" name="start" aria-label="${prefix}開始日期" required value="${esc(settings.start)}"></label><label>結束日期（含當日）<input type="date" name="end" aria-label="${prefix}結束日期" required value="${esc(settings.end)}"></label>`;}
function reportBar(people){
  const rows=people.slice(reportPage*50,reportPage*50+50),max=Math.max(1,...people.map(p=>p.n));
  return `<div class="report-chart-scroll"><svg class="report-bars" viewBox="0 0 1000 ${Math.max(rows.length*36,70)}" role="img" aria-label="電腦異動筆數長條圖">${rows.map((r,i)=>{const index=reportPage*50+i,y=i*36,w=Math.max(2,r.n/max*500);return `<g tabindex="0" role="button" aria-label="${esc(r.label)} ${r.n} 筆，查看明細" data-report-person="${index}"><title>${esc(r.label)}：${r.n} 筆</title><text x="5" y="${y+23}" class="chart-name">${esc(r.label.length>21?r.label.slice(0,20)+'…':r.label)}</text><rect x="320" y="${y+6}" height="24" width="${w.toFixed(2)}" fill="${palette[index%palette.length]}" rx="3"/><text x="${(830).toString()}" y="${y+23}">${r.n.toLocaleString()} 筆</text></g>`;}).join('')}</svg></div>`;
}
function reportPie(people,total){
  let angle=-Math.PI/2;const slices=[];
  const all=[...people];const other=total-people.reduce((sum,r)=>sum+r.n,0);if(other>0)all.push({label:'超過顯示上限的其餘電腦',n:other});
  all.forEach((r,i)=>{const sweep=r.n/total*Math.PI*2,end=angle+sweep;let shape;
    if(sweep>=Math.PI*2-.0000001)shape='<circle cx="220" cy="220" r="180"/>';
    else shape=`<path d="M 220 220 L ${(220+Math.cos(angle)*180).toFixed(3)} ${(220+Math.sin(angle)*180).toFixed(3)} A 180 180 0 ${sweep>Math.PI?1:0} 1 ${(220+Math.cos(end)*180).toFixed(3)} ${(220+Math.sin(end)*180).toFixed(3)} Z"/>`;
    slices.push(`<g ${i<people.length?`data-report-person="${i}" tabindex="0" role="button"`:''} fill="${palette[i%palette.length]}" aria-label="${esc(r.label)} ${r.n} 筆"><title>${esc(r.label)}：${r.n} 筆（${(r.n/total*100).toFixed(2)}%）</title>${shape}</g>`);angle=end;
  });
  return `<div class="report-pie"><svg viewBox="0 0 440 440" role="img" aria-label="全體電腦異動筆數圓餅圖">${slices.join('')}</svg><div class="report-pie-legend"><p>圓餅依目前篩選範圍的全體電腦計算，點選區塊或電腦名稱查看明細。</p>${people.slice(0,20).map((r,i)=>`<button class="text-button" data-report-person="${i}"><svg viewBox="0 0 16 16" aria-hidden="true"><rect width="16" height="16" rx="3" fill="${palette[i%palette.length]}"/></svg><span>${esc(r.label)}</span><strong>${r.n.toLocaleString()} 筆 · ${(r.n/Math.max(1,total)*100).toFixed(1)}%</strong></button>`).join('')}${people.length>20?'<p>其餘電腦可由下方排名表選取。</p>':''}</div></div>`;
}
function reportTrend(rows){
  if(!rows.length)return '';
  const high=Math.max(1,...rows.map(r=>r.n)),points=rows.map((r,i)=>`${30+(rows.length===1?450:i/(rows.length-1)*920)},${130-r.n/high*100}`).join(' ');
  return `<div class="report-trend"><svg viewBox="0 0 1000 170" role="img" aria-label="每日異動筆數趨勢"><line x1="30" y1="130" x2="950" y2="130" stroke="#d9e4e8"/><polyline points="${points}" fill="none" stroke="#087f72" stroke-width="3"/>${rows.length<=90?rows.map((r,i)=>`<circle cx="${30+(rows.length===1?450:i/(rows.length-1)*920)}" cy="${130-r.n/high*100}" r="4" fill="#087f72"><title>${esc(r.day)}：${r.n} 筆</title></circle>`).join(''):''}${rows.length===1?`<text x="390" y="22">${rows[0].n.toLocaleString()} 筆</text>`:''}<text x="30" y="160">${esc(rows[0].day)}</text><text x="850" y="160">${esc(rows.at(-1).day)}</text></svg></div>`;
}
function reportsPage(){
  const d=reportData,people=d?.items||[],rows=people.slice(reportPage*50,reportPage*50+50);
  return heading('AUDIT SUMMARY','稽核總表','預設台北當天、排名每頁 50 台；以事件發生日期統計，預設只計檔案異動，依 Agent 註冊的電腦名稱排名，點選電腦、長條或圓餅查看明細。')+
    `<section class="card report-filter"><form id="report-form" class="toolbar audit-toolbar">${reportDates('總表',reportSettings)}<label>操作範圍<select name="action">${Object.entries(actionNames).map(([v,n])=>`<option value="${v}" ${v===reportSettings.action?'selected':''}>${n}</option>`).join('')}</select></label><label>端點<select name="device"><option value="">全部端點</option>${state.devices.map(x=>`<option value="${esc(x.id)}" ${x.id===reportSettings.device?'selected':''}>${esc(x.name)}</option>`).join('')}</select></label><button class="primary">查詢總表</button><button class="secondary" type="button" data-report-today>今天</button><button class="secondary" type="button" data-report-week>最近 7 天</button></form></section>`+
    (d?`${!d.caught_up||d.error?`<div class="notice">${esc(d.error||'背景整理歷史紀錄中；以下是已整理的部分結果。')} 已索引至事件 #${d.cursor}／目前 #${d.source_head}，每 15 秒更新，可繼續操作其他畫面。</div>`:''}${d.truncated?'<div class="notice">電腦超過 1000 台；表格與長條顯示前 1000，圓餅另含其餘電腦合計。請縮小日期或指定端點查看其餘帳號。</div>':''}<div class="stats report-stats"><div class="stat"><small>異動／讀取日誌筆數</small><div class="stat-value">${d.total.toLocaleString()}</div></div><div class="stat"><small>涵蓋電腦數</small><div class="stat-value">${d.device_total.toLocaleString()}</div></div><div class="stat"><small>移動／重新命名筆數</small><div class="stat-value">${d.breakdown.filter(x=>["moved","renamed"].includes(x.action)).reduce((n,x)=>n+x.n,0).toLocaleString()}</div></div><div class="stat"><small>刪除日誌筆數</small><div class="stat-value">${(d.breakdown.find(x=>x.action==='deleted')?.n||0).toLocaleString()}</div></div></div><section class="card"><div class="card-heading"><div><h2>全體電腦分布</h2><p>顏色只為區分電腦；沒有操作帳號的日誌也會計入所屬電腦。</p></div><div class="actions"><button class="${reportChart==='bar'?'primary':'secondary'}" data-report-chart="bar">長條圖</button><button class="${reportChart==='pie'?'primary':'secondary'}" data-report-chart="pie">圓餅圖</button></div></div>${d.total?(reportChart==='bar'?reportBar(people):reportPie(people,d.total)):empty('此期間沒有符合的異動日誌','確認日期、操作、端點及收集器狀態。')}<div class="table-wrap"><table><thead><tr><th>排名</th><th>電腦名稱</th><th>筆數</th><th>占比</th><th>刪除</th><th>新增</th><th>最近操作（台北）</th><th></th></tr></thead><tbody>${rows.map((r,i)=>`<tr><td>${r.rank}</td><td><button class="text-button" data-report-person="${reportPage*50+i}">${esc(r.label)}</button></td><td>${r.n.toLocaleString()}</td><td>${(r.n/Math.max(1,d.total)*100).toFixed(1)}%</td><td>${r.deleted}</td><td>${r.created}</td><td>${date(r.last_seen)}</td><td><button class="text-button" data-report-person="${reportPage*50+i}">查看明細 →</button></td></tr>`).join('')}</tbody></table></div><div class="pagination"><span>共 ${people.length} 台電腦，本頁 ${people.length?reportPage*50+1:0}–${Math.min((reportPage+1)*50,people.length)}；長條每頁 50 台</span><button class="secondary" data-report-prev ${reportPage===0?'disabled':''}>上一頁</button><button class="secondary" data-report-next ${(reportPage+1)*50>=people.length?'disabled':''}>下一頁</button></div></section><section class="card"><div class="card-heading"><h2>每日趨勢與操作分布</h2></div><div class="card-body">${reportTrend(d.trend)}<div class="module-chips">${d.breakdown.map(x=>`<span class="badge">${esc(actionNames[x.action])} ${x.n.toLocaleString()}</span>`).join('')}</div></div></section><div class="notice">${esc(d.meaning)}。電腦名稱沿用管理中心登錄資料，背景程式活動也可能計入；操作帳號仍保留在事件明細，不以電腦名稱代替操作人員。此排名不是工作時數。</div>`:empty('統計資料載入中','可按右上方重新整理。'));
}
function bytesLabel(n){return n>=1024**3?(n/1024**3).toFixed(2)+' GiB':n>=1024**2?(n/1024**2).toFixed(1)+' MiB':n.toLocaleString()+' bytes';}
function retentionSection(data){
  if(!data)return '';
  const a=data.alert,d=a.delivery;
  const volume=(data.volume||'Server 資料磁碟').replace(/\\$/,'');
  const low=a.free_bytes!=null&&a.free_bytes<data.threshold_bytes;
  const active=data.jobs.some(j=>['queued','running'].includes(j.state));
  const states={queued:'等待處理',running:'執行中',completed:'完成',failed:'暫停'};
  const delivery={queued:'等待寄送',preparing:'準備寄送',sending:'寄送中',accepted:'M365 已接受',failed:'寄送失敗',cancelled:'已取消',unknown:'寄送結果待確認'};
  return '<section class="card"><div class="card-heading"><h2>磁碟告警與 NAS 封存</h2></div>'+
    '<div class="card-body">'+
    '<p class="'+(low?'warn':'')+'"><strong>'+esc(volume)+' 可用空間 '+(a.free_bytes==null?'待偵測':bytesLabel(a.free_bytes))+'</strong>'+
    (a.observed?' · '+date(a.observed):'')+'</p>'+
    '<p>低於 20 GiB 時，每天通知 MIS 一次（台北時間）。封存及清理須由 MIS 在此啟動。</p>'+
    '<form id="storage-alert-form" class="toolbar"><label>MIS 收件信箱<input name="recipient" type="email" maxlength="254" value="'+esc(retentionDraft.recipient??a.recipient)+'"></label>'+
    '<button class="secondary">儲存收件信箱</button></form>'+
    (d?'<p>'+esc(d.day)+' · '+esc(delivery[d.state]||d.state)+(d.message?' · '+esc(d.message):'')+'</p>':'')+
    (!a.mail_ready?'<p class="warn">請先完成 M365 寄件帳號、應用程式與密鑰設定。</p>':'')+
    '<p class="help">沿用「每日郵件報表」的 M365 寄件設定。清空信箱後儲存即可停寄容量通知。</p>'+
    '<form id="nas-retention-form" class="toolbar audit-toolbar">'+
    '<label>NAS 路徑<input name="destination" required maxlength="180" value="'+esc(retentionDraft.destination??data.root)+'"></label>'+
    '<label>保留天數<input name="keep_days" type="number" min="1" max="3650" required value="'+esc(retentionDraft.keep_days)+'"></label>'+
    '<button class="primary" '+(!data.root||active?'disabled':'')+'>備份並清理</button></form>'+
    (!data.root?'<p class="warn">請先在 Server 設定 NAS 備份根目錄。</p>':'')+
    '<p class="help">依台北接收日期分日封存，只清理已通過 NAS 驗證的歷史稽核日誌。已封存的明細在 NAS 讀取；舊式主庫空間由 SQLite 重用，日檔移除後才會直接釋放磁碟空間。</p></div>'+
    (data.jobs.length?'<div class="table-wrap"><table><thead><tr><th>建立時間／人員</th><th>接收日期早於</th><th>狀態</th><th>已備份／已清理</th><th>日檔釋放空間</th></tr></thead><tbody>'+
    data.jobs.map(j=>'<tr><td>'+date(j.created)+'<small>'+esc(j.actor)+'</small></td><td>'+esc(j.cutoff)+
      '</td><td>'+esc(states[j.state]||j.state)+'<small>'+esc(j.day||'')+'</small><small>'+esc(j.error||'')+'</small>'+
      (j.state==='failed'?'<button type="button" class="text-button" data-nas-retry="'+esc(j.id)+'" '+(active?'disabled':'')+'>重試</button>':'')+
      '<details><summary>備份位置</summary><p class="full-path">'+esc(j.destination)+'</p><p>工作 '+esc(j.id)+'</p></details></td><td>'+
      j.archived.toLocaleString()+'／'+j.removed.toLocaleString()+'</td><td>'+bytesLabel(j.released)+'</td></tr>').join('')+
    '</tbody></table></div>':'')+'</section>';
}

function archivesPage(){
  const d=archiveData||{jobs:[],root:'',database_bytes:0,wal_bytes:0,archive_bytes:0};
  const names={queued:'等待處理',running:'匯出／驗證中',cancelling:'正在中止',completed:'已完成並通過驗證',failed:'失敗',interrupted:'Server 重啟中斷',cancelled:'已取消'};
  return heading('AUDIT BACKUP','日誌備份匯出','依年月／日期建立資料夾，保留原始事件、完整路徑與網址；不包含員工原始文件。')+retentionSection(d.retention)+
    `<div class="stats report-stats"><div class="stat"><small>目前資料庫檔案</small><div class="stat-value archive-size">${bytesLabel(d.database_bytes)}</div></div><div class="stat"><small>目前 WAL 檔案</small><div class="stat-value archive-size">${bytesLabel(d.wal_bytes)}</div></div><div class="stat"><small>已完成 ZIP 大小合計</small><div class="stat-value archive-size">${bytesLabel(d.archive_bytes)}</div></div></div><section class="card"><div class="card-heading"><h2>建立日期區間備份</h2></div><form id="archive-form" class="toolbar audit-toolbar">${reportDates('備份',archiveSettings)}<label>日期分類基準<select name="basis"><option value="occurred" ${archiveSettings.basis==='occurred'?'selected':''}>事件發生日期</option><option value="received" ${archiveSettings.basis==='received'?'selected':''}>Server 接收日期</option></select></label><label class="archive-check"><input name="csv" type="checkbox" ${archiveSettings.csv?'checked':''}>同時產生 CSV</label><button class="primary">建立匯出工作</button></form><div class="card-body"><p>例如：<code>202610/20261019/events-20261019-0001.jsonl.gz</code>，同日大量資料會自動分檔。另附每日清單、總清單與 SHA-256，完成驗證後才能下載 ZIP。</p><p class="full-path">Server 保存目錄：${esc(d.root||'等待讀取')}</p></div></section><div class="notice"><strong>匯出後保留原資料。</strong>匯出不會縮小資料庫，備份本身也占用磁碟；下載後可另存 NAS。請確認備份後再決定後續清理。此為日誌備份，不是包含帳號、策略、憑證的管理中心完整還原備份。以建立工作時的事件序號為界；後續離線補回的舊日期日誌不在該次備份，可重新匯出同日期，兩次會分開保存。</div><section class="card"><div class="card-heading"><h2>最近 50 筆匯出工作</h2><p>背景分批執行；每 15 秒更新，可繼續使用其他管理畫面。</p></div><div class="table-wrap"><table><thead><tr><th>建立時間／人員</th><th>期間／日期基準</th><th>狀態</th><th>已處理筆數</th><th>ZIP／目前分檔大小</th><th></th></tr></thead><tbody>${d.jobs.map(j=>`<tr><td>${date(j.created)}<small>${esc(j.actor)}</small></td><td>${esc(j.parameters.start)} ～ ${esc(j.parameters.end)}<small>${j.parameters.basis==='occurred'?'發生日期':'接收日期'}</small></td><td>${esc(names[j.state]||j.state)}<small>${esc(j.error||'')}</small></td><td>${j.rows.toLocaleString()}</td><td>${bytesLabel(j.bytes)}</td><td>${j.state==='completed'?`<a class="text-button" href="/api/audit/exports/download?id=${esc(j.id)}">下載備份 ZIP</a>`:['queued','running','cancelling'].includes(j.state)?`<button class="text-button" data-export-cancel="${esc(j.id)}" ${j.state==='cancelling'?'disabled':''}>取消工作</button>`:''}<details><summary>保存位置與事件界線</summary><p class="full-path">${esc(j.folder)}</p><p>最高事件 #${j.snapshot_id}；原資料保留。</p>${j.zip_sha256?`<p class="full-path">ZIP SHA-256：${esc(j.zip_sha256)}</p>`:""}</details></td></tr>`).join('')}</tbody></table></div>${d.jobs.length?'':empty('尚無匯出工作','選擇日期後建立。')}</section>`;
}
function auditPersonNotice(){return auditReportDevice===null||auditReportDevice!==auditDevice?'':`<div class="notice"><strong>電腦異動明細：${esc(auditPersonLabel)}</strong> · ${esc(actionNames[auditReportAction])}，沿用總表日期與端點；結束時間不含該時刻。<div class="actions"><button class="secondary" data-report-return>返回總表</button><button class="secondary" data-report-clear-person>清除總表篩選</button></div></div>`;}
function bindReports(){
  $('#nas-retention-form')?.addEventListener('input',e=>{
    retentionDraft.destination=e.currentTarget.elements.destination.value;
    retentionDraft.keep_days=e.currentTarget.elements.keep_days.value;
  });
  $('#storage-alert-form')?.addEventListener('input',e=>{retentionDraft.recipient=e.currentTarget.elements.recipient.value;});
  $('#storage-alert-form')?.addEventListener('submit',async e=>{
    e.preventDefault();
    const button=e.currentTarget.querySelector('button');
    button.disabled=true;
    try{
      await api('/api/audit/retention/alert',{recipient:e.currentTarget.elements.recipient.value});
      retentionDraft.recipient=null;
      toast('已儲存磁碟告警收件信箱');
      await refresh();
    }catch(error){toast(error.message);button.disabled=false;}
  });
  $('#nas-retention-form')?.addEventListener('submit',e=>{
    e.preventDefault();
    const fields=e.currentTarget.elements;
    const request={destination:fields.destination.value.trim(),keep_days:Number(fields.keep_days.value),confirm:true};
    dialog('確認封存並清理歷史日誌','<p>保留最近 '+esc(request.keep_days)+' 天及今天收到的稽核日誌。更早的明細會依台北接收日期備份到下列位置，通過驗證後從中心清理。</p>'+
      '<p class="full-path">'+esc(request.destination)+'</p><button type="button" id="nas-retention-confirm" class="danger">確認開始</button>');
    $('#nas-retention-confirm').onclick=async e=>{
      const button=e.currentTarget;
      button.disabled=true;
      try{
        const result=await api('/api/audit/retention',request);
        $('#dialog').close();
        toast('已建立 NAS 工作，處理 '+result.cutoff+' 前的稽核日誌');
        await refresh();
      }catch(error){toast(error.message);button.disabled=false;}
    };
  });
  $('#report-form')?.addEventListener('submit',async e=>{e.preventDefault();reportSettings=Object.fromEntries(new FormData(e.target));reportDateMode='custom';reportPage=0;await refresh();});
  $('#archive-form')?.addEventListener('submit',async e=>{e.preventDefault();const form=e.target,f=new FormData(form);archiveSettings={start:f.get('start'),end:f.get('end'),basis:f.get('basis'),csv:f.has('csv')};const b=form.querySelector('button');b.disabled=true;try{await api('/api/audit/exports',archiveSettings);toast('背景備份工作已建立，原始日誌保留');await refresh();}catch(error){toast(error.message);b.disabled=false;}});
}
document.addEventListener('click',async e=>{
  const retry=e.target.closest('[data-nas-retry]');
  if(retry&&!retry.disabled){
    retry.disabled=true;
    try{await api('/api/audit/retention/retry',{id:retry.dataset.nasRetry});await refresh();}
    catch(error){toast(error.message);retry.disabled=false;}
    return;
  }
  if(e.target.closest('[data-audit-today],[data-audit-all-dates]')){
    auditReportDevice=null;auditPerson=null;auditEndExclusive=true;offset=0;
    if(e.target.closest('[data-audit-today]')){auditDateMode='today';auditDefaultDay=todayTaipei();auditStart=auditDefaultDay+'T00:00';auditEnd=nextTaipeiDay(auditDefaultDay)+'T00:00';}
    else{auditDateMode='all';auditStart='';auditEnd='';}
    await refresh();return;
  }
  const target=e.target.closest('[data-report-person]');
  if(target&&reportData){
    const r=reportData.items[Number(target.dataset.reportPerson)];
    if(!r)return;
    auditPerson=null;auditReportDevice=r.device_id;auditPersonLabel=r.label;auditReportAction=reportSettings.action;
    // The report counts every indexed file operation, including access to executables.
    auditCategory='';auditDevice=r.device_id;auditKind='';search='';severity='';
    auditStart=reportSettings.start+'T00:00';auditEnd=new Date(new Date(reportSettings.end+'T00:00:00+08:00').getTime()+86400000+8*3600000).toISOString().slice(0,16);auditEndExclusive=true;auditDateMode='custom';page='audit';offset=0;await refresh();return;
  }
  const chart=e.target.closest('[data-report-chart]');if(chart){reportChart=chart.dataset.reportChart;render();}
  if(e.target.closest('[data-report-prev]')){reportPage--;render();}
  if(e.target.closest('[data-report-next]')){reportPage++;render();}
  if(e.target.closest('[data-report-today],[data-report-week]')){reportDateMode=e.target.closest('[data-report-week]')?'custom':'today';reportDefaultDay=todayTaipei();reportSettings.end=todayTaipei();reportSettings.start=e.target.closest('[data-report-week]')?new Date(Date.now()+8*3600000-6*86400000).toISOString().slice(0,10):todayTaipei();reportPage=0;await refresh();}
  if(e.target.closest('[data-report-return]')){page='reports';await refresh();}
  if(e.target.closest('[data-report-clear-person]')){if(auditReportDevice!==null)auditDevice=reportSettings.device;auditReportDevice=null;auditPerson=null;offset=0;await refresh();}
  const cancel=e.target.closest('[data-export-cancel]');if(cancel){cancel.disabled=true;try{await api('/api/audit/exports/cancel',{id:cancel.dataset.exportCancel});toast('已要求取消，原始日誌保留');await refresh();}catch(error){toast(error.message);cancel.disabled=false;}}
});
document.addEventListener('keydown',e=>{if((e.key==='Enter'||e.key===' ')&&e.target.matches('g[data-report-person]')){e.preventDefault();e.target.dispatchEvent(new MouseEvent('click',{bubbles:true}));}});
