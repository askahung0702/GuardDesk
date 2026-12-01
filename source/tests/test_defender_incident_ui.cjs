// Load the shipped UI in its real script order against an in-memory DOM and API.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const staticDir = path.join(__dirname, '../guarddesk/static');
const nodes = new Map();
const clicks = [];
class Element {
  constructor() {
    this.innerHTML = '';
    this.classList = {toggle() {}};
  }
  addEventListener() {}
  showModal() { this.open = true; }
  querySelector(selector) {
    if (selector === '.toolbar' && this.innerHTML.includes('class="toolbar"'))
      return {insertAdjacentHTML: (_, html) => { this.innerHTML += html; }};
    return null;
  }
}
const document = {
  addEventListener(type, listener) { if (type==='click') clicks.push(listener); },
  querySelector(selector) {
    if (!nodes.has(selector)) nodes.set(selector, new Element());
    return nodes.get(selector);
  },
  createElement: () => new Element()
};
const ctx = vm.createContext({document, window:{addEventListener() {}}, URLSearchParams,
  setInterval() {}, console});
const run = code => vm.runInContext(code, ctx);
const index = fs.readFileSync(path.join(staticDir, 'index.html'), 'utf8');
for (const [, file] of index.matchAll(/<script src="\/([^"]+)" defer><\/script>/g))
  vm.runInContext(fs.readFileSync(path.join(staticDir, file), 'utf8'), ctx, {filename:file});

const at = 1795753374;
function device(id, availability, incident) {
  return {id, name:'Endpoint '+id, status:'online', availability, inventory:{}, department:'',
    last_seen:at+60, last_contact:at+60, policy_version:1, expected_version:1, defender_incident:incident};
}
const quarantined = {state:'quarantined', quarantined_at:at, restored_at:0,
  recovered_at:0, service_state:'stopped', read_status:'ok'};
const pending = {...quarantined, state:'restored_pending', restored_at:at+30};
const recovered = {...pending, state:'recovered', last_restore_seen_at:at+30, recovered_at:at+60, service_state:'running'};
const data = [
  device('Q', 'quarantined', quarantined), device('P', 'restored_pending', pending),
  device('R', 'online', recovered), device('old', 'partial', null),
  device('unknown', 'offline', {...quarantined, state:'unknown', quarantined_at:0, service_state:'unknown', read_status:'unknown'}),
  {...device('revoked', 'quarantined', quarantined), revoked:true}
];
ctx.input = data;
run(`user={role:'auditor'};
  state={devices:input,groups:[],policy:{version:1,body:{keywords:[],blocked_extensions:[]}},
    stats:{alerts_today:0,blocked:0,events:0}};`);
const summary = ctx.overview();
for (const count of ['1 台上線','1 台部分連線','1 台離線','1 台主程式已隔離','1 台已還原待恢復'])
  assert.ok(summary.includes(count), count);
assert.match(summary, /主程式已被 Defender 隔離/);
assert.match(summary, /主程式已還原，等待服務與心跳恢復/);
assert.equal(ctx.status(data[5], true).includes('Defender'), false);
assert.match(ctx.status({status:'online'}), /上線/);
const newlyEnrolled = {...device('new', 'offline', null), status:'offline', last_seen:0, last_contact:0};
const enrolledRow = ctx.deviceTable([newlyEnrolled]);
assert.match(enrolledRow, /<td>尚未回報<\/td>/);
assert.doesNotMatch(enrolledRow, /1970/);

const fleetRequests = [];
ctx.api = async url => {
  if (url.startsWith('/api/device-detail?')) {
    const id = new URLSearchParams(url.split('?')[1]).get('device_id');
    return {device:data.find(d => d.id===id), effective_policy:{group_path:[], version:1}};
  }
  assert.ok(url.startsWith('/api/fleet?'));
  const query = new URLSearchParams(url.split('?')[1]);
  fleetRequests.push(query.get('health'));
  return {items:data.filter(d => !d.revoked && d.availability===query.get('health')),
    total:1, has_more:false};
};
async function main() {
  for (const [health, label] of [['quarantined','隔離於'], ['restored_pending','還原於']]) {
    ctx.health = health;
    run('fleetHealth=health');
    await ctx.loadFleet();
    const html = ctx.devices();
    assert.ok(html.includes('value="'+health+'" selected'));
    assert.ok(html.includes(label+' '+run('date(health==="quarantined"?input[0].defender_incident.quarantined_at:input[1].defender_incident.restored_at)')));
    assert.match(html, /1 台 · 第 1／1 頁/);
  }
  assert.deepEqual(fleetRequests, ['quarantined','restored_pending']);
  async function detail(id) {
    await ctx.showDeviceDetail(id);
    return nodes.get('#dialog-content').innerHTML;
  }
  let html = await detail('Q');
  assert.match(html, /主程式已被 Defender 隔離/);
  assert.match(html, /Defender 隔離時間/);
  assert.doesNotMatch(html, /Defender 還原時間|中心確認恢復時間/);
  quarantined.last_restore_seen_at=at+10;
  html=await detail('Q');
  assert.match(html, /曾記錄此檔案還原，與本次隔離的關聯待確認/);
  assert.ok(html.includes(run('date(input[0].defender_incident.last_restore_seen_at)')));
  assert.doesNotMatch(html, /中心確認恢復時間/);
  html = await detail('P');
  assert.match(html, /Defender 還原時間/);
  assert.match(html, /已停止/);
  assert.doesNotMatch(html, /中心確認恢復時間/);
  // An active desktop heartbeat alone cannot remove the server's pending status.
  assert.doesNotMatch(ctx.status(data[1]), /上線/);
  data[1].defender_incident.read_status='unknown';
  assert.match(await detail('P'), /保留先前已確認的處置/);
  html = await detail('R');
  assert.match(html, /已確認主服務與心跳恢復/);
  for(const label of ['Defender 隔離時間','Defender 還原時間','中心確認恢復時間']) assert.ok(html.includes(label));
  assert.doesNotMatch(html, /與本次隔離的關聯待確認|此檔案前次還原時間/);
  assert.match(ctx.status(data[2]), /上線/);
  assert.match(await detail('unknown'), /無法確認主程式的 Defender 隔離紀錄/);
  data[4].defender_incident.last_restore_seen_at=at+20;
  assert.match(await detail('unknown'), /曾記錄此檔案還原，與本次隔離的關聯待確認/);
  assert.match(await detail('revoked'), /撤銷前的最後診斷/);
  assert.doesNotMatch(await detail('old'), /aria-label="Defender 診斷"/);
  data[0].heartbeat_only=1;
  assert.match(await detail('Q'), /Defender 隔離時間/);
  data[0].availability='restored_pending';
  data[0].defender_incident=pending;
  const button={dataset:{action:'detail-refresh-security',id:'Q'}, disabled:false,
    matches:()=>false, closest:selector=>selector==='[data-action]'?button:null};
  for(const listener of clicks) await listener({target:button});
  assert.match(nodes.get('#dialog-content').innerHTML, /Defender 還原時間/);
  assert.doesNotMatch(nodes.get('#dialog-content').innerHTML, /中心確認恢復時間/);
  console.log('Defender status summary, paged fleet, filters and endpoint details passed offline.');
}
main().catch(error => { console.error(error); process.exitCode=1; });
