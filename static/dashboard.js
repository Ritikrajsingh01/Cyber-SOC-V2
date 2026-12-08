const COL = {Critical:'#ef4444',High:'#f97316',Medium:'#eab308',Low:'#3b82f6'};
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const CSRF = document.querySelector('meta[name=csrf]').content;

function bars(el, data, colorFn){
  const entries = Object.entries(data).sort((a,b)=>b[1]-a[1]); const max = Math.max(1,...entries.map(e=>e[1]));
  el.innerHTML = entries.length ? entries.map(([k,v])=>`<div class="bar"><div class="lbl" title="${esc(k)}">${esc(k)}</div><div class="tr"><div class="fl" style="width:${v/max*100}%;background:${colorFn?colorFn(k):'#38bdf8'}"></div></div><div class="n">${v}</div></div>`).join('') : '<span class="mut">No data yet – run an analysis.</span>';
}
function scoreCol(l){return COL[l]||'#3b82f6'}

async function load(){
  try{
    const response = await fetch('/api/stats',{cache:'no-store'});
    if(!response.ok) throw new Error(`Request failed (${response.status})`);
    const d = await response.json();
    $('k-open').textContent = d.totals.open; $('k-all').textContent = d.totals.all;
    $('k-mon').textContent = d.totals.monitors;
    bars($('c-sev'), d.severity, k=>COL[k]); bars($('c-mod'), d.modules); bars($('c-tac'), d.tactics);
    const mx = Math.max(1,...d.timeline.map(t=>t.n));
    $('c-time').innerHTML = d.timeline.map(t=>`<div style="height:${t.n/mx*100}%" title="${t.day}: ${t.n}">${t.n?`<span>${t.n}</span>`:''}</div>`).join('');
    $('c-days').innerHTML = d.timeline.map(t=>`<span>${t.day}</span>`).join('');
    $('risk').innerHTML = d.risk.length ? d.risk.map(r=>`<tr><td><a href="/ip/${encodeURIComponent(r.ip)}">${esc(r.ip)}</a></td>
      <td><span class="score" style="background:${scoreCol(r.level)}">${r.score}</span></td><td>${esc(r.level)}</td><td>${r.alerts}</td>
      <td class="small mut">${esc(r.modules.join(', '))}</td></tr>`).join('')
      : '<tr><td colspan="5" class="mut">No attacker IPs scored yet.</td></tr>';
    const errorBanner = $('dashboard-error');
    if(errorBanner) errorBanner.hidden = true;
  }catch(error){
    console.error('Dashboard data update failed:',error);
    const errorBanner = $('dashboard-error');
    if(errorBanner) errorBanner.hidden = false;
  }
}

let liveFeedLoading = false, liveFeedLoaded = false, liveFeedTimer = null;
async function loadLiveFeed(){
  if(liveFeedLoading) return;
  liveFeedLoading = true;
  try{
    const response = await fetch('/api/live-alerts',{cache:'no-store'});
    if(!response.ok) throw new Error(`Request failed (${response.status})`);
    const data = await response.json();
    $('live-feed').innerHTML = data.alerts.length ? data.alerts.map(a=>{
      const isAttack = a.kind === 'attack';
      const kindClass = isAttack ? 'attack' : 'exposure';
      const kindLabel = isAttack ? 'Attack' : 'Visibility';
      const severity = COL[a.severity] ? a.severity : 'Low';
      const ip = a.ip ? `<a href="/ip/${encodeURIComponent(a.ip)}">${esc(a.ip)}</a>` : 'Unknown IP';
      const detected = new Date(a.created);
      const time = Number.isNaN(detected.getTime()) ? esc(a.created || 'Unknown time') : esc(detected.toLocaleString());
      return `<article class="live-entry">
        <div class="live-kind ${kindClass}">${kindLabel}</div>
        <div class="live-content">
          <div class="live-title"><span class="badge ${severity.toLowerCase()}">${esc(severity)}</span><strong>${esc(a.title)}</strong></div>
          <p class="live-detail">${esc(a.detail || 'No additional details.')}</p>
          <div class="live-fields"><span><b>IP</b> ${ip}</span><span><b>Source</b> ${esc(a.module || 'Unknown')}</span>
            <span><b>Status</b> ${esc(a.status || 'Open')}</span></div>
        </div>
        <time class="live-time" datetime="${esc(a.created || '')}">${time}</time>
      </article>`;
    }).join('') : '<p class="mut live-empty">No attacks or exposures detected yet. Analyze logs or packets, or start a live monitor.</p>';
    $('live-updated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
    liveFeedLoaded = true;
  }catch(error){
    $('live-updated').textContent = 'Update failed — retrying';
    if(!liveFeedLoaded) $('live-feed').innerHTML = '<p class="feed-error">Could not load recent detections. The dashboard will retry automatically.</p>';
  }finally{
    liveFeedLoading = false;
  }
}
const liveFeedToggle = $('live-feed-toggle'), livePanel = $('live-panel');
if(liveFeedToggle && livePanel){
  liveFeedToggle.addEventListener('click',()=>{
    const showFeed = livePanel.hidden;
    livePanel.hidden = !showFeed;
    liveFeedToggle.setAttribute('aria-expanded',String(showFeed));
    liveFeedToggle.textContent = showFeed ? 'Hide latest attacks' : 'Show latest attacks';
    if(showFeed){
      loadLiveFeed();
      liveFeedTimer = setInterval(loadLiveFeed,5000);
    }else{
      clearInterval(liveFeedTimer);
      liveFeedTimer = null;
    }
  });
}else if($('live-feed')){
  loadLiveFeed();
  liveFeedTimer = setInterval(loadLiveFeed,5000);
}
let map, layer;
async function loadMap(refresh){
  if(typeof L==='undefined'){ $('map').innerHTML='<p class="mut" style="padding:20px">Map library could not load (needs internet access to unpkg.com).</p>'; return; }
  if(!map){ map = L.map('map',{worldCopyJump:true}).setView([20,10],2);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:8,attribution:'© OpenStreetMap'}).addTo(map); layer=L.layerGroup().addTo(map);}
  const d = await (await fetch('/api/geo',{method:refresh?'POST':'GET',headers:{'X-CSRF':CSRF}})).json();
  layer.clearLayers();
  d.markers.forEach(m=>L.circleMarker([m.lat,m.lon],{radius:6+m.score/10,color:scoreCol(m.level),fillOpacity:.6})
    .bindPopup(`<b>${esc(m.ip)}</b><br>${esc(m.place)}<br>Risk ${m.score} (${esc(m.level)})`).addTo(layer));
  $('map-note').textContent = d.markers.length ? d.markers.length+' attacker IP(s) located.' :
    (d.private_only ? 'All attacker IPs are private/internal addresses, so they cannot be placed on a world map.' : 'No located attackers yet.');
}
load(); loadMap(true).catch(()=>{}); setInterval(load, 15000);
