const makeEvents = rows => rows.map(([timestamp,event_id,user,ip,computer,message]) => ({timestamp,event_id,user,ip,computer,message}));

const sampleScenarios = [
  { name: 'Brute-force attack', events: makeEvents([
  ['2026-12-22 09:01:12',4624,'suriya','192.168.1.24','SOC-PC-01','Successful logon'],
  ['2026-12-22 09:04:03',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:04:19',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:04:37',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:04:55',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:05:14',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:05:40',4625,'admin','203.0.113.45','SOC-PC-01','Failed logon - bad password'],
  ['2026-12-22 09:07:02',4624,'admin','203.0.113.45','SOC-PC-01','Successful logon after repeated failures'],
  ['2026-12-22 09:09:31',4720,'admin','203.0.113.45','SOC-PC-01','New user account created: support01'],
  ['2026-12-22 09:10:05',4732,'admin','203.0.113.45','SOC-PC-01','User support01 added to Administrators group'],
  ['2026-12-22 09:12:44',4688,'support01','203.0.113.45','SOC-PC-01','Process created: powershell.exe -EncodedCommand hidden download'],
  ['2026-12-22 09:15:20',7045,'SYSTEM','-','SOC-PC-01','New service installed: UpdateHelper'],
  ['2026-12-22 09:17:01',1102,'support01','203.0.113.45','SOC-PC-01','Audit log was cleared'],
  ['2026-12-22 09:20:10',4624,'priya','192.168.1.31','HR-PC-04','Successful logon'],
  ['2026-12-22 09:22:18',4625,'priya','192.168.1.31','HR-PC-04','Failed logon - bad password']
]) },
  { name: 'Normal office day', events: makeEvents([
    ['2026-12-22 08:58:10',4624,'suriya','192.168.1.24','SOC-PC-01','Successful logon'],
    ['2026-12-22 09:02:44',4624,'priya','192.168.1.31','HR-PC-04','Successful logon'],
    ['2026-12-22 09:15:03',4625,'arun','192.168.1.42','DEV-PC-02','Failed logon - bad password'],
    ['2026-12-22 09:15:29',4624,'arun','192.168.1.42','DEV-PC-02','Successful logon'],
    ['2026-12-22 11:30:12',4688,'suriya','192.168.1.24','SOC-PC-01','Process created: chrome.exe'],
    ['2026-12-22 13:05:40',4624,'meena','192.168.1.55','FIN-PC-03','Successful logon']
  ]) },
  { name: 'Suspicious insider activity', events: makeEvents([
    ['2026-12-22 22:41:08',4624,'karthik','192.168.1.77','FIN-PC-03','Successful logon outside office hours'],
    ['2026-12-22 22:44:19',4720,'karthik','192.168.1.77','FIN-PC-03','New user account created: backup_admin'],
    ['2026-12-22 22:45:02',4732,'karthik','192.168.1.77','FIN-PC-03','User backup_admin added to Administrators group'],
    ['2026-12-22 22:49:36',4688,'backup_admin','192.168.1.77','FIN-PC-03','Process created: powershell.exe -ExecutionPolicy Bypass hidden'],
    ['2026-12-22 22:53:11',1102,'backup_admin','192.168.1.77','FIN-PC-03','Audit log was cleared']
  ]) },
  { name: 'Malware persistence attempt', events: makeEvents([
    ['2026-12-22 15:12:05',4624,'divya','192.168.1.63','LAB-PC-05','Successful logon'],
    ['2026-12-22 15:18:47',4688,'divya','192.168.1.63','LAB-PC-05','Process created: powershell.exe download from unknown server'],
    ['2026-12-22 15:20:14',7045,'SYSTEM','-','LAB-PC-05','New service installed: WindowsUpdateHelper'],
    ['2026-12-22 15:24:59',4625,'divya','198.51.100.23','LAB-PC-05','Failed logon - bad password'],
    ['2026-12-22 15:25:20',4625,'divya','198.51.100.23','LAB-PC-05','Failed logon - bad password']
  ]) }
];
let sampleIndex = 0;

let events = [];
let alerts = [];

const $ = id => document.querySelector(id);

function severityFor(event) {
  const id = Number(event.event_id);
  const text = String(event.message || '').toLowerCase();
  if (id === 1102) return 'Critical';
  if ([4720,4732,7045].includes(id)) return 'High';
  if (id === 4688 && /(powershell|encodedcommand|download|hidden|bypass)/.test(text)) return 'High';
  if (id === 4625) return 'Medium';
  return 'Low';
}

function detectAlerts(list) {
  const found = [];
  const failures = {};
  list.filter(e => Number(e.event_id) === 4625).forEach(e => {
    const key = `${e.user}|${e.ip}`;
    failures[key] = (failures[key] || 0) + 1;
  });
  Object.entries(failures).forEach(([key,count]) => {
    if (count >= 5) {
      const [user,ip] = key.split('|');
      found.push({severity:'Critical',title:'Possible brute-force attack',detail:`${count} failed logins for user "${user}" from ${ip}.`});
    }
  });
  list.forEach(e => {
    const id = Number(e.event_id);
    if (id === 1102) found.push({severity:'Critical',title:'Audit log cleared',detail:`${e.user} cleared the audit log on ${e.computer} at ${e.timestamp}.`});
    if (id === 4720) found.push({severity:'High',title:'New user account created',detail:`${e.message} (${e.computer}, ${e.timestamp}).`});
    if (id === 4732) found.push({severity:'High',title:'Admin group change',detail:`${e.message} (${e.computer}, ${e.timestamp}).`});
    if (id === 4688 && severityFor(e) === 'High') found.push({severity:'High',title:'Suspicious process execution',detail:`${e.message} by ${e.user} at ${e.timestamp}.`});
    if (id === 7045) found.push({severity:'High',title:'New service installed',detail:`${e.message} on ${e.computer}. Check if this service is expected.`});
  });
  return found;
}

function render() {
  const query = $('#searchInput').value.toLowerCase();
  const sev = $('#severityFilter').value;
  const shown = events.filter(e => {
    const matchesText = JSON.stringify(e).toLowerCase().includes(query);
    return matchesText && (sev === 'all' || severityFor(e) === sev);
  });

  $('#totalStat').textContent = events.length;
  $('#failedStat').textContent = events.filter(e => Number(e.event_id) === 4625).length;
  $('#alertStat').textContent = alerts.length;
  $('#ipStat').textContent = new Set(events.map(e => e.ip).filter(ip => ip && ip !== '-')).size;
  $('#exportBtn').disabled = events.length === 0;

  const alertBox = $('#alerts');
  alertBox.innerHTML = alerts.length ? '' : '<p class="empty">No alerts detected in the loaded events.</p>';
  alerts.forEach(alert => {
    const div = document.createElement('div');
    div.className = `alert ${alert.severity}`;
    const title = document.createElement('strong');
    title.textContent = `${alert.severity}: ${alert.title}`;
    const detail = document.createElement('span');
    detail.textContent = alert.detail;
    div.append(title, detail);
    alertBox.appendChild(div);
  });

  const body = $('#eventBody');
  body.innerHTML = shown.length ? '' : '<tr><td colspan="7" class="empty">No matching events.</td></tr>';
  shown.forEach(e => {
    const row = document.createElement('tr');
    [e.timestamp,e.event_id,e.user,e.ip,e.computer].forEach(value => {
      const td = document.createElement('td'); td.textContent = value ?? ''; row.appendChild(td);
    });
    const sevTd = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = `badge ${severityFor(e)}`; badge.textContent = severityFor(e);
    sevTd.appendChild(badge); row.appendChild(sevTd);
    const msg = document.createElement('td'); msg.textContent = e.message ?? ''; row.appendChild(msg);
    body.appendChild(row);
  });
}

function loadEvents(list) {
  events = list;
  alerts = detectAlerts(events);
  render();
}

function parseCsv(text) {
  const lines = text.trim().split(/\r?\n/);
  const headers = lines.shift().split(',').map(h => h.trim().toLowerCase());
  return lines.filter(Boolean).map(line => {
    const values = line.split(',');
    const row = {};
    headers.forEach((h,i) => row[h] = (values[i] || '').trim());
    row.event_id = Number(row.event_id);
    return row;
  });
}

$('#sampleBtn').addEventListener('click', () => {
  const scenario = sampleScenarios[sampleIndex % sampleScenarios.length];
  sampleIndex += 1;
  loadEvents(scenario.events);
  $('#sampleBtn').textContent = `Load next sample: ${sampleScenarios[sampleIndex % sampleScenarios.length].name}`;
  const note = document.createElement('p');
  note.className = 'hint';
  note.textContent = `Showing sample scenario: ${scenario.name}`;
  $('#alerts').prepend(note);
});
$('#fileInput').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  const text = await file.text();
  try {
    loadEvents(file.name.endsWith('.json') ? JSON.parse(text) : parseCsv(text));
  } catch {
    alert('Could not read that file. Please use the CSV format shown on the page, or a JSON array of events.');
  }
});
$('#searchInput').addEventListener('input', render);
$('#severityFilter').addEventListener('change', render);
$('#exportBtn').addEventListener('click', () => {
  const report = [
    'Windows Event Log Analyzer - Incident Report',
    `Generated: ${new Date().toLocaleString()}`,
    `Total events: ${events.length}`,
    `Failed logins: ${events.filter(e => Number(e.event_id) === 4625).length}`,
    '', 'Alerts:',
    ...(alerts.length ? alerts.map(a => `- [${a.severity}] ${a.title}: ${a.detail}`) : ['- No alerts detected.'])
  ].join('\n');
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([report], {type:'text/plain'}));
  link.download = 'event-log-report.txt';
  link.click();
  URL.revokeObjectURL(link.href);
});
