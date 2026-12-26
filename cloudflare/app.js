let records = [];
let nextCursor = null;
const $ = id => document.getElementById(id);
const text = value => value == null ? 'Unknown' : typeof value === 'object' ? JSON.stringify(value) : String(value);
const words = value => text(value).replaceAll('_', ' ');
const healthLabels = {
  audit_pending: 'Audits Pending',
  audit_retrying: 'Audits Retrying',
  notification_pending: 'Notifications Pending',
  notification_retrying: 'Notifications Retrying',
  evidence_pending: 'Evidence Pending',
  evidence_overdue: 'Evidence Overdue',
  decision_pending: 'Decisions Pending'
};
const evidenceStates = {
  ACTIVITY_OBSERVED: {
    label: 'Activity observed',
    description: 'Matching CloudTrail activity was recorded in this assessment window. Review the signal details below; activity alone does not prove exploitation.'
  },
  NO_ACTIVITY_OBSERVED: {
    label: 'No activity observed',
    description: 'No matching activity was found in the recorded query scope. AWS telemetry is best effort, so this does not prove that no activity occurred.'
  },
  CLEAR: {
    label: 'Clear',
    description: 'No suspicious activity was reported within the recorded investigation scope.'
  },
  INCONCLUSIVE: {
    label: 'Inconclusive',
    description: 'Telemetry gaps or an uncertain exposure window prevent a definitive conclusion. Review the coverage notes and query health below.'
  },
  PENDING: {
    label: 'Waiting for evidence',
    description: 'The investigation is still running. Its telemetry and final assessment will appear here when collection finishes.'
  },
  NOT_APPLICABLE: {
    label: 'Not applicable',
    description: 'Evidence collection was not scheduled for this finding, usually because the target was excluded or its posture was not established.'
  },
  NOT_ASSESSED: {
    label: 'Not assessed',
    description: 'No evidence assessment is available for this finding yet.'
  }
};
function evidenceLabel(status) {
  const value = String(status || 'NOT_ASSESSED').toUpperCase();
  if (evidenceStates[value]) return evidenceStates[value].label;
  return words(value).toLowerCase().replace(/\b\w/g, letter => letter.toUpperCase());
}
function rowClass(action) {
  const value = String(action || '').toUpperCase();
  if (value === 'RESOLVED_EXTERNALLY') return 'external';
  if (value === 'POSTURE_UNKNOWN') return 'unknown';
  if (value.includes('ESCALAT') || value === 'ALERTED_MANUAL_ACTION_REQUIRED') return 'escalated';
  if (value.includes('SKIP')) return 'skipped';
  if (value.includes('FAIL') || value.includes('ERROR')) return 'failed';
  return value === 'FIXED' ? 'fixed' : 'other';
}
function timeText(value) {
  if (value == null || value === '') return 'Unknown';
  const numeric = typeof value === 'number' || /^\d+$/.test(String(value));
  const date = new Date(numeric ? Number(value)*1000 : value);
  if (isNaN(date.getTime())) return text(value);
  return new Intl.DateTimeFormat('en-IN', {
    timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true
  }).format(date) + ' IST';
}
function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content != null) node.textContent = content;
  if (className) node.className = className;
  return node;
}
function line(parent, label, value) {
  const node = element('p'); node.append(element('strong', label + ': '), document.createTextNode(text(value))); parent.append(node);
}
function panel(parent, title) {
  const node = element('details'); node.append(element('summary', title)); parent.append(node); return node;
}
function visibleRecords() {
  const query = $('search').value.toLowerCase().trim();
  return records.filter(record => {
    const evidence = record.evidence || {};
    return ($('filter').value === 'all' || rowClass(record.action_taken) === $('filter').value) &&
      ($('evidence-filter').value === 'all' || ((evidence.status || 'NOT_ASSESSED') === $('evidence-filter').value || ($('evidence-filter').value === 'ACTIVITY_OBSERVED' && record.episode_activity?.observed))) &&
      JSON.stringify(record).toLowerCase().includes(query);
  });
}
function render() {
  const body = $('log-body'); body.replaceChildren();
  const visible = visibleRecords();
  for (const record of visible) {
    const row = element('tr', null, rowClass(record.action_taken));
    row.id = record.episode_id || '';
    const evidence = record.evidence || {};
    for (const value of [timeText(record.timestamp), record.misconfiguredService, record.resource_id]) row.append(element('td', text(value)));
    const remediation = element('td'); remediation.append(element('span', words(record.action_taken), 'badge ' + row.className)); row.append(remediation);
    const verdict = element('td');
    const verdictStatus = evidence.status || 'NOT_ASSESSED';
    const verdictClass = 'verdict-' + verdictStatus.toLowerCase().replace(/[^a-z0-9]/g, '_');
    if (record.episode_activity?.observed) verdict.append(element('p', 'Activity was observed. Review caller context.', 'activity-alert'));
    const evidenceButton = element('button', evidenceLabel(verdictStatus), 'badge verdict ' + verdictClass + ' evidence-verdict-button');
    evidenceButton.type = 'button';
    evidenceButton.setAttribute('aria-expanded', String(Boolean(record.details_open && record.details_loaded)));
    evidenceButton.setAttribute('aria-label', (record.details_open ? 'Hide evidence for ' : 'Show evidence for ') + text(record.resource_id));
    evidenceButton.addEventListener('click', () => {
      if (!record.details_loaded) {
        record.details_open = true;
        loadDetails(record, evidenceButton);
        return;
      }
      record.details_open = !record.details_open;
      render();
    });
    verdict.append(evidenceButton);
    row.append(verdict);
    body.append(row);
    if (record.details_open && record.details_loaded) body.append(evidenceRow(record));
  }
  $('empty').hidden = visible.length > 0;
  $('empty').textContent = records.length ? 'No findings match these filters.' : 'No findings recorded yet.';
  $('shown').textContent = visible.length + ' of ' + records.length + ' loaded findings';
  for (const kind of ['escalated','skipped','fixed','failed']) $('count-' + kind).textContent = visible.filter(r => rowClass(r.action_taken) === kind).length;
  for (const [id, status] of [['activity','ACTIVITY_OBSERVED'],['inconclusive','INCONCLUSIVE']]) $('count-' + id).textContent = visible.filter(r => r.evidence?.status === status || (status === 'ACTIVITY_OBSERVED' && r.episode_activity?.observed)).length;
  $('count-pending').textContent = visible.filter(r => r.evidence && r.evidence.terminal === false).length;
  $('count-signals').textContent = visible.reduce((sum,r) => sum + (r.evidence?.signals || []).length, 0);
}

function evidenceAssessment(assessment) {
  const section = element('section', null, 'evidence-assessment');
  const window = assessment.window || {};
  const signals = assessment.signals || [];
  const status = String(assessment.status || 'NOT_ASSESSED').toUpperCase();
  const state = evidenceStates[status] || {
    label: 'Evidence status: ' + words(status),
    description: assessment.interpretation || 'Review the assessment details and coverage below.'
  };
  section.append(element('span', evidenceLabel(status), 'badge verdict verdict-' + status.toLowerCase().replace(/[^a-z0-9]/g, '_')));
  section.append(element('p', assessment.interpretation || state.description, 'evidence-interpretation'));
  const facts = element('div', null, 'evidence-facts');
  line(facts, 'Assessment', '#' + text(assessment.assessment_revision));
  line(facts, 'Phase', assessment.phase || 'Unknown');
  line(facts, 'Coverage', assessment.coverage || 'Unknown');
  line(facts, 'Query health', assessment.query_health?.status || 'Unknown');
  line(facts, 'Window', timeText(window.start) + ' to ' + timeText(window.end));
  line(facts, 'Query scope', assessment.query_scope || 'Not recorded');
  line(facts, 'Coverage notes', (assessment.coverage_reasons || []).join(', ') || 'None recorded');
  section.append(facts);

  if (!signals.length) {
    const message = status === 'PENDING' || assessment.terminal === false
      ? 'This assessment is still pending; telemetry collection has not finished.'
      : status === 'NOT_APPLICABLE' || status === 'NOT_ASSESSED'
        ? 'There are no collected telemetry signals for this assessment.'
        : 'No matching telemetry signals were recorded for this assessment. Review the window and coverage notes above.';
    section.append(element('p', message, 'evidence-empty'));
    return section;
  }
  const list = element('div', null, 'evidence-signal-list');
  for (const signal of signals) {
    const card = element('article', null, 'evidence-signal');
    card.append(element('strong', signal.signal || 'Recorded signal', 'evidence-signal-kind'));
    const fields = element('div', null, 'evidence-signal-fields');
    line(fields, 'Time', timeText(signal.time));
    line(fields, 'Action', signal.action || 'Unknown');
    line(fields, 'Principal', signal.principal || 'Unknown');
    line(fields, 'Region', signal.region || 'Unknown');
    line(fields, 'Source IP', signal.source_ip || 'Unknown');
    line(fields, 'Event ID', signal.event_id || 'Unknown');
    line(fields, 'Note', signal.note || 'None');
    card.append(fields);
    list.append(card);
  }
  section.append(list);
  return section;
}

function s3AuditUrl(receipt) {
  if (!receipt?.bucket || !receipt?.key) return null;
  const region = receipt.region || 'us-east-1';
  const url = new URL('https://s3.console.aws.amazon.com/s3/buckets/' + encodeURIComponent(receipt.bucket));
  url.searchParams.set('region', region);
  url.searchParams.set('prefix', receipt.key);
  url.searchParams.set('showversions', 'true');
  return url.toString();
}

function auditArchiveFooter(latest, record) {
  const footer = element('p', null, 'evidence-archive-link');
  const evidenceReceipt = latest?.audit?.worm_receipt;
  const remediationReceipt = record.remediation_audit?.worm_receipt;
  const receipt = evidenceReceipt || remediationReceipt;
  const href = s3AuditUrl(receipt);
  if (!href) {
    footer.textContent = latest?.status === 'PENDING'
      ? 'S3 evidence archive link will appear after the evidence result is retained.'
      : 'S3 audit archive receipt is not available yet.';
    return footer;
  }
  if (evidenceReceipt) {
    footer.append(document.createTextNode('Retained evidence archive: '));
  } else {
    footer.append(document.createTextNode('Evidence archive is not ready. Related remediation audit: '));
  }
  const link = element('a', evidenceReceipt ? 'Open S3 evidence audit record' : 'Open S3 remediation audit record');
  link.href = href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.title = 'Open the retained JSON audit object in the AWS S3 console';
  footer.append(link);
  if (receipt.version_id) footer.append(document.createTextNode(' · Version ' + receipt.version_id));
  if (receipt.retain_until) footer.append(document.createTextNode(' · Retained until ' + timeText(receipt.retain_until)));
  return footer;
}

function evidenceRow(record) {
  const row = element('tr', null, 'evidence-detail-row');
  const cell = element('td'); cell.colSpan = 5;
  const panel = element('div', null, 'evidence-panel');
  panel.append(element('h3', 'Collected evidence telemetry'));
  const history = record.investigation_history || [];
  const latest = record.evidence || history[history.length - 1];
  if (latest) panel.append(evidenceAssessment(latest));
  else panel.append(element('p', 'No evidence assessment is available yet.', 'evidence-empty'));
  if (latest && (latest.status === 'PENDING' || latest.terminal === false)) {
    const refresh = element('button', 'Refresh evidence status', 'evidence-toggle');
    refresh.type = 'button';
    refresh.addEventListener('click', () => loadDetails(record, refresh, true));
    panel.append(refresh);
  }

  for (const assessment of history) {
    if (latest && assessment.record_id === latest.record_id) continue;
    const older = element('details', null, 'evidence-history-item');
    older.append(element('summary', 'Earlier assessment #' + text(assessment.assessment_revision) + ' — ' + evidenceLabel(assessment.status || 'UNKNOWN')));
    older.append(evidenceAssessment(assessment));
    panel.append(older);
  }
  if (record.history_cursor) {
    const more = element('button', 'Load older assessments', 'evidence-toggle');
    more.type = 'button';
    more.addEventListener('click', () => loadDetails(record, more));
    panel.append(more);
  }
  panel.append(auditArchiveFooter(latest, record));
  cell.append(panel); row.append(cell); return row;
}

async function loadDetails(record, button, refresh = false) {
  button.disabled = true;
  try {
    const query = new URLSearchParams({id: record.episode_id});
    if (!refresh && record.history_cursor) query.set('cursor', record.history_cursor);
    const response = await fetch('/api/logs?' + query, {cache:'no-store'});
    if (!response.ok) throw new Error('History request failed (' + response.status + ')');
    const result = await response.json(), incoming = result.item;
    if (!incoming) throw new Error('Invalid history response');
    const merge = (oldRows, newRows, key) => [...new Map([...oldRows, ...newRows].map(row => [row[key],row])).values()];
    record.investigation_history = merge(record.investigation_history || [], incoming.investigation_history || [], 'record_id');
    record.remediation_history = merge(record.remediation_history || [], incoming.remediation_history || [], 'event_id');
    record.audit_deliveries = {...record.audit_deliveries, ...incoming.audit_deliveries};
    for (const entry of record.investigation_history) {
      const receipt = record.audit_deliveries['evidence#' + record.episode_id + '#' + entry.assessment_revision];
      if (receipt) entry.audit = receipt;
    }
    const receipt = record.audit_deliveries[record.episode_id + '#' + record.revision];
    if (receipt) record.remediation_audit = receipt;
    if (incoming.episode_activity?.observed) record.episode_activity = incoming.episode_activity;
    if (incoming.evidence) record.evidence = incoming.evidence;
    record.history_cursor = result.next_cursor; record.details_loaded = true; record.details_open = true; render();
  } catch (error) { button.textContent = error.message + ' - retry'; button.disabled = false; }
}
async function load(append = false) {
  if (!append) loadHealth();
  const status = $('status'), button = $('refresh'); button.disabled = true; status.className = ''; status.textContent = 'Loading findings...';
  try {
    const response = await fetch('/api/logs' + (append && nextCursor ? '?cursor=' + encodeURIComponent(nextCursor) : ''), {cache:'no-store', redirect:'follow'});
    if (response.redirected || response.status === 401 || response.status === 403) throw new Error('Session expired. Reload to sign in again.');
    if (!response.ok) throw new Error('API request failed (' + response.status + '). Refresh to retry.');
    if (!(response.headers.get('content-type') || '').includes('application/json')) throw new Error('Unexpected response. Reload to sign in again.');
    const result = await response.json();
    const items = Array.isArray(result) ? result : result.items;
    if (!Array.isArray(items)) throw new Error('Unexpected API response.');
    records = append ? [...new Map([...records,...items].map(row => [row.episode_id || row.event_id,row])).values()] : items;
    nextCursor = result.next_cursor || null; $('load-more').hidden = !nextCursor;
    const requested = decodeURIComponent(location.hash.slice(1));
    if (requested && !records.some(row => row.episode_id === requested)) {
      const detail = await fetch('/api/logs?id=' + encodeURIComponent(requested), {cache:'no-store'});
      if (detail.ok) { const data = await detail.json(); data.item.details_loaded = false; records.push(data.item); }
    }
    render(); status.textContent = 'Updated ' + timeText(Date.now()/1000) + ' | Summaries cover filtered, loaded findings';
  } catch (error) { status.className = 'error'; status.textContent = error.message; }
  finally { button.disabled = false; }
}
$('refresh').addEventListener('click',() => load(false));
$('load-more').addEventListener('click',() => load(true));
$('search').addEventListener('input',render);
for (const id of ['filter','evidence-filter']) $(id).addEventListener('change',render);
window.addEventListener('hashchange', () => { $('search').value = decodeURIComponent(location.hash.slice(1)); load(false); });
if (location.hash) $('search').value = decodeURIComponent(location.hash.slice(1));
load();

async function loadHealth() {
  const root = $('integrity-health');
  if (!root) return;
  root.replaceChildren(element('p', 'Loading deployment integrity health...'));
  let cursor = null, counts = {}, complete = false, generated;
  try {
    for (let page = 0; page < 20; page++) {
      const response = await fetch('/api/logs?health=1' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''), {cache:'no-store'});
      if (!response.ok) throw new Error('Health query failed (' + response.status + ')');
      const data = await response.json();
      if (!data.counts || !Array.isArray(data.errors)) throw new Error('Invalid health response');
      if (data.errors.length) throw new Error(data.errors.join(', '));
      for (const [key, count] of Object.entries(data.counts)) counts[key] = (counts[key] || 0) + count;
      generated = generated || data.generated_at;
      complete = data.complete; cursor = data.next_cursor;
      if (complete || !cursor) break;
    }
    root.replaceChildren();
    root.dataset.generated = generated;
    const summary = element('div', null, 'health-summary');
    summary.textContent = (complete ? 'Complete traversal' : 'Incomplete traversal; counts are lower bounds') +
      ' of the pending-work index. Sample started ' + timeText(generated) +
      '. SNS acceptance does not measure subscriber delivery.';
    root.append(summary);
    const cards = element('div', null, 'health-stats');
    root.append(cards);
    for (const [key, count] of Object.entries(counts)) {
      const category = key.toLowerCase();
      const tone = category.includes('retry') || category.includes('overdue') ? 'failed' : category.includes('pending') ? 'skipped' : 'fixed';
      const card = element('div', null, 'stat ' + tone);
      card.append(element('strong', String(count) + (complete ? '' : '+')));
      card.append(element('span', healthLabels[key] || words(key), 'label'));
      cards.append(card);
    }
  } catch (error) { root.replaceChildren(element('p', 'Integrity health unavailable / incomplete: ' + error.message, 'error')); }
}

function checkHealthFreshness() {
  const root = $('integrity-health');
  if (root?.dataset.generated && Date.now()/1000 - Number(root.dataset.generated) > 300 && !root.querySelector('.stale-health'))
    root.prepend(element('p', 'STALE health sample: older than five minutes. Refresh to query again.', 'stale-health error'));
}
setInterval(checkHealthFreshness, 30000);
