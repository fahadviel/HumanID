import { pathToFileURL } from 'node:url';

const ranks = { urgent: 0, high: 1, review: 2 };
const isScore = (v, max) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max;

export function assess({ devices = [], workloads = [], vulnerabilities = [] }) {
  const findings = [];
  const add = (asset, control, severity, reason) => findings.push({ asset, control, severity, reason });
  for (const d of devices) {
    if (typeof d.id !== 'string' || !d.id) throw new Error('Device identifier required');
    for (const [key, description] of [['encrypted', 'Disk encryption'], ['edrHealthy', 'EDR health'], ['compliant', 'Device compliance']]) {
      if (d[key] === false) add(d.id, key, d.critical ? 'urgent' : 'high', description + ' failed');
      else if (d[key] !== true) add(d.id, key, 'review', description + ' evidence missing');
    }
    if (!isScore(d.daysSinceCheckIn, Number.MAX_SAFE_INTEGER)) add(d.id, 'telemetry', 'review', 'No valid check-in age');
    else if (d.daysSinceCheckIn > 7) add(d.id, 'telemetry', 'review', 'Check-in older than seven days');
  }
  for (const w of workloads) {
    if (typeof w.id !== 'string' || !w.id) throw new Error('Workload identifier required');
    for (const [key, description] of [['privateAccess', 'Private access'], ['diagnostics', 'Diagnostic collection'], ['backupTested', 'Restore test'], ['leastPrivilege', 'Least privilege']]) {
      if (w[key] === false) add(w.id, key, w.critical ? 'high' : 'review', description + ' not confirmed');
      else if (w[key] !== true) add(w.id, key, 'review', description + ' evidence missing');
    }
  }
  for (const v of vulnerabilities) {
    if (!v.asset || !v.cve) throw new Error('Vulnerability asset and CVE required');
    if (v.remediated === true) continue;
    const knownExploit = v.knownExploited === true;
    const criticalAsset = v.critical === true;
    const cvss = isScore(v.cvss, 10) ? v.cvss : null;
    const epss = isScore(v.epss, 1) ? v.epss : null;
    const severity = knownExploit && (criticalAsset || v.internetExposed === true) ? 'urgent'
      : knownExploit || (cvss !== null && cvss >= 9) || (criticalAsset && epss !== null && epss >= 0.5) ? 'high' : 'review';
    add(v.asset, v.cve, severity, cvss === null || epss === null ? 'Open exposure; incomplete scoring evidence' : 'Open exposure; review exploitability and business context');
  }
  return findings.sort((a, b) => ranks[a.severity] - ranks[b.severity] || a.asset.localeCompare(b.asset) || a.control.localeCompare(b.control));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(assess({
    devices: [{ id: 'LAB-WIN-01', critical: true, encrypted: true, edrHealthy: false, compliant: true, daysSinceCheckIn: 1 }],
    workloads: [{ id: 'LAB-APP-01', privateAccess: true, diagnostics: true, backupTested: null, leastPrivilege: true }],
    vulnerabilities: [{ asset: 'LAB-WIN-01', cve: 'SYNTHETIC-001', cvss: 9.1, epss: 0.8, knownExploited: true, critical: true }]
  }), null, 2));
}
