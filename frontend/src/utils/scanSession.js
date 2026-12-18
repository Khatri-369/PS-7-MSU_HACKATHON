const REAL_SCANS_STORAGE_KEY = 'mailsentinel_real_scans';
const DEMO_SCANS_STORAGE_KEY = 'mailsentinel_demo_scans';
const META_STORAGE_KEY = 'mailsentinel_case_meta';

function readList(key) {
  try {
    const raw = sessionStorage.getItem(key);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeList(key, items) {
  try {
    sessionStorage.setItem(key, JSON.stringify(items.slice(0, 20)));
  } catch {
    // Ignore storage quota errors
  }
}

export function saveScanResult(scanResult) {
  if (!scanResult?.investigationId) return;
  const entry = { ...scanResult, isDemo: false };
  const existing = getSavedScans().filter(
    (item) => item.investigationId !== scanResult.investigationId
  );
  writeList(REAL_SCANS_STORAGE_KEY, [entry, ...existing]);
}

export function saveDemoScanResult(scanResult) {
  if (!scanResult?.investigationId) return;
  const entry = { ...scanResult, isDemo: true };
  const existing = getSavedDemoScans().filter(
    (item) => item.investigationId !== scanResult.investigationId
  );
  writeList(DEMO_SCANS_STORAGE_KEY, [entry, ...existing]);
}

export function getSavedScans() {
  return readList(REAL_SCANS_STORAGE_KEY);
}

export function getSavedDemoScans() {
  return readList(DEMO_SCANS_STORAGE_KEY);
}

export function getCaseMetadata(investigationId) {
  if (!investigationId) return { status: 'Open', analystNotes: '' };
  try {
    const raw = sessionStorage.getItem(META_STORAGE_KEY);
    const map = raw ? JSON.parse(raw) : {};
    return map[investigationId] || { status: 'Open', analystNotes: '' };
  } catch {
    return { status: 'Open', analystNotes: '' };
  }
}

export function saveCaseMetadata(investigationId, meta) {
  if (!investigationId) return;
  try {
    const raw = sessionStorage.getItem(META_STORAGE_KEY);
    const map = raw ? JSON.parse(raw) : {};
    map[investigationId] = {
      status: meta.status || 'Open',
      analystNotes: meta.analystNotes || '',
      updatedAt: new Date().toISOString(),
    };
    sessionStorage.setItem(META_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota errors
  }
}
