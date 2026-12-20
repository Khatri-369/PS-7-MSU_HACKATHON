import { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  ClipboardPaste,
  Copy,
  FileBarChart2,
  FileCheck2,
  FileUp,
  Fingerprint,
  Image as ImageIcon,
  Link2,
  Mail,
  Paperclip,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  DomainIntelligenceCard,
  InvestigationTimelineCard,
  IpIntelligenceCard,
} from '../components/forensics/Phase2IntelCards.jsx';
import { DEMO_SAMPLE_EMAILS } from '../data/demoSampleEmails.js';
import {
  reportCaseToOfficer,
  scanEmlFile,
  scanPastedEmailText,
  scanScreenshotImage,
  verifyEvidenceIntegrity,
} from '../services/emailApi.js';
import { saveDemoScanResult, saveScanResult } from '../utils/scanSession.js';
import { getStoredRole } from '../utils/statusStyles.js';

const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getAuthTone(status) {
  if (status === 'PASS') return 'success';
  if (status === 'FAIL') return 'danger';
  if (status === 'NONE') return 'neutral';
  return 'warning';
}

function getSeverityTone(severity) {
  if (severity === 'critical' || severity === 'high') return 'danger';
  if (severity === 'medium') return 'warning';
  if (severity === 'low') return 'info';
  return 'neutral';
}

export default function EmailScannerPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isDemoFile, setIsDemoFile] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [scanStage, setScanStage] = useState('');
  const [successMessage, setSuccessMessage] = useState('');
  const [error, setError] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [activeBodyTab, setActiveBodyTab] = useState('text');
  const [copiedHash, setCopiedHash] = useState(false);
  const [verifyingIntegrity, setVerifyingIntegrity] = useState(false);
  const [integrityResult, setIntegrityResult] = useState(null);
  const [integrityError, setIntegrityError] = useState('');
  const [reportingOfficer, setReportingOfficer] = useState(false);
  const [reportedNotice, setReportedNotice] = useState('');
  const [inputMode, setInputMode] = useState('eml'); // 'eml' | 'text' | 'screenshot'
  const [pastedText, setPastedText] = useState('');
  const [pastedSender, setPastedSender] = useState('');
  const [pastedSubject, setPastedSubject] = useState('');
  const [pastedReplyTo, setPastedReplyTo] = useState('');
  const [screenshotFile, setScreenshotFile] = useState(null);
  const [screenshotPreview, setScreenshotPreview] = useState('');
  const screenshotInputRef = useRef(null);
  const verifyFileInputRef = useRef(null);
  const userRole = getStoredRole();
  const isOfficer = userRole === 'analyst' || userRole === 'authority';

  function validateFile(file) {
    if (!file) return 'No file selected.';
    const name = file.name || '';
    if (!name.toLowerCase().endsWith('.eml')) {
      return 'Invalid file type. Please upload a .eml email file.';
    }
    if (file.size === 0) {
      return 'The selected .eml file is empty (0 bytes).';
    }
    if (file.size > MAX_FILE_SIZE_BYTES) {
      return `File size (${formatBytes(file.size)}) exceeds the 5 MB limit.`;
    }
    return '';
  }

  function handleSelectFile(file, demoFlag = false) {
    const validationError = validateFile(file);
    if (validationError) {
      setError(validationError);
      setSelectedFile(null);
      setIsDemoFile(false);
      setScanResult(null);
      return;
    }

    setError('');
    setSuccessMessage('');
    setScanResult(null);
    setSelectedFile(file);
    setIsDemoFile(demoFlag);
  }

  function handleRunDemoSample(sample) {
    const file = new File([sample.emlContent], sample.fileName, {
      type: 'message/rfc822',
    });
    handleSelectFile(file, true);
    executeScan(file, true);
  }

  function handleFileInputChange(e) {
    const file = e.target.files?.[0];
    if (file) handleSelectFile(file, false);
    e.target.value = '';
  }

  function handleDragOver(e) {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }

  function handleDragLeave(e) {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  }

  function handleDrop(e) {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) handleSelectFile(file);
  }

  function handleRemoveFile() {
    setSelectedFile(null);
    setIsDemoFile(false);
    setScanResult(null);
    setSuccessMessage('');
    setError('');
    setProgress(0);
    setScanStage('');
    setIntegrityResult(null);
    setIntegrityError('');
  }

  async function handleCopyHash(hash) {
    if (!hash) return;
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Clipboard API unavailable
    }
  }

  async function handleVerifyIntegrityFile(e) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !scanResult?.chainOfCustody?.originalFileHash) return;

    setVerifyingIntegrity(true);
    setIntegrityError('');
    setIntegrityResult(null);
    try {
      const data = await verifyEvidenceIntegrity(file, {
        expectedSha256: scanResult.chainOfCustody.originalFileHash,
      });
      setIntegrityResult(data);
    } catch (err) {
      setIntegrityError(err.message || 'Integrity verification failed.');
    } finally {
      setVerifyingIntegrity(false);
    }
  }

  async function executeScan(fileToScan = selectedFile, demoMode = isDemoFile) {
    if (!fileToScan) {
      setError('Please upload a .eml file before scanning.');
      return;
    }

    setScanning(true);
    setError('');
    setSuccessMessage('');
    setScanResult(null);
    setProgress(20);
    setScanStage('Validating .eml structure & uploading...');

    const progressTimer = setInterval(() => {
      setProgress((prev) => {
        if (prev < 45) {
          setScanStage('Parsing headers, attachments & URLs...');
          return prev + 15;
        }
        if (prev < 85) {
          setScanStage('Running header forensics, URLhaus & threat scoring...');
          return prev + 15;
        }
        return prev;
      });
    }, 220);

    try {
      const data = await scanEmlFile(fileToScan, { demoMode });
      const tagged = { ...data, isDemo: demoMode };
      setProgress(100);
      setScanStage('Scan complete.');
      if (demoMode) {
        saveDemoScanResult(tagged);
      } else {
        saveScanResult(tagged);
      }
      setScanResult(tagged);
      const persistNote = data.persistence?.persisted
        ? ' Saved to your workspace.'
        : ` Not saved (${data.persistence?.reason || 'sign in to save history'}).`;
      setSuccessMessage(
        `${demoMode ? '[DEMO MODE] ' : ''}Scan ${data.investigationId} completed — Risk: ${data.threatScore?.riskCategory || 'LOW'} (${data.threatScore?.riskScore ?? 0}/100).${persistNote}`
      );
    } catch (err) {
      setError(err.message || 'Failed to scan the uploaded .eml file.');
      setProgress(0);
      setScanStage('');
    } finally {
      clearInterval(progressTimer);
      setScanning(false);
    }
  }

  function handleScanEmail() {
    setReportedNotice('');
    return executeScan(selectedFile, isDemoFile);
  }

  function handleSelectScreenshot(file) {
    if (!file) return;
    const lower = (file.name || '').toLowerCase();
    if (!/\.(png|jpe?g|webp)$/.test(lower)) {
      setError('Invalid screenshot type. Upload a PNG, JPG, JPEG, or WEBP image.');
      return;
    }
    if (file.size === 0) {
      setError('Selected screenshot image is empty.');
      return;
    }
    if (file.size > MAX_FILE_SIZE_BYTES) {
      setError(`Screenshot size (${formatBytes(file.size)}) exceeds the 5 MB limit.`);
      return;
    }
    if (screenshotPreview) URL.revokeObjectURL(screenshotPreview);
    setError('');
    setScanResult(null);
    setSuccessMessage('');
    setReportedNotice('');
    setScreenshotFile(file);
    setScreenshotPreview(URL.createObjectURL(file));
  }

  async function handleScanPastedText(e) {
    e.preventDefault();
    if (!pastedText.trim()) {
      setError('Please paste email text or headers before scanning.');
      return;
    }
    setScanning(true);
    setError('');
    setSuccessMessage('');
    setReportedNotice('');
    setScanResult(null);
    setProgress(40);
    setScanStage('Analyzing pasted email text, URLs & Gemini AI...');
    try {
      const data = await scanPastedEmailText({
        rawText: pastedText,
        sender: pastedSender,
        subject: pastedSubject,
        replyTo: pastedReplyTo,
      });
      const tagged = { ...data, isDemo: false };
      setProgress(100);
      setScanStage('Scan complete.');
      saveScanResult(tagged);
      setScanResult(tagged);
      const persistNote = data.persistence?.persisted
        ? ' Saved to your workspace.'
        : ` Not saved (${data.persistence?.reason || 'sign in to save history'}).`;
      setSuccessMessage(
        `Scan ${data.investigationId} completed — Risk: ${data.threatScore?.riskCategory || 'LOW'} (${data.threatScore?.riskScore ?? 0}/100).${persistNote}`
      );
    } catch (err) {
      setError(err.message || 'Failed to analyze pasted email text.');
      setProgress(0);
      setScanStage('');
    } finally {
      setScanning(false);
    }
  }

  async function handleScanScreenshot() {
    if (!screenshotFile) {
      setError('Please select a screenshot image first.');
      return;
    }
    setScanning(true);
    setError('');
    setSuccessMessage('');
    setReportedNotice('');
    setScanResult(null);
    setProgress(35);
    setScanStage('Inspecting screenshot via Gemini Vision & checking extracted URLs...');
    try {
      const data = await scanScreenshotImage(screenshotFile);
      const tagged = { ...data, isDemo: false };
      setProgress(100);
      setScanStage('Scan complete.');
      saveScanResult(tagged);
      setScanResult(tagged);
      const persistNote = data.persistence?.persisted
        ? ' Saved to your workspace.'
        : ` Not saved (${data.persistence?.reason || 'sign in to save history'}).`;
      setSuccessMessage(
        `Screenshot scan ${data.investigationId} completed — Risk: ${data.threatScore?.riskCategory || 'LOW'} (${data.threatScore?.riskScore ?? 0}/100).${persistNote}`
      );
    } catch (err) {
      setError(err.message || 'Failed to analyze screenshot.');
      setProgress(0);
      setScanStage('');
    } finally {
      setScanning(false);
    }
  }

  async function handleReportToOfficer() {
    if (!scanResult?.investigationId || !scanResult?.persistence?.persisted) return;
    setReportingOfficer(true);
    setError('');
    try {
      await reportCaseToOfficer(
        scanResult.investigationId,
        `Reported from Email Scanner (${scanResult.threatScore?.riskCategory || 'LOW'} ${scanResult.threatScore?.riskScore ?? 0}/100).`
      );
      setReportedNotice(`Reported ${scanResult.investigationId} to the Cyber Officer Queue.`);
    } catch (err) {
      setError(err.message || 'Failed to report case to Cyber Officer.');
    } finally {
      setReportingOfficer(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Email Scanner"
        subtitle="Upload an .eml file, paste email text, or drop a screenshot for instant threat analysis."
      />

      {error && (
        <ErrorAlert
          title="Email Scan Error"
          message={error}
          onDismiss={() => setError('')}
        />
      )}

      {successMessage && (
        <div
          role="status"
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs ${
            scanResult?.persistence?.persisted
              ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
              : 'border-amber-500/40 bg-amber-950/30 text-amber-200'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {scanResult?.persistence?.persisted ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
            )}
            <span>{successMessage}</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {scanResult?.persistence?.persisted ? (
              <>
                <Badge tone="success">
                  Saved ({scanResult.persistence.investigationStatus || (isOfficer ? 'In Review' : 'Open')})
                </Badge>
                {isOfficer ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => navigate('/officer')}
                  >
                    Open Officer Queue
                  </Button>
                ) : reportedNotice ? (
                  <Badge tone="purple">{reportedNotice}</Badge>
                ) : (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={reportingOfficer}
                    onClick={handleReportToOfficer}
                  >
                    {reportingOfficer ? 'Reporting...' : 'Report to Cyber Officer'}
                  </Button>
                )}
              </>
            ) : !scanResult?.isDemo ? (
              <Button size="sm" variant="secondary" onClick={() => window.dispatchEvent(new Event('mailsentinel-open-auth'))}>
                Sign In to Save
              </Button>
            ) : (
              <Badge tone="purple">Demo Sample (Separate from Real Cases)</Badge>
            )}
          </div>
        </div>
      )}

      {/* Guided Demonstration Mode */}
      <Card
        title="Guided Demonstration Mode"
        subtitle="Run clearly labelled sample .eml cases through the live forensic pipeline (kept separate from real investigations)"
        action={
          <Badge tone="purple">
            <Sparkles className="h-3.5 w-3.5" />
            Hackathon Demo
          </Badge>
        }
      >
        <div className="grid gap-3 md:grid-cols-3">
          {DEMO_SAMPLE_EMAILS.map((sample) => (
            <div
              key={sample.id}
              className="flex flex-col justify-between gap-3 rounded-xl border border-sentinel-border bg-sentinel-bg/70 p-4"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-white">
                    {sample.label}
                  </span>
                  <Badge tone={sample.tone}>{sample.badge}</Badge>
                </div>
                <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                  {sample.description}
                </p>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={scanning}
                onClick={() => handleRunDemoSample(sample)}
              >
                <ScanSearch className="h-3.5 w-3.5" />
                Run Demo Scan
              </Button>
            </div>
          ))}
        </div>
      </Card>

      {/* Multi-Mode Input Card: .eml File | Paste Email Text | Screenshot */}
      <Card
        title="Analyze Suspicious Email"
        subtitle="Choose how you received the email: upload an .eml file, paste email text/headers, or upload a screenshot."
        action={
          <div className="flex flex-wrap gap-1.5">
            {[
              { id: 'eml', label: '.eml File', icon: FileUp },
              { id: 'text', label: 'Paste Text / Headers', icon: ClipboardPaste },
              { id: 'screenshot', label: 'Screenshot (AI Vision)', icon: ImageIcon },
            ].map(({ id, label, icon: Icon }) => (
              <Button
                key={id}
                size="sm"
                variant={inputMode === id ? 'primary' : 'secondary'}
                disabled={scanning}
                onClick={() => {
                  setInputMode(id);
                  setError('');
                }}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </Button>
            ))}
          </div>
        }
      >
        {inputMode === 'eml' && (
          <>
            <div
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              onClick={() => !scanning && fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if ((e.key === 'Enter' || e.key === ' ') && !scanning) {
                  fileInputRef.current?.click();
                }
              }}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-all ${
                isDragging
                  ? 'border-purple-400 bg-purple-950/30'
                  : 'border-sentinel-border bg-sentinel-bg/60 hover:border-blue-500/60 hover:bg-sentinel-bg'
              }`}
            >
              <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600/20 to-purple-600/20 text-blue-400 ring-1 ring-purple-500/30">
                <FileUp className="h-6 w-6" />
              </div>
              <p className="text-sm font-semibold text-slate-100">
                Drag and drop your <span className="text-purple-300">.eml</span>{' '}
                file here
              </p>
              <p className="mt-1 text-xs text-slate-400">
                or click to browse from your computer (max 5 MB • full header forensics)
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".eml,message/rfc822"
                onChange={handleFileInputChange}
                className="hidden"
              />
            </div>

            {selectedFile && (
              <div className="mt-4 flex flex-col justify-between gap-3 rounded-xl border border-sentinel-border bg-sentinel-bg/80 p-4 sm:flex-row sm:items-center">
                <div className="flex min-w-0 items-center gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-500/15 text-blue-400">
                    <FileCheck2 className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-white">
                      {selectedFile.name}
                    </p>
                    <p className="text-xs text-slate-400">
                      {formatBytes(selectedFile.size)} • Ready to scan
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={handleRemoveFile}
                    disabled={scanning}
                  >
                    <Trash2 className="h-4 w-4 text-red-400" />
                    Remove File
                  </Button>
                  <Button onClick={handleScanEmail} disabled={scanning}>
                    <ScanSearch className="h-4 w-4" />
                    {scanning ? 'Scanning...' : 'Scan Email'}
                  </Button>
                </div>
              </div>
            )}
          </>
        )}

        {inputMode === 'text' && (
          <form onSubmit={handleScanPastedText} className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <input
                type="text"
                value={pastedSender}
                onChange={(e) => setPastedSender(e.target.value)}
                placeholder="Sender / From (optional)"
                className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
              />
              <input
                type="text"
                value={pastedSubject}
                onChange={(e) => setPastedSubject(e.target.value)}
                placeholder="Subject (optional)"
                className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
              />
              <input
                type="text"
                value={pastedReplyTo}
                onChange={(e) => setPastedReplyTo(e.target.value)}
                placeholder="Reply-To (optional)"
                className="rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
              />
            </div>

            <textarea
              rows={8}
              value={pastedText}
              onChange={(e) => setPastedText(e.target.value)}
              placeholder="Paste full raw email headers + body (From:, Subject:, Received:, ...) OR paste just the suspicious email message text here..."
              className="w-full rounded-xl border border-sentinel-border bg-sentinel-bg p-3.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-slate-400">
                Full pasted headers unlock SPF/DKIM/DMARC &amp; relay checks. Plain text without
                headers checks URLs, URLhaus, impersonation &amp; AI (missing headers marked UNKNOWN).
              </p>
              <Button type="submit" disabled={scanning}>
                <ScanSearch className="h-4 w-4" />
                {scanning ? 'Analyzing...' : 'Analyze Pasted Email'}
              </Button>
            </div>
          </form>
        )}

        {inputMode === 'screenshot' && (
          <div className="space-y-4">
            <div
              onClick={() => !scanning && screenshotInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                setIsDragging(false);
              }}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                const f = e.dataTransfer.files?.[0];
                if (f) handleSelectScreenshot(f);
              }}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if ((e.key === 'Enter' || e.key === ' ') && !scanning) {
                  screenshotInputRef.current?.click();
                }
              }}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-all ${
                isDragging
                  ? 'border-purple-400 bg-purple-950/30'
                  : 'border-sentinel-border bg-sentinel-bg/60 hover:border-blue-500/60 hover:bg-sentinel-bg'
              }`}
            >
              <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600/20 to-purple-600/20 text-purple-300 ring-1 ring-purple-500/30">
                <ImageIcon className="h-6 w-6" />
              </div>
              <p className="text-sm font-semibold text-slate-100">
                Upload or drop an email <span className="text-purple-300">screenshot</span>
              </p>
              <p className="mt-1 text-xs text-slate-400">
                PNG, JPG, JPEG, or WEBP (max 5 MB) • Analyzed via Gemini Vision • Never permanently stored
              </p>
              <input
                ref={screenshotInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleSelectScreenshot(f);
                  e.target.value = '';
                }}
                className="hidden"
              />
            </div>

            {screenshotFile && (
              <div className="flex flex-col justify-between gap-4 rounded-xl border border-sentinel-border bg-sentinel-bg/80 p-4 sm:flex-row sm:items-center">
                <div className="flex min-w-0 items-center gap-3">
                  {screenshotPreview && (
                    <img
                      src={screenshotPreview}
                      alt="Uploaded email screenshot preview"
                      className="h-14 w-14 shrink-0 rounded-lg border border-sentinel-border object-cover"
                    />
                  )}
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-white">
                      {screenshotFile.name}
                    </p>
                    <p className="text-xs text-slate-400">
                      {formatBytes(screenshotFile.size)} • Ready for Gemini Vision scan
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2.5">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={scanning}
                    onClick={() => {
                      if (screenshotPreview) URL.revokeObjectURL(screenshotPreview);
                      setScreenshotFile(null);
                      setScreenshotPreview('');
                    }}
                  >
                    <Trash2 className="h-4 w-4 text-red-400" />
                    Remove
                  </Button>
                  <Button onClick={handleScanScreenshot} disabled={scanning}>
                    <ScanSearch className="h-4 w-4" />
                    {scanning ? 'Analyzing...' : 'Scan Screenshot'}
                  </Button>
                </div>
              </div>
            )}

            <p className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-3 py-2 text-[11px] text-amber-200/90">
              Forensic note: Screenshots do not contain cryptographic SPF/DKIM/DMARC headers or SMTP
              relay IPs. Use an original <code className="text-amber-100">.eml</code> file when you
              need complete header verification.
            </p>
          </div>
        )}

        {/* Scanning Progress */}
        {scanning && (
          <div className="mt-4 space-y-2 rounded-xl border border-purple-500/30 bg-purple-950/20 p-4">
            <div className="flex items-center justify-between text-xs">
              <LoadingSpinner
                label={scanStage || 'Uploading, validating, and parsing .eml structure...'}
                size="sm"
              />
              <span className="font-mono text-purple-300">{progress}%</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-blue-500 to-purple-500 transition-all duration-200"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}
      </Card>

      {/* Parsed Results */}
      {scanResult && (
        <div className="space-y-6">
          {/* Deterministic Threat Score Card */}
          {scanResult.threatScore && (
            <Card
              title="Deterministic Threat Score"
              subtitle={scanResult.threatScore.analystExplanation}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    tone={
                      scanResult.threatScore.riskCategory === 'CRITICAL' ||
                      scanResult.threatScore.riskCategory === 'HIGH'
                        ? 'danger'
                        : scanResult.threatScore.riskCategory === 'MEDIUM'
                        ? 'warning'
                        : 'success'
                    }
                  >
                    {scanResult.threatScore.riskCategory} (
                    {scanResult.threatScore.riskScore}/100)
                  </Badge>
                  <Button
                    size="sm"
                    onClick={() =>
                      navigate(`/reports?case=${scanResult.investigationId}`)
                    }
                  >
                    <FileBarChart2 className="h-3.5 w-3.5" />
                    Full Forensic Report
                  </Button>
                </div>
              }
            >
              <div className="space-y-4 text-xs">
                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                    <span className="text-slate-400">Overall Risk Score</span>
                    <p className="mt-1 text-lg font-bold text-white">
                      {scanResult.threatScore.riskScore}/100
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                    <span className="text-slate-400">Verified Malicious</span>
                    <p className="mt-1 text-lg font-bold text-red-300">
                      +{scanResult.threatScore.breakdown?.verifiedScore ?? 0} pts
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                    <span className="text-slate-400">Heuristic / MTA</span>
                    <p className="mt-1 text-lg font-bold text-blue-300">
                      +{scanResult.threatScore.breakdown?.heuristicScore ?? scanResult.threatScore.breakdown?.verifiedTechnicalScore ?? 0} pts
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                    <span className="text-slate-400">
                      AI Behavioral Contribution
                    </span>
                    <p className="mt-1 text-lg font-bold text-purple-300">
                      +{scanResult.threatScore.breakdown?.aiContributionScore ?? 0} pts
                    </p>
                  </div>
                </div>

                {scanResult.threatScore.breakdown?.reasons?.length > 0 && (
                  <div className="space-y-2">
                    <p className="font-semibold uppercase tracking-wider text-slate-400">
                      Contributing Scoring Rules
                    </p>
                    {scanResult.threatScore.breakdown.reasons.map((item) => (
                      <div
                        key={item.ruleId}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2"
                      >
                        <div className="min-w-0 flex-1">
                          <span className="font-mono text-[11px] text-blue-300">
                            {item.ruleId}
                          </span>
                          <p className="text-slate-200">{item.reason}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge
                            tone={
                              item.evidenceType === 'verified-malicious'
                                ? 'danger'
                                : item.evidenceType === 'ai-suspicion'
                                ? 'purple'
                                : 'warning'
                            }
                          >
                            {item.evidenceType}
                          </Badge>
                          <span className="font-mono font-semibold text-white">
                            +{item.points}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* Digital Forensic Chain of Custody */}
          {scanResult.chainOfCustody && (
            <Card
              title="Chain of Custody & Evidence Integrity"
              subtitle={scanResult.chainOfCustody.integrityDisclaimer}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="info">
                    <Fingerprint className="h-3.5 w-3.5" />
                    {scanResult.chainOfCustody.hashAlgorithm}
                  </Badge>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={verifyingIntegrity}
                    onClick={() => verifyFileInputRef.current?.click()}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {verifyingIntegrity ? 'Verifying...' : 'Verify .eml Integrity'}
                  </Button>
                  <input
                    ref={verifyFileInputRef}
                    type="file"
                    accept=".eml,message/rfc822"
                    onChange={handleVerifyIntegrityFile}
                    className="hidden"
                  />
                </div>
              }
            >
              <div className="space-y-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sentinel-border bg-sentinel-bg/80 p-3">
                  <div className="min-w-0 flex-1">
                    <span className="text-[11px] text-slate-400">
                      Original Uploaded File SHA-256 Digest (pre-parse raw bytes)
                    </span>
                    <p className="mt-1 break-all font-mono text-xs text-purple-300">
                      {scanResult.chainOfCustody.originalFileHash}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => handleCopyHash(scanResult.chainOfCustody.originalFileHash)}
                  >
                    <Copy className="h-3.5 w-3.5" />
                    {copiedHash ? 'Copied' : 'Copy'}
                  </Button>
                </div>

                {integrityError && (
                  <ErrorAlert
                    title="Integrity Verification Error"
                    message={integrityError}
                    onDismiss={() => setIntegrityError('')}
                  />
                )}

                {integrityResult && (
                  <div
                    className={`flex items-start gap-2.5 rounded-lg border p-3 ${
                      integrityResult.match
                        ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                        : 'border-red-500/40 bg-red-950/30 text-red-200'
                    }`}
                  >
                    {integrityResult.match ? (
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                    )}
                    <div className="min-w-0 space-y-1">
                      <p className="font-semibold">
                        {integrityResult.match
                          ? 'Integrity Verified — Byte-for-Byte SHA-256 Match'
                          : 'Integrity Mismatch — File Bytes Differ'}
                      </p>
                      <p className="text-[11px] opacity-90">{integrityResult.integrityNote}</p>
                      <p className="break-all font-mono text-[10px] opacity-80">
                        Computed: {integrityResult.computedSha256}
                      </p>
                    </div>
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Upload / Scan Timestamp</span>
                    <p className="mt-1 font-mono text-[11px] text-slate-200">
                      {scanResult.chainOfCustody.uploadTimestamp}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                      Scan: {scanResult.chainOfCustody.scanTimestamp}
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Parser &amp; AI Model</span>
                    <p className="mt-1 font-mono text-[11px] text-blue-300">
                      {scanResult.chainOfCustody.parserVersion}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                      AI: {scanResult.chainOfCustody.aiModel || 'Unavailable / Not run'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Threat Intel &amp; Retention</span>
                    <p className="mt-1 font-mono text-[11px] text-slate-200">
                      URLhaus: {scanResult.chainOfCustody.urlIntelTimestamp || 'No URLs queried'}
                    </p>
                    <p className="mt-0.5 text-[11px] text-emerald-300">
                      Raw .eml retained: {scanResult.chainOfCustody.rawFileRetained ? 'Yes' : 'No (deleted)'}
                    </p>
                  </div>
                </div>
              </div>
            </Card>
          )}

          <Card
            title={scanResult.subject}
            subtitle={`Parsed from ${scanResult.fileName} (${formatBytes(scanResult.fileSize)})`}
            action={<Badge tone="success">Parsed Successfully</Badge>}
          >
            <div className="grid gap-4 text-xs sm:grid-cols-2">
              <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5">
                <span className="text-slate-400">Sender</span>
                <p className="mt-1 break-all font-mono text-blue-300">
                  {scanResult.sender || 'N/A'}
                </p>
              </div>
              <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5">
                <span className="text-slate-400">Recipient</span>
                <p className="mt-1 break-all font-mono text-slate-200">
                  {scanResult.recipient || 'N/A'}
                </p>
              </div>
              <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5">
                <span className="text-slate-400">Reply-To</span>
                <p className="mt-1 break-all font-mono text-purple-300">
                  {scanResult.replyTo || 'Same as Sender / Not set'}
                </p>
              </div>
              <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5">
                <span className="text-slate-400">Date &amp; Message-ID</span>
                <p className="mt-1 text-slate-200">
                  {scanResult.date
                    ? new Date(scanResult.date).toUTCString()
                    : 'N/A'}
                </p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-slate-400">
                  {scanResult.messageId || 'No Message-ID'}
                </p>
              </div>
            </div>
          </Card>

          {/* AI Behavioral Threat Analysis (Separated from Verified Technical Evidence) */}
          {scanResult.aiAnalysis && (
            <Card
              title="AI Behavioral Threat Analysis"
              subtitle={scanResult.aiAnalysis.sourceLabel}
              action={
                scanResult.aiAnalysis.status === 'completed' ? (
                  <Badge
                    tone={
                      scanResult.aiAnalysis.result?.classification === 'PHISHING'
                        ? 'danger'
                        : scanResult.aiAnalysis.result?.classification === 'SUSPICIOUS'
                        ? 'warning'
                        : 'success'
                    }
                  >
                    {scanResult.aiAnalysis.result?.classification}
                  </Badge>
                ) : (
                  <Badge tone="neutral">AI Unavailable</Badge>
                )
              }
            >
              {scanResult.aiAnalysis.status === 'completed' &&
              scanResult.aiAnalysis.result ? (
                <div className="space-y-4 text-xs">
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="text-slate-400">AI Classification</span>
                      <p className="mt-1 text-sm font-bold text-white">
                        {scanResult.aiAnalysis.result.classification}
                      </p>
                    </div>
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="text-slate-400">AI Confidence</span>
                      <p className="mt-1 text-sm font-bold text-blue-300">
                        {scanResult.aiAnalysis.result.confidence}%
                      </p>
                    </div>
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="text-slate-400">AI Risk Score</span>
                      <p className="mt-1 text-sm font-bold text-purple-300">
                        {scanResult.aiAnalysis.result.risk_score}/100
                      </p>
                    </div>
                  </div>

                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5 text-slate-200">
                    {scanResult.aiAnalysis.result.summary}
                  </div>

                  <div className="grid gap-4 md:grid-cols-3">
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                      <p className="mb-1.5 font-semibold text-slate-200">
                        AI Findings
                      </p>
                      <ul className="list-disc space-y-1 pl-4 text-slate-300">
                        {scanResult.aiAnalysis.result.findings?.map((f) => (
                          <li key={f}>{f}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                      <p className="mb-1.5 font-semibold text-slate-200">
                        Referenced Evidence
                      </p>
                      <ul className="list-disc space-y-1 pl-4 text-slate-300">
                        {scanResult.aiAnalysis.result.evidence?.map((e) => (
                          <li key={e}>{e}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                      <p className="mb-1.5 font-semibold text-slate-200">
                        Recommended Actions
                      </p>
                      <ul className="list-disc space-y-1 pl-4 text-slate-300">
                        {scanResult.aiAnalysis.result.recommended_actions?.map(
                          (a) => (
                            <li key={a}>{a}</li>
                          )
                        )}
                      </ul>
                    </div>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-400">
                  {scanResult.aiAnalysis.reason ||
                    'AI analysis is currently unavailable. Technical header and URL forensics above remain complete.'}
                </p>
              )}
            </Card>
          )}

          {/* Header Forensics & Authentication */}
          {scanResult.headerForensics && (
            <Card
              title="Header Forensics & Protocol Evaluation"
              subtitle={scanResult.headerForensics.summary?.epistemicNote}
              action={
                <Badge tone="purple">
                  {scanResult.headerForensics.findings?.length || 0} Finding(s)
                </Badge>
              }
            >
              <div className="space-y-5">
                <div className="grid gap-3 sm:grid-cols-3">
                  {['spf', 'dkim', 'dmarc'].map((mech) => {
                    const auth = scanResult.headerForensics.authentication?.[mech];
                    return (
                      <div
                        key={mech}
                        className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-semibold uppercase text-slate-300">
                            {mech}
                          </span>
                          <Badge tone={getAuthTone(auth?.status)}>
                            {auth?.status || 'UNKNOWN'}
                          </Badge>
                        </div>
                        <p className="mt-2 text-[11px] text-slate-400">
                          Source: {auth?.sourceHeader || 'none'}
                        </p>
                      </div>
                    );
                  })}
                </div>

                <div className="grid gap-3 text-xs sm:grid-cols-3">
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Sender Domain</span>
                    <p className="mt-1 font-mono text-blue-300">
                      {scanResult.headerForensics.extracted?.senderDomain || 'N/A'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Return-Path</span>
                    <p className="mt-1 font-mono text-purple-300">
                      {scanResult.headerForensics.extracted?.returnPath || 'N/A'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                    <span className="text-slate-400">Message-ID Domain</span>
                    <p className="mt-1 font-mono text-slate-200">
                      {scanResult.headerForensics.extracted?.messageIdDomain || 'N/A'}
                    </p>
                  </div>
                </div>

                {scanResult.headerForensics.findings?.length > 0 && (
                  <div className="space-y-2.5">
                    {scanResult.headerForensics.findings.map((finding) => (
                      <div
                        key={finding.id}
                        className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">
                            {finding.title}
                          </span>
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge tone="neutral">
                              {finding.classification}
                            </Badge>
                            {finding.confidence && (
                              <Badge tone="info">
                                conf: {finding.confidence}
                              </Badge>
                            )}
                            <Badge tone={getSeverityTone(finding.severity)}>
                              {finding.severity}
                            </Badge>
                          </div>
                        </div>
                        <p className="mt-1.5 font-mono text-[11px] text-purple-300">
                          {finding.evidence}
                        </p>
                        {finding.source && (
                          <p className="mt-0.5 text-[11px] text-slate-500">
                            Source: {finding.source}
                          </p>
                        )}
                        <p className="mt-1 text-slate-400">
                          {finding.explanation}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </Card>
          )}

          <div className="grid gap-6 lg:grid-cols-2">
            {/* URL Threat Intelligence */}
            <Card
              title="URL Threat Intelligence"
              subtitle={`${scanResult.urlIntelligence?.summary?.totalUrls ?? (scanResult.urls?.length || 0)} unique URL(s) analyzed`}
              action={<Link2 className="h-4 w-4 text-blue-400" />}
            >
              {scanResult.urlIntelligence?.results?.length > 0 ? (
                <div className="max-h-80 space-y-3 overflow-y-auto text-xs">
                  {scanResult.urlIntelligence.results.map((item) => (
                    <div
                      key={item.url}
                      className="space-y-1.5 rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-slate-200">
                          {item.domain || 'invalid-domain'} ({item.protocol.toUpperCase()})
                        </span>
                        <div className="flex items-center gap-1.5">
                          <Badge tone={getSeverityTone(item.riskLevel === 'safe' ? 'info' : item.riskLevel)}>
                            {item.riskLevel}
                          </Badge>
                          <Badge
                            tone={
                              item.threatIntel?.status === 'malicious'
                                ? 'danger'
                                : item.threatIntel?.status === 'not-listed'
                                ? 'success'
                                : 'neutral'
                            }
                          >
                            URLhaus: {item.threatIntel?.status || 'unavailable'}
                          </Badge>
                        </div>
                      </div>
                      <p className="break-all font-mono text-[11px] text-purple-300">
                        {item.url}
                      </p>
                      <ul className="list-disc pl-4 text-slate-300">
                        {item.detectionReasons?.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                      <p className="text-[11px] text-slate-500">
                        Evidence: {item.sourceOfEvidence?.join(', ')}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400">
                  No HTTP/HTTPS URLs detected in this email.
                </p>
              )}
            </Card>

            {/* Attachment Filenames */}
            <Card
              title="Attachment Filenames"
              subtitle="Attachments are inspected by name only and never executed"
              action={<Paperclip className="h-4 w-4 text-purple-400" />}
            >
              {scanResult.attachmentFilenames?.length > 0 ? (
                <ul className="max-h-60 space-y-2 overflow-y-auto text-xs">
                  {scanResult.attachmentFilenames.map((name, idx) => (
                    <li
                      key={`${name}-${idx}`}
                      className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/70 px-3 py-2"
                    >
                      <span className="font-mono text-slate-200">{name}</span>
                      <Badge tone="neutral">Metadata Only</Badge>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-400">
                  No attachments present in this email.
                </p>
              )}
            </Card>
          </div>

          {/* Received Headers */}
          <Card
            title="Received Headers (Probable SMTP Relay Chain)"
            subtitle={
              scanResult.headerForensics?.extracted?.routeDisclaimer ||
              `${scanResult.receivedHeaders?.length || 0} Received header(s) extracted`
            }
            action={
              <div className="flex items-center gap-2">
                <Badge tone={scanResult.headerForensics?.extracted?.boundaryConfigured ? 'success' : 'warning'}>
                  {scanResult.headerForensics?.extracted?.boundaryConfigured
                    ? 'Trusted Boundary Active'
                    : 'Boundary Unverified'}
                </Badge>
                <Server className="h-4 w-4 text-blue-400" />
              </div>
            }
          >
            {scanResult.headerForensics?.extracted?.receivedChain?.length > 0 ? (
              <ol className="space-y-2 text-xs">
                {scanResult.headerForensics.extracted.receivedChain.map((hop) => (
                  <li
                    key={hop.hop}
                    className="space-y-1.5 rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3 font-mono text-slate-300"
                  >
                    <div className="flex flex-wrap items-center gap-2 font-sans">
                      <span className="font-semibold text-blue-400">
                        Hop #{hop.hop}
                      </span>
                      <Badge
                        tone={
                          hop.trustStatus === 'trusted-boundary'
                            ? 'success'
                            : hop.trustStatus === 'untrusted-or-forged'
                            ? 'danger'
                            : 'warning'
                        }
                      >
                        {hop.trustStatus}
                      </Badge>
                      {hop.ipClassification && (
                        <Badge tone="neutral">
                          IP: {hop.ipClassification.category}
                        </Badge>
                      )}
                      {hop.confidence && (
                        <Badge tone="info">conf: {hop.confidence}</Badge>
                      )}
                    </div>
                    <p className="break-all text-[11px]">{hop.raw}</p>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-xs text-slate-400">
                No Received headers found in this .eml file.
              </p>
            )}
          </Card>

          {/* Phase 2: IP/ASN Intelligence, Live DNS & Investigation Timeline */}
          <div className="grid gap-6 lg:grid-cols-2">
            <IpIntelligenceCard ipIntelligence={scanResult.ipIntelligence} />
            <DomainIntelligenceCard domainIntelligence={scanResult.domainIntelligence} />
          </div>
          <InvestigationTimelineCard timeline={scanResult.timeline} />

          {/* Email Body & HTML Body */}
          <Card
            title="Email Body Content"
            subtitle="Raw text and HTML source (rendered safely as text)"
            action={
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant={activeBodyTab === 'text' ? 'primary' : 'secondary'}
                  onClick={() => setActiveBodyTab('text')}
                >
                  Plain Text
                </Button>
                <Button
                  size="sm"
                  variant={activeBodyTab === 'html' ? 'primary' : 'secondary'}
                  onClick={() => setActiveBodyTab('html')}
                >
                  HTML Source
                </Button>
              </div>
            }
          >
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-sentinel-border bg-sentinel-bg p-4 font-mono text-xs text-slate-300">
              {activeBodyTab === 'text'
                ? scanResult.body || '(No plain text body)'
                : scanResult.htmlBody || '(No HTML body)'}
            </pre>
          </Card>
        </div>
      )}

      {!scanResult && !scanning && !selectedFile && (
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Mail className="h-4 w-4" />
          <span>
            Uploaded .eml files are processed in temporary storage and deleted
            immediately after parsing.
          </span>
        </div>
      )}
    </div>
  );
}
