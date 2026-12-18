import { useRef, useState } from 'react';
import {
  FileCheck2,
  FileUp,
  Link2,
  Mail,
  Paperclip,
  ScanSearch,
  Server,
  Trash2,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import { scanEmlFile } from '../services/emailApi.js';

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
  const fileInputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [activeBodyTab, setActiveBodyTab] = useState('text');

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

  function handleSelectFile(file) {
    const validationError = validateFile(file);
    if (validationError) {
      setError(validationError);
      setSelectedFile(null);
      setScanResult(null);
      return;
    }

    setError('');
    setScanResult(null);
    setSelectedFile(file);
  }

  function handleFileInputChange(e) {
    const file = e.target.files?.[0];
    if (file) handleSelectFile(file);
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
    setScanResult(null);
    setError('');
    setProgress(0);
  }

  async function handleScanEmail() {
    if (!selectedFile) {
      setError('Please upload a .eml file before scanning.');
      return;
    }

    setScanning(true);
    setError('');
    setScanResult(null);
    setProgress(25);

    const progressTimer = setInterval(() => {
      setProgress((prev) => (prev < 85 ? prev + 15 : prev));
    }, 200);

    try {
      const data = await scanEmlFile(selectedFile);
      setProgress(100);
      setScanResult(data);
    } catch (err) {
      setError(err.message || 'Failed to scan the uploaded .eml file.');
      setProgress(0);
    } finally {
      clearInterval(progressTimer);
      setScanning(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Email Scanner"
        subtitle="Upload an .eml file to securely parse headers, sender metadata, URLs, attachments, and relay hops."
        badgeText="POST /api/emails/scan"
      />

      {error && (
        <ErrorAlert
          title="Email Scan Error"
          message={error}
          onDismiss={() => setError('')}
        />
      )}

      {/* Upload & Controls Card */}
      <Card
        title="Upload .eml File"
        subtitle="Maximum file size: 5 MB • Content validated on both frontend and backend"
      >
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
            or click to browse from your computer (max 5 MB)
          </p>
          <input
            ref={fileInputRef}
            type="file"
            accept=".eml,message/rfc822"
            onChange={handleFileInputChange}
            className="hidden"
          />
        </div>

        {/* Selected File Bar */}
        {selectedFile && (
          <div className="mt-4 flex flex-col justify-between gap-3 rounded-xl border border-sentinel-border bg-sentinel-bg/80 p-4 sm:flex-row sm:items-center">
            <div className="flex items-center gap-3 min-w-0">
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
              <Button
                onClick={handleScanEmail}
                disabled={scanning}
              >
                <ScanSearch className="h-4 w-4" />
                {scanning ? 'Scanning...' : 'Scan Email'}
              </Button>
            </div>
          </div>
        )}

        {/* Scanning Progress */}
        {scanning && (
          <div className="mt-4 space-y-2 rounded-xl border border-purple-500/30 bg-purple-950/20 p-4">
            <div className="flex items-center justify-between text-xs">
              <LoadingSpinner
                label="Uploading, validating, and parsing .eml structure..."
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
                          <div className="flex items-center gap-2">
                            <Badge tone="neutral">
                              {finding.classification}
                            </Badge>
                            <Badge tone={getSeverityTone(finding.severity)}>
                              {finding.severity}
                            </Badge>
                          </div>
                        </div>
                        <p className="mt-1.5 font-mono text-[11px] text-purple-300">
                          {finding.evidence}
                        </p>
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
            {/* Extracted URLs */}
            <Card
              title="Extracted URLs"
              subtitle={`${scanResult.urls?.length || 0} unique link(s) found`}
              action={<Link2 className="h-4 w-4 text-blue-400" />}
            >
              {scanResult.urls?.length > 0 ? (
                <ul className="max-h-60 space-y-2 overflow-y-auto text-xs">
                  {scanResult.urls.map((url) => (
                    <li
                      key={url}
                      className="break-all rounded-lg border border-sentinel-border bg-sentinel-bg/70 px-3 py-2 font-mono text-purple-300"
                    >
                      {url}
                    </li>
                  ))}
                </ul>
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
            title="Received Headers (SMTP Relay Chain)"
            subtitle={`${scanResult.receivedHeaders?.length || 0} Received header(s) extracted`}
            action={<Server className="h-4 w-4 text-blue-400" />}
          >
            {scanResult.receivedHeaders?.length > 0 ? (
              <ol className="space-y-2 text-xs">
                {scanResult.receivedHeaders.map((header, idx) => (
                  <li
                    key={idx}
                    className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3 font-mono text-slate-300"
                  >
                    <span className="mr-2 font-sans font-semibold text-blue-400">
                      #{idx + 1}
                    </span>
                    <span className="break-all">{header}</span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-xs text-slate-400">
                No Received headers found in this .eml file.
              </p>
            )}
          </Card>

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
