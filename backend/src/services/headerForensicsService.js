import net from 'node:net';
import env from '../config/env.js';

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'click',
  'icu',
  'zip',
  'mov',
  'work',
  'support',
]);

const BRAND_PATTERNS = [
  { brand: 'Microsoft', regex: /micr[o0]s[o0]ft|m365|off[i1]ce365|outl[o0]{2}k/i, officialDomains: ['microsoft.com', 'office.com', 'outlook.com'] },
  { brand: 'PayPal', regex: /paypa[l1]/i, officialDomains: ['paypal.com'] },
  { brand: 'Google', regex: /g[o0]{2}gle|gma[i1]l/i, officialDomains: ['google.com', 'gmail.com'] },
  { brand: 'Apple', regex: /app[l1]e|ic[l1]oud/i, officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', regex: /amaz[o0]n|aws/i, officialDomains: ['amazon.com', 'amazonaws.com'] },
  { brand: 'DocuSign', regex: /d[o0]cus[i1]gn/i, officialDomains: ['docusign.com', 'docusign.net'] },
];

const SEVERITY_RANK = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const BASIC_EMAIL_REGEX = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const RECEIVED_DATE_SKEW_THRESHOLD_MS = 24 * 60 * 60 * 1000; // 24 hours

export function extractEmailAddress(raw = '') {
  if (!raw || typeof raw !== 'string') return '';
  const angleMatch = raw.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angleMatch) return angleMatch[1].trim().toLowerCase();

  const plainMatch = raw.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return plainMatch ? plainMatch[1].trim().toLowerCase() : '';
}

export function extractDomain(emailOrHost = '') {
  if (!emailOrHost || typeof emailOrHost !== 'string') return '';
  const trimmed = emailOrHost.trim().toLowerCase();
  const atIndex = trimmed.lastIndexOf('@');
  const host = atIndex >= 0 ? trimmed.slice(atIndex + 1) : trimmed;
  return host.replace(/[<>()[\]\s]/g, '');
}

export function extractMessageIdDomain(messageId = '') {
  if (!messageId || typeof messageId !== 'string') return '';
  const cleaned = messageId.replace(/[<>]/g, '').trim();
  return extractDomain(cleaned);
}

/**
 * Classifies an IP address into public, private, loopback, reserved, or invalid.
 * Used both for header forensics and to block non-public IPs from external geolocation APIs.
 */
export function classifyIpAddress(rawIp = '') {
  const cleaned = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (!cleaned) {
    return {
      ip: cleaned,
      version: 0,
      category: 'invalid',
      eligibleForGeolocation: false,
      reason: 'Empty IP address.',
    };
  }

  const version = net.isIP(cleaned);
  if (version === 0) {
    return {
      ip: cleaned,
      version: 0,
      category: 'invalid',
      eligibleForGeolocation: false,
      reason: 'Malformed or out-of-range IP address.',
    };
  }

  if (version === 4) {
    const octets = cleaned.split('.').map(Number);
    const [a, b, c] = octets;

    if (a === 127) {
      return { ip: cleaned, version: 4, category: 'loopback', eligibleForGeolocation: false, reason: 'IPv4 loopback (127.0.0.0/8).' };
    }
    if (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    ) {
      return { ip: cleaned, version: 4, category: 'private', eligibleForGeolocation: false, reason: 'RFC 1918 private IPv4 address.' };
    }
    if (
      a === 0 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      a >= 224
    ) {
      return { ip: cleaned, version: 4, category: 'reserved', eligibleForGeolocation: false, reason: 'Reserved, link-local, CGNAT, multicast, or documentation IPv4 range.' };
    }

    return { ip: cleaned, version: 4, category: 'public', eligibleForGeolocation: true, reason: 'Public routable IPv4 address.' };
  }

  // IPv6 handling
  const lower = cleaned.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIP(mapped) === 4) {
      const inner = classifyIpAddress(mapped);
      return {
        ...inner,
        ip: cleaned,
        version: 6,
        reason: `IPv4-mapped IPv6 (${inner.reason})`,
      };
    }
  }

  if (lower === '::1' || /^0{0,4}(:0{0,4}){6}:0{0,3}1$/.test(lower)) {
    return { ip: cleaned, version: 6, category: 'loopback', eligibleForGeolocation: false, reason: 'IPv6 loopback (::1).' };
  }
  if (lower === '::' || /^0{0,4}(:0{0,4}){7}$/.test(lower)) {
    return { ip: cleaned, version: 6, category: 'reserved', eligibleForGeolocation: false, reason: 'IPv6 unspecified address (::).' };
  }
  if (/^f[cd][0-9a-f]{2}:/i.test(lower)) {
    return { ip: cleaned, version: 6, category: 'private', eligibleForGeolocation: false, reason: 'IPv6 Unique Local Address (fc00::/7).' };
  }
  if (
    /^fe[89ab][0-9a-f]:/i.test(lower) ||
    lower.startsWith('ff') ||
    lower.startsWith('2001:db8:') ||
    lower.startsWith('2001:0db8:')
  ) {
    return { ip: cleaned, version: 6, category: 'reserved', eligibleForGeolocation: false, reason: 'Reserved, link-local, multicast, or documentation IPv6 range.' };
  }

  return { ip: cleaned, version: 6, category: 'public', eligibleForGeolocation: true, reason: 'Public routable IPv6 address.' };
}

/**
 * Extracts all candidate IPv4 and IPv6 addresses from a Received header line,
 * strictly validating them with net.isIP (rejecting impossible octets like 999.999.999.999).
 */
export function extractIpsFromReceived(raw = '') {
  const results = [];
  const seen = new Set();

  // Check bracketed IPv6/IPv4 tokens first (e.g., [IPv6:2001:db8::1] or [198.51.100.1])
  const bracketMatches = raw.match(/\[(?:IPv6:)?([0-9a-fA-F:.]+)\]/gi) || [];
  for (const token of bracketMatches) {
    const inner = token.replace(/^\[(?:IPv6:)?|\]$/gi, '');
    if (net.isIP(inner) !== 0 && !seen.has(inner)) {
      seen.add(inner);
      results.push(inner);
    }
  }

  // Standalone IPv4 candidates
  const ipv4Candidates = raw.match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g) || [];
  for (const candidate of ipv4Candidates) {
    if (net.isIP(candidate) === 4 && !seen.has(candidate)) {
      seen.add(candidate);
      results.push(candidate);
    }
  }

  // Standalone IPv6 candidates (must contain at least two colons)
  const ipv6Candidates = raw.match(/(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])/g) || [];
  for (const candidate of ipv6Candidates) {
    if (candidate.length > 2 && net.isIP(candidate) === 6 && !seen.has(candidate)) {
      seen.add(candidate);
      results.push(candidate);
    }
  }

  return results;
}

function getHeaderValues(headerLines = [], keyName) {
  const target = keyName.toLowerCase();
  return (headerLines || [])
    .filter((h) => h.key?.toLowerCase() === target)
    .map((h) => h.line.replace(new RegExp(`^${keyName}:\\s*`, 'i'), '').trim());
}

function hostMatchesTrustedBoundary(hostname, trustedMtaDomains = []) {
  if (!hostname || !Array.isArray(trustedMtaDomains) || trustedMtaDomains.length === 0) {
    return false;
  }
  const cleanHost = hostname.toLowerCase().replace(/\.$/, '');
  return trustedMtaDomains.some((domain) => {
    const cleanDomain = String(domain || '').toLowerCase().replace(/\.$/, '');
    return cleanDomain && (cleanHost === cleanDomain || cleanHost.endsWith(`.${cleanDomain}`));
  });
}

function extractAuthServId(authResultsLine = '') {
  const firstPart = authResultsLine.split(';')[0]?.trim() || '';
  if (!firstPart || firstPart.includes('=')) return '';
  return firstPart.split(/\s+/)[0]?.toLowerCase() || '';
}

function normalizeAuthStatus(rawStatus) {
  if (!rawStatus) return 'UNKNOWN';
  const s = rawStatus.toLowerCase();
  if (s === 'pass') return 'PASS';
  if (s === 'fail' || s === 'softfail' || s === 'permerror') return 'FAIL';
  if (s === 'none') return 'NONE';
  return 'UNKNOWN';
}

export function evaluateAuthenticationHeaders(headerLines = [], options = {}) {
  const trustedMtaDomains = options.trustedMtaDomains ?? env.security.trustedMtaDomains ?? [];
  const boundaryConfigured = trustedMtaDomains.length > 0;

  const authResultsHeaders = getHeaderValues(headerLines, 'authentication-results');
  const receivedSpfHeaders = getHeaderValues(headerLines, 'received-spf');
  const dkimSignatureHeaders = getHeaderValues(headerLines, 'dkim-signature');

  const trustedAuthHeaders = [];
  const untrustedAuthHeaders = [];

  for (const line of authResultsHeaders) {
    const authServId = extractAuthServId(line);
    if (boundaryConfigured) {
      if (hostMatchesTrustedBoundary(authServId, trustedMtaDomains)) {
        trustedAuthHeaders.push({ authServId, line });
      } else {
        untrustedAuthHeaders.push({ authServId: authServId || 'missing', line });
      }
    } else {
      trustedAuthHeaders.push({ authServId: authServId || 'unverified', line });
    }
  }

  // Only parse trusted headers when boundary is configured; never let attacker-injected headers override trusted results.
  const headersToParse = boundaryConfigured
    ? trustedAuthHeaders.map((h) => h.line)
    : authResultsHeaders;
  const combinedAuthText = headersToParse.join(' ; ');

  const extractMechanism = (mech) => {
    const regex = new RegExp(`\\b${mech}\\s*=\\s*([a-zA-Z]+)`, 'i');
    const match = combinedAuthText.match(regex);
    return match ? match[1].toLowerCase() : null;
  };

  const boundaryStatus = !boundaryConfigured
    ? 'unverified-boundary'
    : trustedAuthHeaders.length > 0
      ? 'trusted-boundary'
      : untrustedAuthHeaders.length > 0
        ? 'untrusted-only'
        : 'no-auth-headers';

  // SPF
  let spfRaw = extractMechanism('spf');
  let spfSource = spfRaw ? 'Authentication-Results' : null;
  if (!spfRaw && receivedSpfHeaders.length > 0 && !boundaryConfigured) {
    const spfMatch = receivedSpfHeaders[0].match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
    if (spfMatch) {
      spfRaw = spfMatch[1].toLowerCase();
      spfSource = 'Received-SPF';
    }
  }
  const spfStatus = normalizeAuthStatus(spfRaw);

  // DKIM (never claim offline cryptographic verification)
  const dkimRaw = extractMechanism('dkim');
  const dkimStatus = dkimRaw
    ? normalizeAuthStatus(dkimRaw)
    : dkimSignatureHeaders.length > 0
      ? 'UNKNOWN'
      : 'NONE';

  // DMARC
  const dmarcRaw = extractMechanism('dmarc');
  const dmarcStatus = normalizeAuthStatus(dmarcRaw);

  const trustNote = boundaryConfigured
    ? 'Parsed from Authentication-Results matching configured TRUSTED_MTA_DOMAINS. Header claims are still not cryptographically verified offline.'
    : 'Reported in email headers by a receiving MTA. TRUSTED_MTA_DOMAINS is not configured, so header claims cannot be bound to a trusted receiving server and are not cryptographically verified offline.';

  const mechanismConfidence = boundaryConfigured && trustedAuthHeaders.length > 0 ? 'medium' : 'low';

  return {
    boundaryConfigured,
    boundaryStatus,
    trustedAuthHeadersCount: boundaryConfigured ? trustedAuthHeaders.length : 0,
    untrustedAuthHeadersCount: untrustedAuthHeaders.length,
    untrustedAuthServIds: untrustedAuthHeaders.map((h) => h.authServId),
    spf: {
      status: spfStatus,
      rawStatus: spfRaw || 'absent',
      sourceHeader: spfSource || 'none',
      verified: false,
      confidence: spfRaw ? mechanismConfidence : 'low',
      trustNote,
    },
    dkim: {
      status: dkimStatus,
      rawStatus: dkimRaw || (dkimSignatureHeaders.length > 0 ? 'signature-present-unverified' : 'absent'),
      signaturePresent: dkimSignatureHeaders.length > 0,
      sourceHeader: dkimRaw ? 'Authentication-Results' : dkimSignatureHeaders.length > 0 ? 'DKIM-Signature' : 'none',
      verified: false,
      confidence: dkimRaw ? mechanismConfidence : 'low',
      trustNote:
        dkimSignatureHeaders.length > 0 && !dkimRaw
          ? 'DKIM-Signature header is present, but offline header inspection cannot cryptographically verify the signature without DNS public key lookup.'
          : trustNote,
    },
    dmarc: {
      status: dmarcStatus,
      rawStatus: dmarcRaw || 'absent',
      sourceHeader: dmarcRaw ? 'Authentication-Results' : 'none',
      verified: false,
      confidence: dmarcRaw ? mechanismConfidence : 'low',
      trustNote,
    },
  };
}

export function analyzeReceivedChain(receivedHeaders = [], options = {}) {
  const trustedMtaDomains = options.trustedMtaDomains ?? env.security.trustedMtaDomains ?? [];
  const boundaryConfigured = trustedMtaDomains.length > 0;
  let leftTrustedBoundary = !boundaryConfigured;

  const hops = receivedHeaders.map((raw, index) => {
    const fromMatch = raw.match(/\bfrom\s+([^\s(]+)/i);
    const byMatch = raw.match(/\bby\s+([^\s(;]+)/i);
    const datePart = raw.includes(';') ? raw.split(';').slice(1).join(';').trim() : '';
    const parsedTime = datePart ? Date.parse(datePart) : NaN;

    const ips = extractIpsFromReceived(raw);
    const ip = ips[0] || null;
    const ipClassification = ip ? classifyIpAddress(ip) : null;
    const fromHost = fromMatch ? fromMatch[1].toLowerCase() : null;
    const byHost = byMatch ? byMatch[1].toLowerCase() : null;

    let trustStatus = 'unverified-boundary';
    let confidence = 'low';

    if (boundaryConfigured) {
      const byIsTrusted = hostMatchesTrustedBoundary(byHost, trustedMtaDomains);
      if (!leftTrustedBoundary && byIsTrusted) {
        trustStatus = 'trusted-boundary';
        confidence = 'high';
      } else {
        leftTrustedBoundary = true;
        if (byIsTrusted) {
          // A trusted-looking header appearing below an untrusted hop is suspicious / possibly forged.
          trustStatus = 'untrusted-or-forged';
          confidence = 'low';
        } else {
          trustStatus = 'external-relay';
          confidence = 'low';
        }
      }
    }

    return {
      hop: index + 1,
      fromHost,
      byHost,
      ip,
      ips,
      ipClassification,
      trustStatus,
      confidence,
      timestamp: Number.isNaN(parsedTime) ? null : new Date(parsedTime).toISOString(),
      raw,
    };
  });

  const anomalies = [];

  if (hops.length === 0) {
    anomalies.push({
      type: 'missing-received-headers',
      detail: 'No Received headers were found; probable transmission path cannot be reconstructed.',
      confidence: 'high',
    });
  }

  for (const hop of hops) {
    if (hop.trustStatus === 'untrusted-or-forged') {
      anomalies.push({
        type: 'possible-forged-boundary',
        detail: `Hop #${hop.hop} claims trusted receiver "${hop.byHost}" below an untrusted external relay (possible injected header).`,
        confidence: 'medium',
      });
    }
    if (hop.fromHost && (hop.fromHost === 'localhost' || hop.fromHost === 'unknown')) {
      anomalies.push({
        type: 'suspicious-helo',
        detail: `Hop #${hop.hop} claims HELO/EHLO identity "${hop.fromHost}".`,
        confidence: hop.trustStatus === 'trusted-boundary' ? 'medium' : 'low',
      });
    }
    if (
      hop.ipClassification &&
      (hop.ipClassification.category === 'private' || hop.ipClassification.category === 'loopback') &&
      hop.hop === hops.length &&
      hops.length > 1
    ) {
      anomalies.push({
        type: 'private-origin-ip',
        detail: `Earliest hop (#${hop.hop}) lists ${hop.ipClassification.category} IP ${hop.ip}.`,
        confidence: 'low',
      });
    }
  }

  // Check reverse-chronological order (top Received header should be newest)
  for (let i = 0; i < hops.length - 1; i += 1) {
    const newer = hops[i].timestamp ? Date.parse(hops[i].timestamp) : null;
    const older = hops[i + 1].timestamp ? Date.parse(hops[i + 1].timestamp) : null;
    if (newer && older && newer + 5 * 60 * 1000 < older) {
      anomalies.push({
        type: 'timestamp-inversion',
        detail: `Hop #${hops[i].hop} timestamp is earlier than Hop #${hops[i + 1].hop} (possible clock skew or header tampering).`,
        confidence: 'medium',
      });
    }
  }

  return {
    hops,
    anomalies,
    boundaryConfigured,
    routeConfidence: 'probable',
    routeDisclaimer:
      'Reconstructed SMTP relay routes are probable indicators based on Received headers. Headers added before the trusted receiving-server boundary can be forged.',
  };
}

function isOfficialBrandDomain(domain, officialDomains) {
  return officialDomains.some(
    (official) => domain === official || domain.endsWith(`.${official}`)
  );
}

export function analyzeEmailHeaders(parsed = {}, options = {}) {
  const headerLines = parsed.headerLines || [];
  const trustedMtaDomains = options.trustedMtaDomains ?? env.security.trustedMtaDomains ?? [];

  const rawFrom = parsed.from?.text || getHeaderValues(headerLines, 'from')[0] || '';
  const rawReplyTo = parsed.replyTo?.text || getHeaderValues(headerLines, 'reply-to')[0] || '';
  const rawReturnPath = getHeaderValues(headerLines, 'return-path')[0] || '';
  const rawMessageId = parsed.messageId || getHeaderValues(headerLines, 'message-id')[0] || '';
  const rawDateHeader = getHeaderValues(headerLines, 'date')[0] || '';

  const fromAddress = extractEmailAddress(rawFrom);
  const replyToAddress = extractEmailAddress(rawReplyTo);
  const returnPathAddress = extractEmailAddress(rawReturnPath);

  const senderDomain = extractDomain(fromAddress);
  const replyToDomain = extractDomain(replyToAddress);
  const returnPathDomain = extractDomain(returnPathAddress);
  const messageIdDomain = extractMessageIdDomain(rawMessageId);

  const receivedHeaders = getHeaderValues(headerLines, 'received');
  const receivedAnalysis = analyzeReceivedChain(receivedHeaders, { trustedMtaDomains });
  const authentication = evaluateAuthenticationHeaders(headerLines, { trustedMtaDomains });

  const findings = [];

  // 0. Malformed address header checks
  if (rawFrom && !BASIC_EMAIL_REGEX.test(fromAddress)) {
    findings.push({
      id: 'HDR-MALFORMED-FROM',
      title: 'Malformed or unparseable From header address',
      category: 'header-malformed',
      severity: 'medium',
      classification: 'verified-header-fact',
      confidence: 'high',
      source: 'From header',
      evidence: `Raw From: ${rawFrom.slice(0, 160)}`,
      explanation: 'Verified directly from the parsed From header; no valid RFC 5322 email address could be extracted.',
    });
  }

  if (rawReplyTo && !BASIC_EMAIL_REGEX.test(replyToAddress)) {
    findings.push({
      id: 'HDR-MALFORMED-REPLYTO',
      title: 'Malformed or unparseable Reply-To header address',
      category: 'header-malformed',
      severity: 'low',
      classification: 'verified-header-fact',
      confidence: 'high',
      source: 'Reply-To header',
      evidence: `Raw Reply-To: ${rawReplyTo.slice(0, 160)}`,
      explanation: 'Verified directly from the parsed Reply-To header; address syntax appears malformed.',
    });
  }

  // 0b. Untrusted / potentially forged Authentication-Results headers
  if (authentication.untrustedAuthHeadersCount > 0) {
    findings.push({
      id: 'HDR-UNTRUSTED-AUTH-RESULTS',
      title: 'Untrusted Authentication-Results header ignored',
      category: 'header-trust',
      severity: 'medium',
      classification: 'heuristic-indicator',
      confidence: 'medium',
      source: 'Authentication-Results header',
      evidence: `Untrusted authserv-id(s): ${authentication.untrustedAuthServIds.join(', ')}`,
      explanation:
        'Authentication-Results header did not match configured TRUSTED_MTA_DOMAINS and was excluded from SPF/DKIM/DMARC evaluation to prevent spoofed pass claims.',
    });
  }

  // 1. From vs Reply-To mismatch
  if (fromAddress && replyToAddress && fromAddress !== replyToAddress) {
    const crossDomain = senderDomain && replyToDomain && senderDomain !== replyToDomain;
    findings.push({
      id: 'HDR-REPLYTO-MISMATCH',
      title: crossDomain
        ? 'Cross-domain From and Reply-To mismatch'
        : 'From and Reply-To addresses differ',
      category: 'header-mismatch',
      severity: crossDomain ? 'high' : 'medium',
      classification: 'verified-header-fact',
      confidence: 'high',
      source: 'From / Reply-To headers',
      evidence: `From: ${fromAddress} | Reply-To: ${replyToAddress}`,
      explanation:
        'Verified directly from email headers. Attackers frequently set Reply-To to an external mailbox to intercept victim replies.',
    });
  }

  // 2. From vs Return-Path domain mismatch
  if (senderDomain && returnPathDomain && senderDomain !== returnPathDomain) {
    findings.push({
      id: 'HDR-RETURNPATH-MISMATCH',
      title: 'Sender domain differs from Return-Path domain',
      category: 'header-mismatch',
      severity: 'low',
      classification: 'heuristic-indicator',
      confidence: 'medium',
      source: 'From / Return-Path headers',
      evidence: `From domain: ${senderDomain} | Return-Path domain: ${returnPathDomain}`,
      explanation:
        'Structural observation from headers. Can occur legitimately with third-party mailers (ESP/marketing) or indicate spoofing/relaying.',
    });
  }

  // 3. From vs Message-ID domain mismatch
  if (senderDomain && messageIdDomain && senderDomain !== messageIdDomain) {
    findings.push({
      id: 'HDR-MSGID-MISMATCH',
      title: 'Message-ID domain differs from sender domain',
      category: 'header-mismatch',
      severity: 'low',
      classification: 'heuristic-indicator',
      confidence: 'low',
      source: 'From / Message-ID headers',
      evidence: `From domain: ${senderDomain} | Message-ID domain: ${messageIdDomain}`,
      explanation:
        'Indicator only. Legitimate cloud mail relays often generate Message-IDs using their own domain, though spoofed mail also exhibits this.',
    });
  }

  // 4. Suspicious sender domain heuristics
  if (senderDomain) {
    const tld = senderDomain.split('.').pop();
    const hyphenCount = (senderDomain.match(/-/g) || []).length;
    const labelCount = senderDomain.split('.').length;

    if (senderDomain.includes('xn--')) {
      findings.push({
        id: 'DOM-PUNYCODE',
        title: 'Punycode (IDN) sender domain detected',
        category: 'domain-risk',
        severity: 'high',
        classification: 'verified-header-fact',
        confidence: 'high',
        source: 'From header',
        evidence: `Sender domain: ${senderDomain}`,
        explanation:
          'Verified from From header. Punycode domains can be used for homograph lookalike attacks.',
      });
    }

    if (SUSPICIOUS_TLDS.has(tld)) {
      findings.push({
        id: 'DOM-RISKY-TLD',
        title: `Sender uses high-risk TLD (.${tld})`,
        category: 'domain-risk',
        severity: 'medium',
        classification: 'heuristic-indicator',
        confidence: 'medium',
        source: 'From header (TLD heuristic)',
        evidence: `Sender domain: ${senderDomain}`,
        explanation:
          'Heuristic indicator: this TLD is frequently abused in phishing campaigns, though legitimate sites can also use it.',
      });
    }

    if (hyphenCount >= 3 || labelCount >= 4) {
      findings.push({
        id: 'DOM-COMPLEX-STRUCTURE',
        title: 'Unusually complex sender domain structure',
        category: 'domain-risk',
        severity: 'low',
        classification: 'heuristic-indicator',
        confidence: 'low',
        source: 'From header (domain structure heuristic)',
        evidence: `Sender domain: ${senderDomain} (${hyphenCount} hyphens, ${labelCount} labels)`,
        explanation:
          'Heuristic indicator: attackers often register multi-hyphen or deeply nested domains to mimic corporate infrastructure.',
      });
    }
  }

  // 5. Domain / Brand impersonation indicators
  for (const { brand, regex, officialDomains } of BRAND_PATTERNS) {
    const domainMatchesBrand = senderDomain && regex.test(senderDomain);
    const displayMatchesBrand = rawFrom && regex.test(rawFrom);

    if (domainMatchesBrand && !isOfficialBrandDomain(senderDomain, officialDomains)) {
      findings.push({
        id: `IMP-DOMAIN-${brand.toUpperCase()}`,
        title: `Possible ${brand} domain impersonation`,
        category: 'impersonation',
        severity: 'high',
        classification: 'heuristic-indicator',
        confidence: 'medium',
        source: 'From header (brand lookalike heuristic)',
        evidence: `Sender domain "${senderDomain}" resembles ${brand} but is not an official domain (${officialDomains.join(', ')})`,
        explanation:
          'Heuristic indicator based on brand-name pattern matching against the sender domain.',
      });
    } else if (
      displayMatchesBrand &&
      senderDomain &&
      !isOfficialBrandDomain(senderDomain, officialDomains)
    ) {
      findings.push({
        id: `IMP-DISPLAY-${brand.toUpperCase()}`,
        title: `Possible ${brand} display-name spoofing`,
        category: 'impersonation',
        severity: 'medium',
        classification: 'heuristic-indicator',
        confidence: 'medium',
        source: 'From display name (brand lookalike heuristic)',
        evidence: `From "${rawFrom}" references ${brand} while sending from "${senderDomain}"`,
        explanation:
          'Heuristic indicator: display name references a known brand that does not match the actual sender domain.',
      });
    }
  }

  // 6. Authentication results (only flag FAIL as failure; UNKNOWN/NONE are informational)
  for (const [mech, info] of Object.entries(authentication)) {
    if (!['spf', 'dkim', 'dmarc'].includes(mech)) continue;
    const label = mech.toUpperCase();
    if (info.status === 'FAIL') {
      findings.push({
        id: `AUTH-${label}-FAIL`,
        title: `${label} authentication reported FAIL`,
        category: 'authentication',
        severity: 'high',
        classification: 'reported-mta-claim',
        confidence: info.confidence,
        source: info.sourceHeader,
        evidence: `${label}=${info.rawStatus} (from ${info.sourceHeader})`,
        explanation:
          'Reported by the receiving MTA in email headers. Indicates failed sender authorization, though header trustworthiness depends on the trusted receiving-server boundary.',
      });
    } else if (info.status === 'UNKNOWN') {
      findings.push({
        id: `AUTH-${label}-UNKNOWN`,
        title: `${label} status is UNKNOWN`,
        category: 'authentication',
        severity: 'info',
        classification: 'reported-mta-claim',
        confidence: 'low',
        source: info.sourceHeader,
        evidence: `${label}=${info.rawStatus} (source: ${info.sourceHeader})`,
        explanation: info.trustNote,
      });
    }
  }

  // 7. Unusual Received header patterns
  for (const anomaly of receivedAnalysis.anomalies) {
    findings.push({
      id: `RCV-${anomaly.type.toUpperCase()}`,
      title: 'Unusual Received header pattern',
      category: 'relay-anomaly',
      severity:
        anomaly.type === 'timestamp-inversion' || anomaly.type === 'possible-forged-boundary'
          ? 'medium'
          : 'low',
      classification: 'heuristic-indicator',
      confidence: anomaly.confidence || 'low',
      source: 'Received header chain',
      evidence: anomaly.detail,
      explanation:
        'Observed in Received chain. Could reflect internal forwarding, misconfigured relays, or header manipulation.',
    });
  }

  // 8. Date header vs top Received header timestamp inconsistency
  const emailDateMs = parsed.date instanceof Date
    ? parsed.date.getTime()
    : rawDateHeader
      ? Date.parse(rawDateHeader)
      : NaN;
  const topReceivedMs = receivedAnalysis.hops[0]?.timestamp
    ? Date.parse(receivedAnalysis.hops[0].timestamp)
    : NaN;

  if (!Number.isNaN(emailDateMs) && !Number.isNaN(topReceivedMs)) {
    const diffMs = Math.abs(topReceivedMs - emailDateMs);
    if (diffMs > RECEIVED_DATE_SKEW_THRESHOLD_MS) {
      const diffHours = Math.round(diffMs / (60 * 60 * 1000));
      findings.push({
        id: 'HDR-DATE-RECEIVED-SKEW',
        title: 'Large skew between Date header and latest Received timestamp',
        category: 'relay-anomaly',
        severity: 'medium',
        classification: 'heuristic-indicator',
        confidence: 'medium',
        source: 'Date / Received headers',
        evidence: `Date: ${new Date(emailDateMs).toISOString()} | Top Received: ${new Date(topReceivedMs).toISOString()} (Δ ≈ ${diffHours}h)`,
        explanation:
          'Reported Date headers are set by the sender and can be backdated or forward-dated. Large discrepancies may indicate delayed delivery or timestamp manipulation.',
      });
    }
  }

  const highestSeverity = findings.reduce((max, f) => {
    return (SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[max] || 0)
      ? f.severity
      : max;
  }, 'info');

  return {
    extracted: {
      fromAddress: fromAddress || null,
      replyToAddress: replyToAddress || null,
      returnPath: returnPathAddress || null,
      senderDomain: senderDomain || null,
      messageIdDomain: messageIdDomain || null,
      receivedChain: receivedAnalysis.hops,
      routeConfidence: receivedAnalysis.routeConfidence,
      routeDisclaimer: receivedAnalysis.routeDisclaimer,
      boundaryConfigured: receivedAnalysis.boundaryConfigured,
    },
    authentication,
    findings,
    summary: {
      totalFindings: findings.length,
      highestSeverity: findings.length > 0 ? highestSeverity : 'none',
      verifiedFactsCount: findings.filter(
        (f) => f.classification === 'verified-header-fact'
      ).length,
      mtaClaimsCount: findings.filter(
        (f) => f.classification === 'reported-mta-claim'
      ).length,
      indicatorsCount: findings.filter(
        (f) => f.classification === 'heuristic-indicator'
      ).length,
      boundaryConfigured: receivedAnalysis.boundaryConfigured,
      epistemicNote:
        'Header structure observations (From/Reply-To/Return-Path/domains) are verified directly from the parsed RFC 5322 message. SPF/DKIM/DMARC results are MTA-reported header claims unless bound to a configured TRUSTED_MTA_DOMAINS server; offline inspection cannot cryptographically verify DKIM. Missing results are marked NONE or UNKNOWN rather than FAIL. Reconstructed relay routes are probable, not definitive.',
    },
  };
}
