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

function getHeaderValues(headerLines = [], keyName) {
  const target = keyName.toLowerCase();
  return (headerLines || [])
    .filter((h) => h.key?.toLowerCase() === target)
    .map((h) => h.line.replace(new RegExp(`^${keyName}:\\s*`, 'i'), '').trim());
}

function normalizeAuthStatus(rawStatus) {
  if (!rawStatus) return 'UNKNOWN';
  const s = rawStatus.toLowerCase();
  if (s === 'pass') return 'PASS';
  if (s === 'fail' || s === 'softfail' || s === 'permerror') return 'FAIL';
  if (s === 'none') return 'NONE';
  return 'UNKNOWN';
}

export function evaluateAuthenticationHeaders(headerLines = []) {
  const authResultsHeaders = getHeaderValues(headerLines, 'authentication-results');
  const receivedSpfHeaders = getHeaderValues(headerLines, 'received-spf');
  const dkimSignatureHeaders = getHeaderValues(headerLines, 'dkim-signature');

  const combinedAuthText = authResultsHeaders.join(' ; ');

  const extractMechanism = (mech) => {
    const regex = new RegExp(`\\b${mech}\\s*=\\s*([a-zA-Z]+)`, 'i');
    const match = combinedAuthText.match(regex);
    return match ? match[1].toLowerCase() : null;
  };

  // SPF
  let spfRaw = extractMechanism('spf');
  let spfSource = spfRaw ? 'Authentication-Results' : null;
  if (!spfRaw && receivedSpfHeaders.length > 0) {
    const spfMatch = receivedSpfHeaders[0].match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
    if (spfMatch) {
      spfRaw = spfMatch[1].toLowerCase();
      spfSource = 'Received-SPF';
    }
  }
  const spfStatus = normalizeAuthStatus(spfRaw);

  // DKIM
  const dkimRaw = extractMechanism('dkim');
  const dkimStatus = dkimRaw
    ? normalizeAuthStatus(dkimRaw)
    : dkimSignatureHeaders.length > 0
      ? 'UNKNOWN'
      : 'NONE';

  // DMARC
  const dmarcRaw = extractMechanism('dmarc');
  const dmarcStatus = normalizeAuthStatus(dmarcRaw);

  const trustNote =
    'Reported in email headers by a receiving MTA. Header claims are not cryptographically verified without trusted MX boundary confirmation and live DNS lookups.';

  return {
    spf: {
      status: spfStatus,
      rawStatus: spfRaw || 'absent',
      sourceHeader: spfSource || 'none',
      verified: false,
      trustNote,
    },
    dkim: {
      status: dkimStatus,
      rawStatus: dkimRaw || (dkimSignatureHeaders.length > 0 ? 'signature-present-unverified' : 'absent'),
      signaturePresent: dkimSignatureHeaders.length > 0,
      sourceHeader: dkimRaw ? 'Authentication-Results' : dkimSignatureHeaders.length > 0 ? 'DKIM-Signature' : 'none',
      verified: false,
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
      trustNote,
    },
  };
}

function isPrivateOrLoopbackIp(ip) {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('127.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip === '::1'
  );
}

export function analyzeReceivedChain(receivedHeaders = []) {
  const hops = receivedHeaders.map((raw, index) => {
    const fromMatch = raw.match(/\bfrom\s+([^\s(]+)/i);
    const byMatch = raw.match(/\bby\s+([^\s(;]+)/i);
    const ipMatch = raw.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/);
    const datePart = raw.includes(';') ? raw.split(';').slice(1).join(';').trim() : '';
    const parsedTime = datePart ? Date.parse(datePart) : NaN;

    const ip = ipMatch ? ipMatch[1] : null;
    const fromHost = fromMatch ? fromMatch[1].toLowerCase() : null;
    const byHost = byMatch ? byMatch[1].toLowerCase() : null;

    return {
      hop: index + 1,
      fromHost,
      byHost,
      ip,
      timestamp: Number.isNaN(parsedTime) ? null : new Date(parsedTime).toISOString(),
      raw,
    };
  });

  const anomalies = [];

  if (hops.length === 0) {
    anomalies.push({
      type: 'missing-received-headers',
      detail: 'No Received headers were found; transmission path cannot be traced.',
    });
  }

  for (const hop of hops) {
    if (hop.fromHost && (hop.fromHost === 'localhost' || hop.fromHost === 'unknown')) {
      anomalies.push({
        type: 'suspicious-helo',
        detail: `Hop #${hop.hop} claims HELO/EHLO identity "${hop.fromHost}".`,
      });
    }
    if (hop.ip && isPrivateOrLoopbackIp(hop.ip) && hop.hop === hops.length && hops.length > 1) {
      anomalies.push({
        type: 'private-origin-ip',
        detail: `Earliest hop (#${hop.hop}) lists private/loopback IP ${hop.ip}.`,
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
      });
    }
  }

  return { hops, anomalies };
}

function isOfficialBrandDomain(domain, officialDomains) {
  return officialDomains.some(
    (official) => domain === official || domain.endsWith(`.${official}`)
  );
}

export function analyzeEmailHeaders(parsed = {}) {
  const headerLines = parsed.headerLines || [];

  const rawFrom = parsed.from?.text || getHeaderValues(headerLines, 'from')[0] || '';
  const rawReplyTo = parsed.replyTo?.text || getHeaderValues(headerLines, 'reply-to')[0] || '';
  const rawReturnPath = getHeaderValues(headerLines, 'return-path')[0] || '';
  const rawMessageId = parsed.messageId || getHeaderValues(headerLines, 'message-id')[0] || '';

  const fromAddress = extractEmailAddress(rawFrom);
  const replyToAddress = extractEmailAddress(rawReplyTo);
  const returnPathAddress = extractEmailAddress(rawReturnPath);

  const senderDomain = extractDomain(fromAddress);
  const replyToDomain = extractDomain(replyToAddress);
  const returnPathDomain = extractDomain(returnPathAddress);
  const messageIdDomain = extractMessageIdDomain(rawMessageId);

  const receivedHeaders = getHeaderValues(headerLines, 'received');
  const receivedAnalysis = analyzeReceivedChain(receivedHeaders);
  const authentication = evaluateAuthenticationHeaders(headerLines);

  const findings = [];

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
        evidence: `From "${rawFrom}" references ${brand} while sending from "${senderDomain}"`,
        explanation:
          'Heuristic indicator: display name references a known brand that does not match the actual sender domain.',
      });
    }
  }

  // 6. Authentication results (only flag FAIL as failure; UNKNOWN/NONE are informational)
  for (const [mech, info] of Object.entries(authentication)) {
    const label = mech.toUpperCase();
    if (info.status === 'FAIL') {
      findings.push({
        id: `AUTH-${label}-FAIL`,
        title: `${label} authentication reported FAIL`,
        category: 'authentication',
        severity: 'high',
        classification: 'reported-mta-claim',
        evidence: `${label}=${info.rawStatus} (from ${info.sourceHeader})`,
        explanation:
          'Reported by the receiving MTA in email headers. Indicates failed sender authorization, though header trustworthiness depends on the receiving mail server.',
      });
    } else if (info.status === 'UNKNOWN') {
      findings.push({
        id: `AUTH-${label}-UNKNOWN`,
        title: `${label} status is UNKNOWN`,
        category: 'authentication',
        severity: 'info',
        classification: 'reported-mta-claim',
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
      severity: anomaly.type === 'timestamp-inversion' ? 'medium' : 'low',
      classification: 'heuristic-indicator',
      evidence: anomaly.detail,
      explanation:
        'Observed in Received chain. Could reflect internal forwarding, misconfigured relays, or header manipulation.',
    });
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
      epistemicNote:
        'Header structure observations (From/Reply-To/Return-Path/domains) are verified directly from the parsed RFC 5322 message. SPF/DKIM/DMARC results are MTA-reported header claims unless independently verified via DNS/cryptographic checks; missing results are marked NONE or UNKNOWN rather than FAIL.',
    },
  };
}
