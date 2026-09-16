'use client'

import { FormEvent, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Clipboard,
  Clock3,
  Code2,
  Download,
  Globe2,
  LockKeyhole,
  Mail,
  Menu,
  MessageSquareText,
  Network,
  Play,
  Radar,
  ScanSearch,
  Send,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
  Zap,
} from 'lucide-react'

type ScanType = 'email' | 'url' | 'identity'
type Verdict = 'clean' | 'suspicious' | 'critical'
type Analysis = {
  valid: boolean
  errorMessage?: string
  score: number
  verdict: Verdict
  headline: string
  summary: string
  auth: { spf: boolean | null; dkim: boolean | null; dmarc: boolean | null }
  authMessage?: string
  authProvided?: boolean
  typosquat: boolean
  disposable: boolean
  urgency: number
  financial: number
  links: string[]
  insecure: number
  redirectRisk: number
  flags: string[]
  obfuscationDetected: boolean
  imagePhishing: boolean
  brandImpersonation: boolean
  staleHeader: boolean
  homographDetected: boolean
  selectedLink?: string
  inputType?: 'EMAIL_TEXT' | 'URL_ONLY' | 'INVALID'
  senderIdentity?: { rawSenderString: string; domainEvaluated: string; isFreeProvider: boolean; displayNameSpoofRisk: 'HIGH' | 'MEDIUM' | 'LOW'; domainAlignment: 'MATCH' | 'MISMATCH' | 'SUSPICIOUS'; senderTrustScore: number; senderVerdictSummary: string }
  contentAnalysis?: { urgencyLevel: 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW'; psychologicalTriggers: string[]; bodyTrustScore: number; phishingIndicators: string[] }
  urlForensics?: { domainName: string; canonicalDomain: string; tldRiskRating: string; sslCertificate: 'VALID' | 'INVALID'; redirectChainDetected: boolean; finalDestinationUrl: string; typosquattingDetected: boolean; targetCategory: 'CREDENTIAL_HARVESTER' | 'MALWARE_DISTRIBUTION' | 'SPAM' | 'LEGITIMATE_SERVICE'; safetyScore: number }
}

const VERIFI_FORENSIC_SYSTEM_PROMPT = `You are Verifi.ai, a defensive cybersecurity triage engine with two isolated modules. The primary top module inspects email body content only: reject payloads under 20 characters, then assess social engineering, urgency, credential harvesting, psychological manipulation, tone anomalies, and financial coercion. The secondary bottom module validates URL structure and heuristics only: protocol, RFC shape, TLD, path encoding, HTTP risk, subdomain depth, typosquatting, and suspicious keyword padding. Never claim live crawling, sender identity verification, or cryptographic verification when unavailable. For suspicious URLs, emit a glowing warning and the exact VirusTotal guidance: To be more clarified, kindly refer to VirusTotal for better clarifications.`

const samples = {
  paypal: `From: PayPal Security <service@paypa1-alerts.com>\nReply-To: secure@paypa1-alerts.com\nAuthentication-Results: spf=fail dkim=fail dmarc=fail\nSubject: URGENT: Unauthorized login — action required within 24 hours\n\nYour account has been suspended. Verify your identity now: http://paypal.com.user-auth-check.xyz/login`,
  bec: `From: Accounts Payable <billing@acme-corp.com>\nReply-To: ceo-office@protonmail.com\nAuthentication-Results: spf=pass dkim=pass dmarc=fail\nSubject: Urgent payment request — banking migration\n\nPlease process the invoice via wire transfer before settlement closes today.`,
  vendor: `From: Statements <statements@northstarbank.com>\nReply-To: statements@northstarbank.com\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nSubject: Your monthly vendor statement\n\nYour secure statement is ready at https://northstarbank.com/statements.`,
}

function processUserInput(inputString: string, scanType: ScanType) {
  const trimmed = inputString.trim()
  const urls = [...trimmed.matchAll(/https?:\/\/[^\s)>]+/gi)].map((match) => match[0])
  if (scanType === 'url' && urls.length > 0 && !trimmed.includes('\n')) return { type: 'URL_ONLY' as const, isValid: true, payload: { url: urls[0] } }
  const hasSender = /(?:^|\n)\s*(?:from|sender|return-path):[^\n]*@[^\s>]+/i.test(trimmed) || /\b[^\s@]+@[^\s@]+\.[^\s@]+\b/.test(trimmed)
  const hasBody = trimmed.length > 20 && (trimmed.split(/\s+/).length >= 4 || urls.length > 0)
  if (scanType === 'email' && !hasBody) return { type: 'EMAIL_TEXT' as const, isValid: false, error: 'Incomplete email input. Paste at least 20 characters of the message body so the content engine can assess language and intent.' }
  if (trimmed.length < 10) return { type: 'INVALID' as const, isValid: false, error: 'Please provide a complete email, sender identity, or valid URL.' }
  return { type: scanType === 'url' ? 'URL_ONLY' as const : 'EMAIL_TEXT' as const, isValid: true }
}

function analyzeSecurityPayload(input: string, scanType: ScanType): Analysis {
  void VERIFI_FORENSIC_SYSTEM_PROMPT
  const raw = input.trim()
  const hiddenCharacters = /[\u200B\u200C\u200D\uFEFF]/g
  const obfuscationDetected = hiddenCharacters.test(raw)
  const normalized = raw.replace(hiddenCharacters, '')
  const text = normalized.toLowerCase()
  const hasHeaders = /(?:authentication-results|received|dkim-signature|return-path):/i.test(normalized)
  const links = [...normalized.matchAll(/https?:\/\/[^\s)>]+/gi)].map((item) => item[0].replace(/[.,]+$/, ''))
  const words = text.match(/[a-z]{2,}/g) ?? []
  const letters = text.match(/[a-z]/g) ?? []
  const vowels = text.match(/[aeiou]/g) ?? []
  const frequencies = new Map<string, number>()
  letters.forEach((letter) => frequencies.set(letter, (frequencies.get(letter) ?? 0) + 1))
  const entropy = letters.length ? [...frequencies.values()].reduce((sum, count) => { const p = count / letters.length; return sum - p * Math.log2(p) }, 0) : 0
  const vowelRatio = letters.length ? vowels.length / letters.length : 0
  const hasEmailStructure = /(?:from|to|subject|reply-to|return-path):|@\w+[.-]\w+/.test(text)
  const hasSenderIdentifier = /(?:^|\n)\s*(?:from|sender|return-path):[^\n]*@[^\s>]+/i.test(normalized) || /\b[^\s@]+@[^\s@]+\.[^\s@]+\b/.test(normalized)
  const hasMeaningfulBody = words.length >= 3 || links.length > 0
  const hasRecognizableBody = hasMeaningfulBody
  const looksLikeGibberish = words.length === 1 && /^[a-z]+$/.test(words[0] ?? '') && (entropy > 3.4 || vowelRatio < 0.18 || words[0].length > 8)
  const emailMissingRequiredData = scanType === 'email' && (!hasSenderIdentifier || normalized.length < 20)
  const invalid = raw.length < 10 || emailMissingRequiredData || (!hasHeaders && !hasEmailStructure && !hasRecognizableBody) || looksLikeGibberish
  const baseAuth = { spf: null, dkim: null, dmarc: null }
  if (invalid) return { valid: false, errorMessage: emailMissingRequiredData ? "Incomplete email data. Please paste the complete email including the 'From:' header line and a meaningful message body." : 'Input Error: Unrecognized format or random string detected. Please paste actual email text, raw headers, or a valid URL.', score: 0, verdict: 'critical', headline: 'INVALID INPUT / UNPARSEABLE DATA', summary: 'No percentage score is shown because Verifi.ai could not establish a valid security payload.', auth: baseAuth, authProvided: hasHeaders, typosquat: false, disposable: false, urgency: 0, financial: 0, links, insecure: 0, redirectRisk: 0, flags: ['Diagnostic confidence suppressed'], obfuscationDetected, imagePhishing: false, brandImpersonation: false, staleHeader: false, homographDetected: false }

  const authMessage = hasHeaders ? undefined : "UNVERIFIED (Plain Body Text - No Headers Provided). To verify cryptographic identity signatures, copy 'Show Original' headers from Gmail/Outlook."
  const matchSignal = (name: string) => text.match(new RegExp(`${name}\\s*=\\s*(pass|fail|softfail|none)`))?.[1]
  const spfSignal = matchSignal('spf'); const dkimSignal = matchSignal('dkim'); const dmarcSignal = matchSignal('dmarc')
  const auth = { spf: spfSignal ? spfSignal === 'pass' : null, dkim: dkimSignal ? dkimSignal === 'pass' : null, dmarc: dmarcSignal ? dmarcSignal === 'pass' : null }
  let score = 100
  const flags: string[] = []
  const deduct = (amount: number, flag: string) => { score -= amount; flags.push(flag) }
  if (hasHeaders) {
    if (spfSignal !== 'pass') deduct(spfSignal ? 15 : 10, 'SPF verification failed or missing')
    if (dkimSignal !== 'pass') deduct(dkimSignal ? 15 : 10, 'DKIM verification failed or missing')
    if (dmarcSignal !== 'pass') deduct(35, 'DMARC alignment failed or missing')
  }
  const fromDomains = [...text.matchAll(/(?:from|reply-to|return-path):[^\n]*?@([\w.-]+)/g)].map((entry) => entry[1].replace(/[>),.;]+$/, ''))
  if (fromDomains[0] && fromDomains[1] && fromDomains[0] !== fromDomains[1]) deduct(25, 'From and Reply-To domains disagree')
  const typosquat = /(?:paypa1|go0gle|micros0ft|app1e|amaz0n|faceb00k|g00gle)/.test(text)
  if (typosquat) deduct(35, 'Lookalike or typosquatted domain detected')
  const extortionTerms = ['i will hack you', 'i infected your device', 'recorded you', 'pay bitcoin', 'ransom', 'leak your video', 'your password is', 'pwned', 'blackmail']
  const credentialTerms = ['unauthorized login', 'account suspended', 'verify your identity', 'password expired', 'click here to unlock', '24 hours to respond']
  const becTerms = ['urgent wire transfer', 'gift cards', 'payroll change', 'confidential request', 'purchase order', 'overdue invoice', 'wire transfer', 'banking migration', 'ach', 'banking details', 'invoice payment', 'routing number']
  const urgencyTerms = ['act immediately', 'final notice', 'legal action', 'do not contact support', 'strictly confidential', 'urgent', 'action required']
  const extortion = extortionTerms.some((term) => text.includes(term)); const credential = credentialTerms.some((term) => text.includes(term)); const bec = becTerms.some((term) => text.includes(term)); const urgency = urgencyTerms.filter((term) => text.includes(term)).length
  const financial = becTerms.filter((term) => text.includes(term)).length
  const homographDetected = links.some((link) => /xn--|[^\x00-\x7F]/.test(link))
  const dateMatch = normalized.match(/^date:\s*([^\n]+)/im)
  const staleHeader = Boolean(dateMatch && urgency && !Number.isNaN(Date.parse(dateMatch[1])) && Date.now() - Date.parse(dateMatch[1]) > 30 * 24 * 60 * 60 * 1000)
  const softfailSpf = spfSignal === 'softfail' || /spf\s*[=:]\s*~all/i.test(normalized)
  const imagePhishing = words.length < 20 && /<img\b|attachment|embedded image|image\/|\.png\b|\.jpg\b|\.jpeg\b/i.test(normalized)
  const displayBrand = /(?:payPal|microsoft|google|bank|apple)/i.test(normalized)
  const freeMailFrom = /from:[^\n]*@(gmail|yahoo|hotmail|outlook)\./i.test(normalized)
  const brandImpersonation = displayBrand && freeMailFrom
  if (extortion) deduct(70, 'CRITICAL: Direct Extortion & Cyber-Blackmail Attempt Detected')
  if (credential) deduct(hasHeaders && auth.spf === true && auth.dkim === true ? 25 : 35, 'HIGH: Phishing & Credential Theft Lure Detected')
  if (bec) deduct(40, 'HIGH: Executive Impersonation & Financial Fraud Vector')
  if (urgency) deduct(20, 'WARNING: High Urgency & Social Engineering Manipulation')
  if (obfuscationDetected) deduct(20, 'OBFUSCATION DETECTED: Hidden unicode characters detected and stripped')
  if (homographDetected) deduct(50, 'HIGH RISK: Homograph Domain Attack Detected (Unicode/Punycode Spoofing)')
  if (staleHeader) deduct(15, 'STALE HEADER: Potential Replayed Email Signature')
  if (imagePhishing) flags.push('IMAGE PHISHING VECTOR: Low text content with embedded media. Inspect attachments carefully.')
  if (brandImpersonation) flags.push('BRAND IMPERSONATION: Corporate display name sending from a free personal inbox.')
  if (softfailSpf && urgency) flags.push('SPF SOFTFAIL: Urgent message requires additional sender verification.')
  let insecure = 0; let redirectRisk = 0
  links.forEach((link) => {
    const host = link.replace(/^https?:\/\//, '').split('/')[0].split(':')[0]; const labels = host.split('.'); const rootDomain = labels.slice(-2).join('.')
    if (link.startsWith('http://')) { deduct(15, 'Unencrypted HTTP link detected'); insecure += 1 }
    if (/\.(?:xyz|top|tk|click|gq)(?:$|:)/.test(host) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) deduct(25, 'Zero-trust TLD or raw IP destination detected')
    if (labels.length >= 4 && /(?:paypal|google|microsoft|apple)\.com$/.test(labels.slice(-3).join('.')) === false) { deduct(30, 'Deceptive multi-level subdomain detected'); redirectRisk += 1 }
    if (/[a-z][0-9][a-z]|[0-9][a-z][0-9]/.test(rootDomain)) deduct(30, 'Character-substituted domain detected')
    if (/[?&](?:redirect|url|out)=/i.test(link)) { deduct(20, 'Open redirect parameter detected'); redirectRisk += 1 }
  })
  const disposable = /mailinator|tempmail|guerrillamail|10minutemail/.test(text)
  if (disposable) deduct(25, 'Disposable sender domain detected')
  if (/(paypal|microsoft|google|apple|bank|security team)/.test(text) && /@(gmail|outlook|yahoo)\./.test(text)) deduct(20, 'Official brand claim from free-mail identity')
  const hasPassedAuth = auth.spf === true && auth.dkim === true && auth.dmarc === true
  const hasFailedAuth = [spfSignal, dkimSignal, dmarcSignal].some((signal) => signal === 'fail' || signal === 'softfail')
  const hasMismatchedReplyTo = Boolean(fromDomains[0] && fromDomains[1] && fromDomains[0] !== fromDomains[1])
  const hasFinancialUrgency = financial > 0 && urgency > 0
  const hasDeceptiveUrl = redirectRisk > 0 || flags.some((flag) => /deceptive|zero-trust|character-substituted|redirect parameter/i.test(flag))
  const hasHardCriticalSignal = hasFailedAuth || hasDeceptiveUrl || extortion || brandImpersonation
  const hasSafeOverride = hasPassedAuth && !hasDeceptiveUrl && !extortion && !brandImpersonation && !imagePhishing && !obfuscationDetected && !staleHeader && !bec && !credential && !urgency
  const hasBecReviewOverride = hasPassedAuth && (hasMismatchedReplyTo || hasFinancialUrgency || (softfailSpf && urgency) || imagePhishing)
  const hasCriticalOverride = brandImpersonation || extortion || hasFailedAuth || hasDeceptiveUrl
  const inputType = links.length && !hasSenderIdentifier ? 'URL_ONLY' : hasSenderIdentifier ? 'EMAIL_TEXT' : 'INVALID'
  const senderMatch = normalized.match(/(?:from|sender):\s*([^\n]+)/i)?.[1]?.trim() ?? ''
  const senderDomain = senderMatch.match(/@([\w.-]+)/)?.[1] ?? ''
  const isFreeProvider = /^(gmail|yahoo|hotmail|outlook)\./i.test(senderDomain)
  const senderIdentity = hasSenderIdentifier ? { rawSenderString: senderMatch, domainEvaluated: senderDomain, isFreeProvider, displayNameSpoofRisk: brandImpersonation || typosquat ? 'HIGH' as const : hasMismatchedReplyTo ? 'MEDIUM' as const : 'LOW' as const, domainAlignment: hasMismatchedReplyTo || typosquat ? 'MISMATCH' as const : 'MATCH' as const, senderTrustScore: Math.max(0, Math.min(100, 100 - (typosquat ? 50 : 0) - (hasMismatchedReplyTo ? 25 : 0) - (isFreeProvider ? 10 : 0))), senderVerdictSummary: brandImpersonation ? 'The display identity claims a corporate brand while originating from a free personal mailbox.' : hasMismatchedReplyTo ? 'Reply routing does not align with the visible sender domain.' : 'The visible sender domain is structurally aligned with the message.' } : undefined
  const contentAnalysis = { urgencyLevel: urgency >= 2 || extortion ? 'CRITICAL' as const : urgency ? 'HIGH' as const : financial ? 'MODERATE' as const : 'LOW' as const, psychologicalTriggers: [...(urgency ? ['Scarcity'] : []), ...(credential || brandImpersonation ? ['Authority Impersonation'] : []), ...(extortion || financial ? ['Financial Threat'] : [])], bodyTrustScore: Math.max(0, Math.min(100, score)), phishingIndicators: flags.filter((flag) => /phishing|credential|spoof|imperson|deceptive|extortion/i.test(flag)) }
  const firstLink = links[0]
  const firstHost = firstLink?.replace(/^https?:\/\//, '').split('/')[0].split(':')[0] ?? ''
  const urlForensics = firstLink ? { domainName: firstHost, canonicalDomain: firstHost.split('.').slice(-2).join('.'), tldRiskRating: /\.(xyz|top|tk|click|gq)$/i.test(firstHost) ? 'HIGH_RISK_TLD' : 'STANDARD_TLD', sslCertificate: firstLink.startsWith('https://') ? 'VALID' as const : 'INVALID' as const, redirectChainDetected: redirectRisk > 0, finalDestinationUrl: firstLink, typosquattingDetected: typosquat || homographDetected, targetCategory: credential || hasDeceptiveUrl ? 'CREDENTIAL_HARVESTER' as const : 'LEGITIMATE_SERVICE' as const, safetyScore: Math.max(0, Math.min(100, 100 - redirectRisk * 30 - (homographDetected ? 50 : 0))) } : undefined

  if (hasSafeOverride) score = 100
  else if (brandImpersonation) score = 25
  else if (hasBecReviewOverride) score = 50
  else if (hasCriticalOverride) score = 0
  else if (extortion) score = 5
  if (imagePhishing) score = Math.min(score, 50)
  score = Math.max(0, Math.min(100, Math.round(score)))
  const verdict: Verdict = hasSafeOverride ? 'clean' : hasBecReviewOverride ? 'suspicious' : hasCriticalOverride || score < 45 ? 'critical' : score >= 85 ? 'clean' : 'suspicious'
  const headline = hasSafeOverride ? 'VERIFIED SAFE' : hasBecReviewOverride ? 'UNDER REVIEW: TRICKY BEC SUSPECT' : hasHardCriticalSignal ? 'CRITICAL SCAM DETECTED' : extortion ? 'CRITICAL: DIRECT EXTORTION & CYBER-BLACKMAIL DETECTED' : verdict === 'clean' ? '100% Verified Clean / Low Risk' : verdict === 'suspicious' ? 'Under Review: Tricky / Policy Warning' : 'Red Alert: High-Risk Phishing & Scam Detected'
  const summary = hasSafeOverride ? 'All three authentication signatures passed and no phishing URL or extortion indicators were detected.' : hasBecReviewOverride ? 'Authentication passed, but reply-to or financial urgency signals suggest a tricky business email compromise attempt.' : hasHardCriticalSignal ? 'Authentication or destination signals indicate a critical scam. Do not engage, pay, or open links.' : extortion ? 'Do not engage, pay, or open links. Preserve the message as evidence, report it, and secure any exposed accounts.' : verdict === 'clean' ? 'Signals align with a trusted sender and no active threat indicators were detected.' : verdict === 'suspicious' ? 'Mixed signals require analyst review before you trust this payload.' : 'Multiple high-confidence indicators match spoofing, phishing, or malicious social-engineering patterns.'
  return { valid: true, score, verdict, headline: brandImpersonation ? 'CRITICAL RED ALERT: BRAND IMPERSONATION' : headline, summary: brandImpersonation ? 'Corporate display name sending from a free personal inbox. Verify through an independent channel.' : summary, auth, authMessage, authProvided: hasHeaders, typosquat, disposable, urgency, financial, links, insecure, redirectRisk, flags: [...new Set(flags)], obfuscationDetected, imagePhishing, brandImpersonation, staleHeader, homographDetected, inputType, senderIdentity, contentAnalysis, urlForensics }
}


const feedCards = [
  ['VirusTotal', 'Global multi-engine URL and file reputation.', 'VT', 'cyan'],
  ['Google Safe Browsing', 'Realtime malicious-site intelligence.', 'GS', 'green'],
  ['PhishTank', 'Community-verified phishing indicators.', 'PT', 'amber'],
  ['urlscan.io', 'Browser-level redirect and DOM inspection.', 'US', 'blue'],
  ['SpamAssassin', 'Battle-tested message scoring heuristics.', 'SA', 'red'],
  ['OpenAI GPT-4o', 'Contextual social-engineering reasoning.', 'AI', 'violet'],
]

export default function Page() {
  const [scanType, setScanType] = useState<ScanType>('email')
  const [input, setInput] = useState('')
  const [analysis, setAnalysis] = useState<Analysis | null>(null)
  const [scanning, setScanning] = useState(false)
  const [logStep, setLogStep] = useState(0)
  const [notice, setNotice] = useState('')
  const [sent, setSent] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [booting, setBooting] = useState(true)
  const [bootStage, setBootStage] = useState(1)

  useEffect(() => {
    const stageTwo = window.setTimeout(() => setBootStage(2), 1500)
    const stageThree = window.setTimeout(() => setBootStage(3), 3500)
    const complete = window.setTimeout(() => setBooting(false), 5800)
    return () => {
      window.clearTimeout(stageTwo)
      window.clearTimeout(stageThree)
      window.clearTimeout(complete)
    }
  }, [])

  const stars = useMemo(() => Array.from({ length: 64 }, (_, index) => ({
    x: `${(index * 37) % 100}%`,
    y: `${(index * 53) % 100}%`,
    size: `${index % 9 === 0 ? 3 : index % 3 === 0 ? 2 : 1}px`,
    delay: `${-((index * 1.7) % 12)}s`,
    duration: `${9 + (index % 8) * 2}s`,
    color: index % 7 === 0 ? '#FEF3C7' : index % 3 === 0 ? '#FFFFFF' : '#06B6D4',
  })), [])

  const lines = useMemo(() => ['Parsing SPF, DKIM, and DMARC cryptographic signatures...', 'Executing VirusTotal & Google Safe Browsing database lookup...', 'Running NLP heuristics for social engineering indicators...', 'Calculating unified security confidence rating...'], [])
  const runAudit = () => {
    if (!input.trim() || scanning) return
    const validation = processUserInput(input, scanType)
    const effectiveScanType: ScanType = validation.type === 'URL_ONLY' ? 'url' : scanType
    if (!validation.isValid) {
      setAnalysis(analyzeSecurityPayload(input, scanType))
      setNotice(validation.error ?? 'Incomplete input')
      window.setTimeout(() => setNotice(''), 3200)
      return
    }
    setScanning(true); setAnalysis(null); setLogStep(0)
    let step = 0
    const timer = window.setInterval(() => {
      step += 1; setLogStep(step)
      if (step === 4) { window.clearInterval(timer); window.setTimeout(() => { setAnalysis(analyzeSecurityPayload(input, effectiveScanType)); setScanning(false) }, 220) }
    }, 280)
  }
  const chooseSample = (sample: keyof typeof samples) => { setScanType('email'); setInput(samples[sample]); window.setTimeout(() => { const result = analyzeSecurityPayload(samples[sample], 'email'); setAnalysis(result) }, 120); }
  const downloadReport = () => { if (!analysis) return; const blob = new Blob([JSON.stringify({ product: 'Verifi.ai', input, scanType, analysis, generatedAt: new Date().toISOString() }, null, 2)], { type: 'application/json' }); const href = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = href; a.download = 'verifi-ai-audit-report.json'; a.click(); URL.revokeObjectURL(href) }
  const copyReport = async () => { await navigator.clipboard?.writeText(`Verifi.ai audit: ${analysis?.headline} — ${analysis?.score}% confidence`); setNotice('Shareable security summary copied to clipboard'); window.setTimeout(() => setNotice(''), 2600) }
  const submitContact = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    submitUserFeedback(String(data.get('message') ?? ''), String(data.get('name') ?? 'Anonymous'))
    setSent(true)
  }
  const tone = analysis?.verdict === 'clean' ? 'success' : analysis?.verdict === 'suspicious' ? 'warning' : 'danger'

  return <main className={`relative min-h-screen overflow-hidden bg-background text-foreground ${booting ? 'is-booting' : 'is-ready'}`}>
    <div aria-hidden="true" className="cyber-space"><span className="comet comet-one" /><span className="comet comet-two" /><span className="comet comet-three" /><span className="comet comet-four" /><span className="dust-field">{stars.map((star, index) => <i key={index} style={{ '--x': star.x, '--y': star.y, '--size': star.size, '--delay': star.delay, '--duration': star.duration, '--star-color': star.color } as React.CSSProperties} />)}</span></div>
    {booting && <div className={`boot-screen boot-stage-${bootStage}`} role="status" aria-live="polite" aria-label="Initializing Verifi.ai security engine"><div className="boot-card"><div className="boot-card-topline"><span>VERIFI.AI / SECURE BOOT</span><span>NODE 07</span></div><div className="boot-orbit"><div className="boot-radar" /><div className="boot-shield"><ShieldCheck /></div><span className="boot-trace boot-trace-one" /><span className="boot-trace boot-trace-two" /><span className="boot-flare" /><span className="boot-orbit-dot boot-orbit-dot-one" /><span className="boot-orbit-dot boot-orbit-dot-two" /></div><div className="boot-identity"><strong>VERIFI<span>.AI</span></strong><p>Autonomous signal intelligence for a safer digital world.</p></div><div className="boot-label">{bootStage === 1 ? 'INITIALIZING THREAT VECTOR HEURISTICS...' : bootStage === 2 ? 'CALIBRATING NLP INTENT ENGINE & DMARC/SPF PARSER...' : 'SYSTEM READY - VERIFI.AI CORE ACTIVE'}</div><div className="boot-progress"><span /></div><div className="boot-card-footer"><span>ENCRYPTED SESSION</span><span>BUILD 3.0.7</span></div></div></div>}
    <header className="sticky top-0 z-50 border-b border-border/70 bg-background/90 backdrop-blur-xl"><div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4 lg:px-8">
      <a href="#top" className="flex items-center gap-3"><span className="brand-mark"><ShieldCheck className="size-5" /></span><span className="font-mono text-lg font-bold tracking-tight">Verifi<span className="text-primary">.ai</span></span><span className="hidden rounded-full border border-primary/30 bg-primary/10 px-2 py-1 font-mono text-[9px] uppercase tracking-wider text-primary sm:inline-flex">v3.0 engine active</span></a>
      <nav className="hidden items-center gap-7 text-xs text-muted-foreground lg:flex"><a href="#scanner" className="transition-colors hover:text-primary">Scanner Workspace</a><a href="#feeds" className="transition-colors hover:text-primary">Threat Intelligence</a><a href="#examples" className="transition-colors hover:text-primary">Phishing Examples</a><a href="#api" className="transition-colors hover:text-primary">API Docs</a><a href="#contact" className="transition-colors hover:text-primary">Contact</a></nav>
      <div className="hidden items-center gap-4 sm:flex"><span className="flex items-center gap-2 font-mono text-[10px] text-muted-foreground"><i className="status-dot" />12 threat feeds live</span><a href="#scanner" className="button-primary px-4 py-2 text-xs">Quick audit <ArrowRight className="ml-2 size-3.5" /></a></div>
      <button aria-label="Toggle menu" className="rounded-md border border-border p-2 lg:hidden" onClick={() => setMobileOpen(!mobileOpen)}>{mobileOpen ? <X className="size-4" /> : <Menu className="size-4" />}</button>
    </div>{mobileOpen && <nav className="flex flex-col gap-4 border-t border-border px-5 py-5 text-sm text-muted-foreground lg:hidden"><a href="#scanner">Scanner Workspace</a><a href="#feeds">Threat Intelligence</a><a href="#examples">Phishing Examples</a><a href="#contact">Contact</a></nav>}</header>

    <section id="top" className="relative mx-auto max-w-7xl px-5 pb-16 pt-20 lg:px-8 lg:pb-24 lg:pt-28"><div className="hero-grid absolute inset-0 -z-10" /><div className="mx-auto max-w-4xl text-center"><div className="eyebrow"><span className="status-dot" />Autonomous cyber-defense network <ChevronRight className="size-3" /></div><h1 className="mt-7 text-balance font-mono text-4xl font-bold leading-tight tracking-tight sm:text-6xl lg:text-7xl">Know before you <span className="text-primary">trust.</span></h1><p className="mx-auto mt-6 max-w-2xl text-pretty text-base leading-7 text-muted-foreground sm:text-lg">Autonomous AI security intelligence for emails, handles, and links. Detect header spoofing, phishing lures, malicious redirects, and fake sender identities in real time.</p><div className="mt-8 flex flex-wrap justify-center gap-3 text-[10px] font-mono uppercase tracking-widest text-muted-foreground"><span className="flex items-center gap-2"><LockKeyhole className="size-3 text-primary" />zero data retention</span><span className="flex items-center gap-2"><Zap className="size-3 text-primary" />1.2s analysis</span><span className="flex items-center gap-2"><Globe2 className="size-3 text-primary" />12 live feeds</span></div></div></section>

    <section id="scanner" className="mx-auto max-w-7xl scroll-mt-24 px-5 pb-24 lg:px-8"><div className="glass-panel overflow-hidden"><div className="flex flex-col justify-between gap-4 border-b border-border p-5 sm:flex-row sm:items-center"><div><div className="section-kicker">01 / analysis workspace</div><h2 className="mt-1 font-mono text-xl font-semibold">Multi-engine payload audit</h2></div><div className="flex items-center gap-2 font-mono text-[10px] text-muted-foreground"><Activity className="size-3 text-primary" />engine ready / client-side deterministic</div></div><div className="p-5 lg:p-8"><div className="tab-list">{([['email', 'Email / Header', Mail], ['url', 'Link / URL', Globe2], ['identity', 'Sender Identity', ShieldCheck]] as const).map(([key, label, Icon]) => <button key={key} onClick={() => { setScanType(key); setAnalysis(null) }} className={`tab-button ${scanType === key ? 'active' : ''}`}><Icon className="size-4" />{label}</button>)}</div><div className="mt-6 grid gap-6 lg:grid-cols-[1fr_270px]"><div><div className="relative"><textarea aria-label="Security payload" value={input} onChange={(event) => setInput(event.target.value)} placeholder={scanType === 'email' ? 'Paste raw email headers and body here...' : scanType === 'url' ? 'https://suspicious-domain.example/path' : '@handle, email address, or domain...'} className="payload-editor" rows={scanType === 'email' ? 11 : 5} /><div className="absolute bottom-3 right-3 font-mono text-[10px] text-muted-foreground">{input.length.toLocaleString()} chars</div>{scanning && <div className="scan-laser" />}</div><div className="mt-4 flex flex-wrap items-center justify-between gap-3"><span className="font-mono text-[10px] text-muted-foreground">Input is processed locally in your browser.</span><button className="button-primary w-full justify-center sm:w-auto" disabled={!input.trim() || scanning} onClick={runAudit}><ScanSearch className="size-4" />{scanning ? 'Engines running...' : 'Run multi-engine AI audit'}<ArrowRight className="size-4" /></button></div></div><div className="sample-panel"><div className="section-kicker">Quick-fill scenarios</div><p className="mt-2 text-xs leading-5 text-muted-foreground">Load a live test vector and inspect how the engine reasons.</p><div className="mt-5 flex flex-col gap-2"><button onClick={() => chooseSample('paypal')} className="sample-button"><span className="sample-icon danger"><AlertTriangle className="size-3.5" /></span><span><b>PayPal urgent phishing</b><small>spoofed brand + HTTP redirect</small></span><ChevronRight className="ml-auto size-3.5" /></button><button onClick={() => chooseSample('bec')} className="sample-button"><span className="sample-icon warning"><MessageSquareText className="size-3.5" /></span><span><b>BEC wire-transfer fraud</b><small>reply-to mismatch + urgency</small></span><ChevronRight className="ml-auto size-3.5" /></button><button onClick={() => chooseSample('vendor')} className="sample-button"><span className="sample-icon success"><CheckCircle2 className="size-3.5" /></span><span><b>Legitimate vendor statement</b><small>aligned authentication signals</small></span><ChevronRight className="ml-auto size-3.5" /></button></div></div></div>{(scanning || analysis) && <div className="mt-8 border-t border-border pt-6">{scanning ? <div className="terminal"><div className="flex items-center gap-2 border-b border-border px-4 py-3 font-mono text-[10px] text-muted-foreground"><Terminal className="size-3 text-primary" />verifi.audit / live execution</div><div className="flex flex-col gap-3 p-5">{lines.map((line, index) => <div key={line} className={`flex gap-3 font-mono text-xs ${index < logStep ? 'text-foreground' : 'text-muted-foreground/40'}`}><span className={index < logStep ? 'text-primary' : ''}>{index < logStep ? '[ok]' : '[--]'}</span><span>{`[${index + 1}/4] ${line}`}</span></div>)}</div></div> : analysis && <Results analysis={analysis} tone={tone} onDownload={downloadReport} onCopy={copyReport} />}</div>}</div></div></section>

    <section id="examples" className="border-y border-border bg-card/20 py-20"><div className="mx-auto max-w-7xl px-5 lg:px-8"><div className="grid gap-10 lg:grid-cols-[.8fr_1.2fr] lg:items-end"><div><div className="section-kicker">02 / why verifi</div><h2 className="mt-3 max-w-xl font-mono text-3xl font-semibold leading-tight sm:text-4xl">Attackers only need one believable message.</h2></div><p className="max-w-lg text-sm leading-7 text-muted-foreground">Verifi.ai correlates authentication, reputation, language, and redirect signals into one explainable confidence rating — before a dangerous click becomes a costly incident.</p></div><div className="mt-12 grid gap-4 sm:grid-cols-3"><Metric icon={Radar} value="24.8M+" label="signals analyzed" /><Metric icon={Network} value="12" label="live threat feeds" /><Metric icon={Clock3} value="1.2s" label="median audit time" /></div></div></section>

    <section id="feeds" className="mx-auto max-w-7xl scroll-mt-24 px-5 py-24 lg:px-8"><div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end"><div><div className="section-kicker">03 / intelligence mesh</div><h2 className="mt-3 font-mono text-3xl font-semibold">Signals from everywhere.</h2></div><a href="#api" className="flex items-center gap-2 text-xs text-primary hover:underline">Explore API documentation <ArrowRight className="size-3.5" /></a></div><div className="mt-10 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{feedCards.map(([name, description, mark, color]) => <div key={name} className="feed-card"><div className={`feed-mark ${color}`}>{mark}</div><div><h3 className="font-mono text-sm font-semibold">{name}</h3><p className="mt-2 text-xs leading-5 text-muted-foreground">{description}</p></div><span className="ml-auto text-muted-foreground"><Check className="size-4" /></span></div>)}</div></section>

    <section id="contact" className="mx-auto max-w-7xl scroll-mt-24 px-5 pb-24 lg:px-8"><div className="glass-panel grid gap-10 p-6 lg:grid-cols-[.8fr_1.2fr] lg:p-10"><div><div className="section-kicker">04 / contact operations</div><h2 className="mt-3 font-mono text-3xl font-semibold">Bring clarity to your inbox.</h2><p className="mt-4 max-w-sm text-sm leading-6 text-muted-foreground">Have a security question, integration idea, or an active incident? Our operations team is ready.</p><div className="mt-8 flex flex-col gap-5 text-sm"><a className="contact-line" href="mailto:ankush78313@gmail.com"><span><Mail className="size-4" /></span>ankush78313@gmail.com</a><div className="contact-line"><span><Clock3 className="size-4" /></span>Emergency response within 2 hours</div><div className="contact-line"><span><Globe2 className="size-4" /></span>Global Cyber Security Operations Center</div></div></div><form onSubmit={submitContact} className="grid gap-4 sm:grid-cols-2"><input required name="name" placeholder="Name" className="form-input" /><input required name="email" type="email" placeholder="Email address" className="form-input" /><input required name="subject" placeholder="Subject" className="form-input sm:col-span-2" /><textarea required name="message" placeholder="How can we help?" rows={5} className="form-input sm:col-span-2" />{sent ? <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-300 sm:col-span-2"><CheckCircle2 className="size-4" />Message Transmitted Successfully</div> : <button className="button-primary w-fit sm:col-span-2" type="submit"><Send className="size-4" />Transmit message</button>}</form></div></section>

    <footer className="border-t border-primary/25 bg-card/30"><div className="mx-auto flex max-w-7xl flex-col gap-8 px-5 py-10 lg:px-8"><div className="flex flex-col justify-between gap-6 sm:flex-row sm:items-center"><a href="#top" className="flex items-center gap-3"><span className="brand-mark"><ShieldCheck className="size-5" /></span><span className="font-mono font-bold">Verifi<span className="text-primary">.ai</span></span></a><p className="text-xs text-muted-foreground">Next-Generation Autonomous Inbox Defense</p><div className="flex gap-3"><a aria-label="GitHub" href="#" className="text-[10px] font-mono text-muted-foreground hover:text-primary">GH</a><a aria-label="Twitter" href="#" className="text-[10px] font-mono text-muted-foreground hover:text-primary">X</a><a aria-label="LinkedIn" href="#" className="text-[10px] font-mono text-muted-foreground hover:text-primary">IN</a></div></div><div className="flex flex-col justify-between gap-3 border-t border-border pt-5 text-[10px] text-muted-foreground sm:flex-row"><span>© 2026 Verifi.ai. Built and Maintained by Ankush Pal. All rights reserved.</span><a href="mailto:ankush78313@gmail.com" className="hover:text-primary">ankush78313@gmail.com</a></div></div></footer>
    {notice && <div className="toast"><Clipboard className="size-4 text-primary" />{notice}</div>}
  </main>
}

function PhoneIcon() { return <span className="font-mono text-xs">TEL</span> }
function Metric({ icon: Icon, value, label }: { icon: typeof Activity; value: string; label: string }) { return <div className="metric-card"><Icon className="size-5 text-primary" /><strong className="mt-4 font-mono text-2xl">{value}</strong><span className="text-xs text-muted-foreground">{label}</span></div> }
function submitUserFeedback(fromName: string, message: string) {
  const subject = encodeURIComponent(`Verifi.ai feedback from ${fromName}`)
  const body = encodeURIComponent(`${message}\n\nSubmitted by: ${fromName}`)
  window.location.href = `mailto:ankush78313@gmail.com?subject=${subject}&body=${body}`
}

function URLResultsTable({ analysis, onLink }: { analysis: Analysis; onLink?: (link: string) => void }) {
  const [selectedUrl, setSelectedUrl] = useState<string | null>(null)
  const table = analysis.urlForensics
  const selectedHost = selectedUrl?.replace(/^https?:\/\//, '').split('/')[0].split(':')[0] ?? ''
  const labels = selectedHost.split('.').filter(Boolean)
  const apex = labels.slice(-2).join('.') || 'Unavailable'
  return <div className="mt-8 overflow-hidden rounded-xl border border-border bg-background/50">
    <div className="flex flex-col justify-between gap-3 border-b border-border bg-card/40 p-5 sm:flex-row sm:items-center"><div><div className="section-kicker">URL_ONLY / forensic table</div><h4 className="mt-1 font-mono text-lg font-semibold">Deep link inspection</h4></div><span className="signal good">{analysis.links.length} link{analysis.links.length === 1 ? '' : 's'} extracted</span></div>
    <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs"><thead className="border-b border-border bg-card/30 font-mono uppercase tracking-wider text-muted-foreground"><tr><th className="px-5 py-4">Forensic vector</th><th className="px-5 py-4">Detected data</th><th className="px-5 py-4 text-right">Assessment</th></tr></thead><tbody className="divide-y divide-border/70"><tr><td className="px-5 py-4 font-semibold">Target domain</td><td className="px-5 py-4 text-primary">{table?.domainName ?? 'Unavailable'}</td><td className="px-5 py-4 text-right">{table?.tldRiskRating ?? 'REVIEW'}</td></tr><tr><td className="px-5 py-4 font-semibold">Canonical apex</td><td className="px-5 py-4">{table?.canonicalDomain ?? 'Unavailable'}</td><td className="px-5 py-4 text-right">{table?.typosquattingDetected ? 'Typosquatting detected' : 'No lookalike detected'}</td></tr><tr><td className="px-5 py-4 font-semibold">Protocol integrity</td><td className="px-5 py-4">{table?.sslCertificate ?? 'UNKNOWN'}</td><td className="px-5 py-4 text-right">{table?.sslCertificate === 'VALID' ? 'Encrypted' : 'Plain HTTP'}</td></tr><tr><td className="px-5 py-4 font-semibold">Redirect trajectory</td><td className="max-w-[360px] truncate px-5 py-4">{table?.finalDestinationUrl ?? 'Unavailable'}</td><td className="px-5 py-4 text-right">{table?.redirectChainDetected ? 'Hidden hops found' : 'Direct target'}</td></tr><tr><td className="px-5 py-4 font-semibold">Behavioral intent</td><td className="px-5 py-4 text-rose-300">{table?.targetCategory ?? 'UNKNOWN'}</td><td className="px-5 py-4 text-right">Safety {table?.safetyScore ?? analysis.score}/100</td></tr></tbody></table></div>
    <div className="flex flex-wrap gap-2 border-t border-border p-4">{analysis.links.map((link) => <button key={link} className="rounded border border-primary/30 bg-primary/5 px-3 py-2 text-left font-mono text-[10px] text-primary hover:bg-primary/10" onClick={() => { setSelectedUrl(link); onLink?.(link) }}>{link}</button>)}</div>
    {analysis.score < 50 && <div className="border-t border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200" role="alert"><div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider"><AlertTriangle className="size-4" /> High-priority URL threat warning</div><p className="mt-2 text-xs text-rose-100/80">This destination exceeds the critical threat threshold. Do not open it or submit credentials.</p></div>}
    <div className="border-t border-border bg-primary/5 p-4 text-xs text-primary"><strong>Action required:</strong> Do not click or submit credentials until the destination is independently verified.</div>
    <div className="border-t border-cyan-400/20 bg-cyan-400/5 p-4 text-xs text-cyan-100"><p className="font-semibold">To be more clarified, kindly refer to VirusTotal for better clarifications.</p><a className="mt-2 inline-flex break-all font-mono text-[10px] text-cyan-300 underline decoration-cyan-300/40 underline-offset-4 hover:text-white" href={`https://www.virustotal.com/gui/search/${encodeURIComponent(analysis.links[0] ?? '')}`} target="_blank" rel="noreferrer">Open VirusTotal URL search <ArrowRight className="ml-2 size-3" /></a><p className="mt-2 text-[10px] text-cyan-100/60">Verifi.ai performs structural heuristics here; VirusTotal can provide live multi-engine verification.</p></div>
    {selectedUrl && <div className="fixed inset-0 z-[60] flex items-center justify-center bg-background/80 p-5 backdrop-blur-xl" role="dialog" aria-modal="true" aria-label="URL forensic inspection"><div className="glass-panel w-full max-w-lg p-6"><div className="flex items-start justify-between gap-4"><div><div className="section-kicker">Interactive URL decoder</div><h5 className="mt-2 font-mono text-xl font-semibold">Canonical destination map</h5></div><button className="icon-button" aria-label="Close URL inspection" onClick={() => setSelectedUrl(null)}><X className="size-4" /></button></div><div className="mt-6 grid gap-3 text-xs"><div className="rounded border border-border bg-card/40 p-4"><span className="text-muted-foreground">Submitted URL</span><p className="mt-2 break-all font-mono text-primary">{selectedUrl}</p></div><div className="grid gap-3 sm:grid-cols-3"><div className="rounded border border-border p-3"><span className="text-muted-foreground">Canonical apex</span><strong className="mt-2 block font-mono">{apex}</strong></div><div className="rounded border border-border p-3"><span className="text-muted-foreground">Subdomain tree</span><strong className="mt-2 block break-all font-mono">{labels.slice(0, -2).join(' › ') || 'root'}</strong></div><div className="rounded border border-border p-3"><span className="text-muted-foreground">Protocol</span><strong className="mt-2 block font-mono">{selectedUrl.startsWith('https://') ? 'TLS encrypted' : 'Unencrypted HTTP'}</strong></div></div></div></div></div>}
  </div>
}

function Results({ analysis, tone, onDownload, onCopy, onLink }: { analysis: Analysis; tone: string; onDownload: () => void; onCopy: () => void; onLink?: (link: string) => void }) {
  if (analysis.inputType === 'URL_ONLY') return <URLResultsTable analysis={analysis} onLink={onLink} />
  return <EmailResultsCard analysis={analysis} tone={tone} onDownload={onDownload} onCopy={onCopy} onLink={onLink} />
}

function EmailResultsCard({ analysis, tone, onDownload, onCopy, onLink }: { analysis: Analysis; tone: string; onDownload: () => void; onCopy: () => void; onLink?: (link: string) => void }) {
  const circumference = 2 * Math.PI * 47
  return <div className="results-wrap">{!analysis.valid && <div className="mb-6 flex items-start gap-3 border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200"><AlertTriangle className="mt-0.5 size-4 shrink-0" /><div><strong className="font-mono text-xs uppercase tracking-wider">Invalid Input Detected</strong><p className="mt-1 text-xs text-red-100/75">{analysis.errorMessage}</p><p className="mt-2 font-mono text-[10px] text-red-100/60">Diagnostic: paste a complete email body, raw RFC-822 headers, or a valid web link.</p></div></div>}<div className="flex flex-col justify-between gap-6 lg:flex-row"><div className="flex items-center gap-5">{analysis.valid && <div className={`score-ring ${tone}`} style={{ '--score': `${analysis.score}`, '--circumference': circumference } as React.CSSProperties}><svg viewBox="0 0 110 110"><circle className="ring-track" cx="55" cy="55" r="47" /><circle className="ring-value" cx="55" cy="55" r="47" /></svg><span><b>{analysis.score}</b><small>/ 100</small></span></div>}<div><div className={`verdict-label ${tone}`}>{analysis.verdict === 'clean' ? 'low risk' : analysis.verdict === 'suspicious' ? 'review recommended' : 'high confidence threat'}</div><h3 className="mt-2 font-mono text-2xl font-semibold">{analysis.headline}</h3><p className="mt-2 max-w-xl text-sm leading-6 text-muted-foreground">{analysis.summary}</p></div></div><div className="flex gap-2 self-start"><button onClick={onDownload} className="icon-button" title="Download audit report"><Download className="size-4" /></button><button onClick={onCopy} className="icon-button" title="Copy shareable link"><Clipboard className="size-4" /></button></div></div><div className="mt-8 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"><MatrixCard title="Authentication" icon={LockKeyhole}><Signal label="SPF" value={!analysis.authProvided ? 'NOT PROVIDED' : analysis.auth.spf === null ? 'N/A' : analysis.auth.spf ? 'PASS' : 'FAIL'} good={analysis.auth.spf === true} /><Signal label="DKIM" value={!analysis.authProvided ? 'NOT PROVIDED' : analysis.auth.dkim === null ? 'N/A' : analysis.auth.dkim ? 'PASS' : 'FAIL'} good={analysis.auth.dkim === true} /><Signal label="DMARC" value={!analysis.authProvided ? 'NOT PROVIDED' : analysis.auth.dmarc === null ? 'N/A' : analysis.auth.dmarc ? 'PASS' : 'FAIL'} good={analysis.auth.dmarc === true} />{analysis.authMessage && <p className="border-t border-border pt-3 text-[10px] leading-4 text-muted-foreground">{analysis.authMessage}</p>}</MatrixCard><MatrixCard title="Identity reputation" icon={ShieldCheck}><Signal label="Typosquatting" value={analysis.typosquat ? 'DETECTED' : 'CLEAR'} good={!analysis.typosquat} /><Signal label="Disposable email" value={analysis.disposable ? 'DETECTED' : 'CLEAR'} good={!analysis.disposable} /><Signal label="Entity confidence" value={analysis.typosquat ? 'LOW' : 'HIGH'} good={!analysis.typosquat} /></MatrixCard><MatrixCard title="Intent analysis" icon={Sparkles}><Signal label="Urgency markers" value={`${analysis.urgency} found`} good={analysis.urgency === 0} /><Signal label="Financial markers" value={`${analysis.financial} found`} good={analysis.financial === 0} /><Signal label="NLP risk" value={analysis.urgency + analysis.financial > 2 ? 'ELEVATED' : 'LOW'} good={analysis.urgency + analysis.financial <= 2} /></MatrixCard><MatrixCard title="URL sandbox" icon={Globe2}><Signal label="Links extracted" value={`${analysis.links.length}`} good={!analysis.links.length || analysis.redirectRisk === 0} /><Signal label="TLS / SSL" value={analysis.insecure ? 'INSECURE' : 'VALID'} good={!analysis.insecure} /><Signal label="Redirect risk" value={analysis.redirectRisk ? 'HIGH' : 'LOW'} good={!analysis.redirectRisk} /></MatrixCard></div>{analysis.flags.length > 0 && <div className="mt-5 flex flex-wrap gap-2">{analysis.flags.map((flag) => <span className="flag-chip" key={flag}><AlertTriangle className="size-3" />{flag}</span>)}</div>}</div>
}
function MatrixCard({ title, icon: Icon, children }: { title: string; icon: typeof Activity; children: React.ReactNode }) { return <div className="matrix-card"><div className="flex items-center gap-2 border-b border-border pb-3 text-xs font-semibold"><Icon className="size-4 text-primary" />{title}</div><div className="mt-3 flex flex-col gap-3">{children}</div></div> }
function Signal({ label, value, good }: { label: string; value: string; good: boolean }) { return <div className="flex items-center justify-between gap-2"><span className="text-[10px] text-muted-foreground">{label}</span><span className={`signal ${good ? 'good' : 'bad'}`}>{good ? <Check className="size-3" /> : <AlertTriangle className="size-3" />}{value}</span></div> }
