// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10, contrat 43 : événements et rendu des notifications.
// - Un événement porte des données STRUCTURÉES (NotifyData), jamais un texte
//   libre déjà mis en forme : le rendu est fait ici, en français ou en
//   anglais selon le destinataire.
// - Toute chaîne venue d'un dépôt, d'un outil ou de l'IA est une donnée
//   hostile (CLAUDE.md § 3.5) : une seule ligne, caractères de contrôle
//   retirés (aucun en-tête de courriel injecté par CRLF), mentions « @… » et
//   « #… » neutralisées, URL hors console et hors références CWE, CVE et OSV
//   rendues inertes, bornée. Le HTML du courriel est entièrement échappé.
// - Un lien renvoie toujours à la console (chemin relatif validé).
// Aucune dépendance : le module est aussi chargé seul par tests/b41-notify.sh.

export const NOTIFY_EVENTS = [
  'scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict',
  'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
  'finding.malicious', 'exception.requested', 'exception.expiring',
  'module.vulnerable', 'feed.stale', 'appliance.alert',
  'remediation.opened', 'report.monthly',
  // 1.0 (socle, migration 025) : sauvegarde globale en échec (C), compte
  // verrouillé après des échecs de connexion répétés (A).
  'backup.failed', 'login.failed',
  // 1.1.4 : vue consolidée de la semaine (problèmes ouverts, CSV joint au courriel).
  'findings.weekly',
  // 1.1 : mise à jour d'un module en échec (version précédente gardée ou retour arrière).
  'module.update-failed',
  // 1.3.2 (W13) : avis à haut risque (exploité, exploit outillé, MAL-) qui touche un projet.
  'veille.alert',
  // 1.3.6 (W18) : résumé de veille hebdomadaire (faits sans IA, résumé IA joint).
  'veille.weekly',
  // 1.6.2 (T2) : écart relevé par la surveillance d'une application en ligne.
  'online.changed',
] as const
export type NotifyEvent = (typeof NOTIFY_EVENTS)[number]

export type NotifyRole = 'viewer' | 'operator' | 'admin'
const ROLE_RANK: Record<NotifyRole, number> = { viewer: 10, operator: 20, admin: 30 }

/**
 * Rôle minimal du destinataire d'un abonnement personnel : il ne reçoit que
 * ce que son rôle lui permet de voir dans la console. Les demandes
 * d'exception et l'état de l'appliance sont réservés aux administrateurs.
 */
export const EVENT_MIN_ROLE: Record<NotifyEvent, NotifyRole> = {
  'scan.failed': 'viewer',
  'scan.summary': 'viewer',
  'gate.blocked': 'viewer',
  'release.verdict': 'viewer',
  'deploy.failed': 'viewer',
  'secret.new': 'viewer',
  'secret.unrevoked': 'viewer',
  'finding.kev': 'viewer',
  'finding.malicious': 'viewer',
  'exception.requested': 'admin',
  'exception.expiring': 'operator',
  'module.vulnerable': 'admin',
  'feed.stale': 'admin',
  'appliance.alert': 'admin',
  'remediation.opened': 'viewer',
  'report.monthly': 'viewer',
  'backup.failed': 'admin',
  'login.failed': 'admin',
  'findings.weekly': 'viewer',
  'module.update-failed': 'admin',
  'veille.alert': 'viewer',
  'veille.weekly': 'viewer',
  'online.changed': 'viewer',
}

export function roleAllows(role: string, event: NotifyEvent): boolean {
  const r = ROLE_RANK[role as NotifyRole]
  return r !== undefined && r >= ROLE_RANK[EVENT_MIN_ROLE[event]]
}

/** Événements en rafale : regroupés par fenêtre de 10 minutes (un message par groupe). */
export const BURST_EVENTS: ReadonlySet<NotifyEvent> = new Set<NotifyEvent>([
  'secret.new', 'finding.kev', 'finding.malicious', 'scan.failed', 'gate.blocked',
  'exception.requested', 'secret.unrevoked', 'remediation.opened', 'module.vulnerable',
  'login.failed', 'veille.alert',
])
export const BURST_WINDOW_MS = 10 * 60_000
/** 1.3.2 (W13) : rafales regroupées tous projets confondus (un avis qui touche 40 projets : un message). */
export const CROSS_PROJECT_BURST: ReadonlySet<NotifyEvent> = new Set<NotifyEvent>(['veille.alert'])

/**
 * 1.3.2 (W17) : événements qui portent leur public (comptes concernés) ; seuls
 * eux acceptent un abonnement personnel de portée « mine ».
 */
export const AUDIENCE_EVENTS: ReadonlySet<NotifyEvent> = new Set<NotifyEvent>(['veille.alert'])

/**
 * Texte IA joint au moment de l'envoi, par événement : le résumé de
 * l'analyse (I5) ou, pour une analyse en échec, son diagnostic (I15) ;
 * 1.3.6 (W18) : le résumé de veille de la semaine.
 */
export type AiNoteTask = 'summarize-scan' | 'diagnose-scan' | 'summarize-veille'
export const AI_NOTE_TASK: Partial<Record<NotifyEvent, AiNoteTask>> = {
  'scan.summary': 'summarize-scan',
  'gate.blocked': 'summarize-scan',
  'scan.failed': 'diagnose-scan',
  'veille.weekly': 'summarize-veille',
}
/** Sujet de la tâche IA d'un texte joint : l'analyse, ou le résumé de veille (W18). */
export const AI_NOTE_SUBJECT: Record<AiNoteTask, 'scan' | 'digest'> = {
  'summarize-scan': 'scan',
  'diagnose-scan': 'scan',
  'summarize-veille': 'digest',
}
/** Identifiant du sujet du texte IA joint à un événement (analyse ou résumé de veille). */
export function noteSubjectId(d: NotifyData | null | undefined): string | undefined {
  return d?.scan?.id ?? d?.digest?.id
}

/**
 * Cause d'un échec d'analyse, déduite sans IA des états des modules (G12) :
 * le code est porté par les faits (« cause ») et traduit au rendu.
 */
export const FAILURE_CAUSES = ['memory', 'timeout', 'image', 'invalid-input', 'invalid-output', 'tool-error', 'infrastructure', 'unknown'] as const
export type FailureCause = (typeof FAILURE_CAUSES)[number]

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

export interface NotifyItem {
  kind: string
  id?: string
  label: string
  severity?: string
  detail?: string
}

/** Données structurées d'un événement (contrat 43). */
export interface NotifyData {
  title?: string
  project?: { id: string, slug: string, name: string }
  scan?: { id: string, number: number, ref?: string, status?: string, verdict?: string | null }
  /** 1.3.6 (W18) : résumé de veille de la semaine (sujet du texte IA joint). */
  digest?: { id: string }
  facts?: Record<string, string | number | boolean | null>
  items?: NotifyItem[]
  /** Chemin de la console (« /scans/… »), jamais une adresse externe. */
  link?: string
}

/** Texte IA joint au moment de l'envoi (I5, I20) : marqué « proposé par IA ». */
export interface AiNote {
  text: string
  model: string
  digest: string | null
}

export interface RenderContext {
  locale: 'fr' | 'en'
  consoleUrl: string | null
  /** Texte IA par sujet (scan.id, ou digest.id pour W18) : résumé (I5), diagnostic (I15) ou résumé de veille, selon AI_NOTE_TASK. */
  ai?: Record<string, AiNote>
}

// ---- nettoyage du texte -------------------------------------------------------------------

const ZWSP = '\u200B'
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]/g
const REFERENCE_LINK_RES: RegExp[] = [
  /^https:\/\/cwe\.mitre\.org\/data\/definitions\/\d{1,6}\.html$/,
  /^https:\/\/www\.cve\.org\/CVERecord\?id=CVE-\d{4}-\d{4,7}$/,
  /^https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-\d{4}-\d{4,7}$/,
  /^https:\/\/osv\.dev\/vulnerability\/[A-Za-z0-9][A-Za-z0-9._:-]{1,120}$/,
]

function origin(url: string | null): string | null {
  if (!url) return null
  try {
    const u = new URL(url)
    return u.protocol === 'https:' && !u.username && !u.password ? u.origin : null
  }
  catch {
    return null
  }
}

/** URL laissée telle quelle : console (même origine, HTTPS) ou référence CWE, CVE, OSV. */
export function linkAllowed(url: string, consoleUrl: string | null): boolean {
  if (REFERENCE_LINK_RES.some(re => re.test(url))) return true
  const o = origin(consoleUrl)
  return !!o && (url === o || url.startsWith(`${o}/`)) && !/[@\s]/.test(url.slice(o.length))
}

function defang(url: string): string {
  return url.replace(/^([a-z][a-z0-9+.-]*):/i, '$1[:]').replace(/\./g, '[.]')
}

/**
 * Texte libre rendu sûr pour un courriel ou un webhook : une ligne, aucun
 * caractère de contrôle (CR, LF, tabulation, bidirectionnel), URL inertes
 * sauf console et références, mentions et références neutralisées, borné.
 */
export function cleanText(value: unknown, max: number, consoleUrl: string | null = null): string {
  let s = (typeof value === 'string' ? value : value === null || value === undefined ? '' : String(value))
    .replace(/[\r\n\t\u2028\u2029]+/g, ' ').replace(CONTROL_RE, '').replace(/ {2,}/g, ' ').trim()
  s = s.replace(/\b([a-z][a-z0-9+.-]{1,15}):(\/\/)?[^\s<>"']*/gi, m => (/^(https?|ftps?|file|javascript|data|mailto|vbscript|tel|ssh|git):/i.test(m) && !linkAllowed(m, consoleUrl) ? defang(m) : m))
  s = s.replace(/\bwww\.(?=[A-Za-z0-9-]+\.)/gi, `www${ZWSP}.`)
  s = s.replace(/(^|[^\w])([@#!~])(?=[\w.-])/g, (_m, pre: string, sym: string) => `${pre}${sym}${ZWSP}`)
  if (s.length > max) s = `${s.slice(0, Math.max(0, max - 1))}…`
  return s
}

/** Échappement HTML complet (texte et attributs). */
export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
}

const PATH_RE = /^\/[A-Za-z0-9/_.~%=&?-]{0,400}$/

/** Adresse absolue d'un chemin de la console, ou null (chemin invalide ou console inconnue). */
export function consoleLink(path: string | undefined, consoleUrl: string | null): string | null {
  const o = origin(consoleUrl)
  if (!o || !path || !PATH_RE.test(path) || path.startsWith('//') || path.includes('..')) return null
  return `${o}${path}`
}

// ---- libellés ---------------------------------------------------------------------------

type Labels = { subject: string, intro: string }
const EVENT_LABELS: Record<'fr' | 'en', Record<NotifyEvent, Labels>> = {
  fr: {
    'scan.failed': { subject: 'Analyse en échec', intro: 'Une analyse n\'a pas pu aller au bout.' },
    'scan.summary': { subject: 'Analyse terminée', intro: 'Une analyse est terminée.' },
    'gate.blocked': { subject: 'Quality gate bloquant', intro: 'Le quality gate bloque ou n\'est pas concluant.' },
    'release.verdict': { subject: 'Verdict de release', intro: 'Le verdict d\'une release est rendu.' },
    'deploy.failed': { subject: 'Déploiement en échec', intro: 'Le déploiement déclenché après un verdict favorable a échoué.' },
    'secret.new': { subject: 'Nouveau secret trouvé', intro: 'Un secret a été trouvé dans le code. Sa valeur n\'est jamais conservée : révoquez-le.' },
    'secret.unrevoked': { subject: 'Secret toujours à révoquer', intro: 'Un secret trouvé n\'est pas encore marqué révoqué.' },
    'finding.kev': { subject: 'Vulnérabilité exploitée activement', intro: 'Une dépendance est touchée par une vulnérabilité du catalogue KEV.' },
    'finding.malicious': { subject: 'Paquet malveillant', intro: 'Une dépendance est un paquet malveillant connu (avis MAL-). La release est bloquée.' },
    'exception.requested': { subject: 'Exception à approuver', intro: 'Une exception attend la décision d\'un administrateur.' },
    'exception.expiring': { subject: 'Exception bientôt échue', intro: 'Une exception approuvée arrive à échéance ; échue, elle redevient bloquante.' },
    'module.vulnerable': { subject: 'Module vulnérable', intro: 'Un composant de l\'appliance est vulnérable.' },
    'feed.stale': { subject: 'Base trop ancienne', intro: 'Une base de vulnérabilités n\'est plus à jour.' },
    'appliance.alert': { subject: 'Alerte de l\'appliance', intro: 'L\'appliance signale une alerte de santé.' },
    'remediation.opened': { subject: 'PR de remédiation ouverte', intro: 'Une PR de remédiation a été ouverte. Elle n\'est jamais fusionnée par l\'appliance.' },
    'report.monthly': { subject: 'Rapport mensuel', intro: 'Le rapport mensuel est prêt.' },
    'backup.failed': { subject: 'Sauvegarde en échec', intro: 'Une sauvegarde de l\'appliance a échoué : la dernière sauvegarde réussie vieillit.' },
    'login.failed': { subject: 'Compte verrouillé', intro: 'Un compte est verrouillé après des échecs de connexion répétés.' },
    'findings.weekly': { subject: 'Vue consolidée de la semaine', intro: 'Problèmes de sécurité à corriger, un par ligne avec les outils qui le confirment. Le fichier CSV est joint au courriel.' },
    'module.update-failed': { subject: 'Mise à jour de module en échec', intro: 'La mise à jour d\'un module a échoué ou a été différée : la version précédente est gardée (retour arrière automatique si besoin).' },
    'veille.alert': { subject: 'Alerte de veille', intro: 'Un avis à haut risque touche un projet : vulnérabilité exploitée, exploit outillé publié ou paquet malveillant. Un ticket et une PR de montée de version suivent quand ils sont possibles.' },
    'veille.weekly': { subject: 'Résumé de veille de la semaine', intro: 'Ce que la veille a vu la semaine dernière pour nos projets, calculé sans IA ; le résumé rédigé, s’il est joint, est proposé par IA.' },
    'online.changed': { subject: 'Changement sur une application en ligne', intro: 'La surveillance a trouvé du nouveau sur une application en ligne, ou n\'arrive plus à l\'atteindre.' },
  },
  en: {
    'scan.failed': { subject: 'Scan failed', intro: 'A scan could not complete.' },
    'scan.summary': { subject: 'Scan finished', intro: 'A scan has finished.' },
    'gate.blocked': { subject: 'Quality gate blocking', intro: 'The quality gate blocks or is inconclusive.' },
    'release.verdict': { subject: 'Release verdict', intro: 'A release verdict has been issued.' },
    'deploy.failed': { subject: 'Deployment failed', intro: 'The deployment triggered after a passing verdict failed.' },
    'secret.new': { subject: 'New secret found', intro: 'A secret was found in the code. Its value is never kept: revoke it.' },
    'secret.unrevoked': { subject: 'Secret still to revoke', intro: 'A secret found earlier is not marked as revoked yet.' },
    'finding.kev': { subject: 'Actively exploited vulnerability', intro: 'A dependency is affected by a vulnerability from the KEV catalog.' },
    'finding.malicious': { subject: 'Malicious package', intro: 'A dependency is a known malicious package (MAL- advisory). The release is blocked.' },
    'exception.requested': { subject: 'Exception to approve', intro: 'An exception awaits an administrator\'s decision.' },
    'exception.expiring': { subject: 'Exception about to expire', intro: 'An approved exception is about to expire; once expired it blocks again.' },
    'module.vulnerable': { subject: 'Vulnerable module', intro: 'A component of the appliance is vulnerable.' },
    'feed.stale': { subject: 'Feed too old', intro: 'A vulnerability feed is out of date.' },
    'appliance.alert': { subject: 'Appliance alert', intro: 'The appliance reports a health alert.' },
    'remediation.opened': { subject: 'Remediation PR opened', intro: 'A remediation PR was opened. The appliance never merges it.' },
    'report.monthly': { subject: 'Monthly report', intro: 'The monthly report is ready.' },
    'backup.failed': { subject: 'Backup failed', intro: 'An appliance backup failed: the last successful backup is getting older.' },
    'login.failed': { subject: 'Account locked', intro: 'An account is locked after repeated failed sign-ins.' },
    'findings.weekly': { subject: 'Weekly consolidated view', intro: 'Security problems to fix, one per line with the tools that confirm it. The CSV file is attached to the email.' },
    'module.update-failed': { subject: 'Module update failed', intro: 'A module update failed or was postponed: the previous version is kept (automatic rollback when needed).' },
    'veille.alert': { subject: 'Vulnerability watch alert', intro: 'A high-risk advisory affects a project: exploited vulnerability, weaponized exploit published or malicious package. A ticket and an upgrade PR follow when possible.' },
    'veille.weekly': { subject: 'Weekly vulnerability watch summary', intro: 'What the vulnerability watch saw last week for our projects, computed without AI; the written summary, when attached, is proposed by AI.' },
    'online.changed': { subject: 'Change on an online application', intro: 'Monitoring found something new on an online application, or can no longer reach it.' },
  },
}

const WORDS = {
  fr: {
    project: 'Projet', scan: 'Analyse', ref: 'Référence', verdict: 'Verdict', status: 'État', open: 'Ouvrir dans la console',
    ai: 'Résumé proposé par IA', aiDiagnosis: 'Diagnostic proposé par IA', aiNote: 'proposé par IA, à vérifier', more: 'autres éléments dans la console', events: 'événements',
    verdicts: { passed: 'favorable', failed: 'défavorable', inconclusive: 'non concluant' } as Record<string, string>,
    footer: 'Message envoyé par l\'appliance Scanoria. Gérez vos abonnements depuis votre compte dans la console.',
  },
  en: {
    project: 'Project', scan: 'Scan', ref: 'Reference', verdict: 'Verdict', status: 'Status', open: 'Open in the console',
    ai: 'Summary proposed by AI', aiDiagnosis: 'Diagnosis proposed by AI', aiNote: 'proposed by AI, to be checked', more: 'more items in the console', events: 'events',
    verdicts: { passed: 'passed', failed: 'failed', inconclusive: 'inconclusive' } as Record<string, string>,
    footer: 'Message sent by the Scanoria appliance. Manage your subscriptions from your account in the console.',
  },
}

/** Cause d'un échec, en clair : une ligne par cause, les deux langues côte à côte. */
const CAUSE_LABELS: Record<FailureCause, { fr: string, en: string }> = {
  'memory': { fr: 'mémoire insuffisante : le module a dépassé la mémoire qui lui est allouée', en: 'out of memory: the module exceeded the memory it is given' },
  'timeout': { fr: 'délai dépassé : le module n\'a pas fini dans le temps qui lui est accordé', en: 'time limit exceeded: the module did not finish in the time it is given' },
  'image': { fr: 'image du module absente : le module doit être réinstallé ou mis à jour', en: 'module image missing: the module must be reinstalled or updated' },
  'invalid-input': { fr: 'entrée refusée par l\'outil (dépôt, archive ou référence)', en: 'input refused by the tool (repository, archive or reference)' },
  'invalid-output': { fr: 'sortie de l\'outil illisible ou non conforme', en: 'tool output unreadable or invalid' },
  'tool-error': { fr: 'l\'outil s\'est arrêté en erreur', en: 'the tool stopped with an error' },
  'infrastructure': { fr: 'incident de l\'appliance (conteneur, disque ou réseau interne)', en: 'appliance incident (container, disk or internal network)' },
  'unknown': { fr: 'inconnue, voir le journal de l\'analyse', en: 'unknown, see the scan log' },
}

/** Libellés des faits connus ; les autres s'affichent par leur clé. */
const FACT_LABELS: Record<string, { fr: string, en: string }> = {
  cause: { fr: 'Cause', en: 'Cause' },
  failed_modules: { fr: 'Modules en échec', en: 'Failed modules' },
  error: { fr: 'Code d\'erreur', en: 'Error code' },
  error_class: { fr: 'Classe d\'erreur', en: 'Error class' },
  week: { fr: 'Semaine', en: 'Week' },
  open: { fr: 'Problèmes à corriger', en: 'Problems to fix' },
  open_critical: { fr: 'Dont critiques', en: 'Of which critical' },
  open_high: { fr: 'Dont élevés', en: 'Of which high' },
  new_this_week: { fr: 'Nouveaux cette semaine', en: 'New this week' },
  truncated: { fr: 'Liste partielle (plus de 20 000 problèmes)', en: 'Partial list (more than 20,000 problems)' },
  advisory: { fr: 'Avis', en: 'Advisory' },
  aliases: { fr: 'Alias', en: 'Aliases' },
  reasons: { fr: 'Raison', en: 'Reason' },
  maturity: { fr: 'Maturité d\'exploitation (0 à 3)', en: 'Exploit maturity (0 to 3)' },
  threat: { fr: 'Indice de menace', en: 'Threat index' },
  // 1.3.6 (W18) : résumé de veille de la semaine.
  advisories_new: { fr: 'Avis apparus dans nos projets', en: 'Advisories new to our projects' },
  advisories_new_high_risk: { fr: 'Dont à haut risque', en: 'Of which high risk' },
  projects_touched: { fr: 'Projets touchés', en: 'Projects affected' },
  alerts: { fr: 'Alertes immédiates', en: 'Immediate alerts' },
  fixed: { fr: 'Résultats de dépendance corrigés', en: 'Dependency findings fixed' },
  open_high_risk: { fr: 'Avis à haut risque encore ouverts', en: 'High-risk advisories still open' },
  withdrawn: { fr: 'Avis retirés', en: 'Withdrawn advisories' },
  stale_sources: { fr: 'Bases de veille trop anciennes', en: 'Watch databases too old' },
  // 1.6.2 (T2) : surveillance d'une application en ligne.
  application: { fr: 'Application', en: 'Application' },
  online_new: { fr: 'Résultats apparus', en: 'New findings' },
  online_gone: { fr: 'Résultats disparus', en: 'Findings gone' },
  online_access: { fr: 'Accès perdu', en: 'Access lost' },
  // 1.6.17 (T10) : faille exploitée visible sur l'application.
  online_exploited: { fr: 'Failles exploitées visibles en ligne', en: 'Exploited vulnerabilities visible online' },
  // 1.6.18 (T9) : version en ligne, avec la release reconnue.
  online_version_refused: { fr: 'Version en ligne non validée', en: 'Online version not approved' },
  online_version_modified: { fr: 'Version en ligne modifiée par rapport à', en: 'Online version modified compared with' },
  online_version_older: { fr: 'Version en ligne revenue à', en: 'Online version back to' },
  // 1.6.11 (T8) : échéance du certificat relevé au dernier test.
  certificate_until: { fr: 'Certificat valable jusqu\'au', en: 'Certificate valid until' },
  certificate_read: { fr: 'Certificat lu le', en: 'Certificate read on' },
  partial: { fr: 'Faits partiels (plus de 5 000 résultats ouverts)', en: 'Partial facts (more than 5,000 open findings)' },
}

/** 1.3.2 (W13) : raisons d'une alerte de veille, traduites au rendu. */
const REASON_LABELS: Record<string, { fr: string, en: string }> = {
  malicious: { fr: 'paquet malveillant (avis MAL-)', en: 'malicious package (MAL- advisory)' },
  exploited: { fr: 'exploitée activement (KEV, KEV de l\'ENISA ou SSVC « active »)', en: 'actively exploited (KEV, ENISA KEV or SSVC "active")' },
  weaponized: { fr: 'exploit outillé publié (Metasploit ou Nuclei)', en: 'weaponized exploit published (Metasploit or Nuclei)' },
}

const MAX_ITEMS_SHOWN = 20

export interface Block {
  heading: string
  lines: string[]
  link: string | null
  ai: AiNote | null
}

function block(event: NotifyEvent, d: NotifyData, ctx: RenderContext): Block {
  const w = WORDS[ctx.locale]
  const c = (v: unknown, max = 300) => cleanText(v, max, ctx.consoleUrl)
  const sep = ctx.locale === 'fr' ? ' : ' : ': '
  const lines: string[] = []
  if (d.project) lines.push(`${w.project}${sep}${c(d.project.name, 100)} (${c(d.project.slug, 64)})`)
  if (d.scan) {
    const parts = [`#${d.scan.number}`]
    if (d.scan.ref) parts.push(c(d.scan.ref, 200))
    if (d.scan.verdict) parts.push(`${w.verdict.toLowerCase()} ${w.verdicts[d.scan.verdict] ?? c(d.scan.verdict, 20)}`)
    else if (d.scan.status) parts.push(c(d.scan.status, 20))
    lines.push(`${w.scan}${sep}${parts.join(' · ')}`)
  }
  for (const [k, v] of Object.entries(d.facts ?? {}).slice(0, 30)) {
    if (!/^[a-z0-9_]{1,40}$/.test(k)) continue
    if (k === 'cause' && typeof v === 'string' && (FAILURE_CAUSES as readonly string[]).includes(v)) {
      lines.push(`${FACT_LABELS.cause![ctx.locale]}${sep}${CAUSE_LABELS[v as FailureCause][ctx.locale]}`)
      continue
    }
    if (k === 'reasons' && typeof v === 'string') {
      const known = v.split(',').map(r => REASON_LABELS[r]?.[ctx.locale]).filter((x): x is string => !!x)
      if (known.length) {
        lines.push(`${FACT_LABELS.reasons![ctx.locale]}${sep}${known.join(ctx.locale === 'fr' ? ' ; ' : '; ')}`)
        continue
      }
    }
    lines.push(`${FACT_LABELS[k]?.[ctx.locale] ?? k.replace(/_/g, ' ')}${sep}${c(v === null ? '—' : v, 200)}`)
  }
  const items = d.items ?? []
  for (const it of items.slice(0, MAX_ITEMS_SHOWN)) {
    const sev = it.severity && (SEVERITIES as readonly string[]).includes(it.severity) ? `[${it.severity}] ` : ''
    lines.push(`- ${sev}${c(it.label, 200)}${it.detail ? ` · ${c(it.detail, 200)}` : ''}`)
  }
  if (items.length > MAX_ITEMS_SHOWN) lines.push(`… ${items.length - MAX_ITEMS_SHOWN} ${w.more}`)
  const subject = noteSubjectId(d)
  const ai = AI_NOTE_TASK[event] && subject ? ctx.ai?.[subject] ?? null : null
  return { heading: d.title ? c(d.title, 200) : '', lines, link: consoleLink(d.link, ctx.consoleUrl), ai }
}

/** Rendu neutre d'un groupe d'envois (canaux natifs et syslog, 1.0, J10) : lignes déjà nettoyées. */
export interface RenderedBlocks {
  subject: string
  intro: string
  open: string
  aiLabel: string
  footer: string
  blocks: Block[]
}

/** Libellé du texte IA joint : diagnostic (I15) pour une analyse en échec, résumé (I5) sinon. */
export function aiLabel(event: NotifyEvent, locale: 'fr' | 'en'): string {
  return AI_NOTE_TASK[event] === 'diagnose-scan' ? WORDS[locale].aiDiagnosis : WORDS[locale].ai
}

export function renderBlocks(event: NotifyEvent, group: NotifyData[], ctx: RenderContext): RenderedBlocks {
  const w = WORDS[ctx.locale]
  const l = EVENT_LABELS[ctx.locale][event]
  return {
    subject: l.subject,
    intro: l.intro,
    open: w.open,
    aiLabel: aiLabel(event, ctx.locale),
    footer: w.footer,
    blocks: group.map(d => block(event, d, ctx)).map(b => ({ ...b, ai: b.ai ? { text: cleanText(b.ai.text, 1500, ctx.consoleUrl), model: cleanText(b.ai.model, 100), digest: b.ai.digest ? cleanText(b.ai.digest, 19) : null } : null })),
  }
}

export interface RenderedEmail {
  subject: string
  text: string
  html: string
  /** Pièces jointes produites par l'appliance (vue consolidée de la semaine : CSV). */
  attachments?: { filename: string, content: string, contentType: string }[]
}

/** Courriel (texte et HTML échappé) d'un groupe d'envois du même événement. */
export function renderEmail(event: NotifyEvent, group: NotifyData[], ctx: RenderContext): RenderedEmail {
  const l = EVENT_LABELS[ctx.locale][event]
  const w = WORDS[ctx.locale]
  const first = group[0] ?? {}
  // Un groupe de plusieurs projets (CROSS_PROJECT_BURST) n'en nomme aucun dans l'objet ; chaque bloc dit le sien.
  const scope = first.project && group.every(d => d.project?.id === first.project!.id) ? ` · ${cleanText(first.project.name, 80)}` : ''
  const count = group.length > 1 ? ` (${group.length} ${w.events})` : ''
  const subject = cleanText(`[Scanoria] ${l.subject}${scope}${count}`, 200)
  const blocks = group.map(d => block(event, d, ctx))
  const text: string[] = [l.intro, '']
  const html: string[] = [`<p>${escapeHtml(l.intro)}</p>`]
  for (const b of blocks) {
    if (b.heading) {
      text.push(b.heading)
      html.push(`<h3 style="margin:16px 0 4px">${escapeHtml(b.heading)}</h3>`)
    }
    text.push(...b.lines)
    html.push(`<ul style="margin:0;padding-left:18px">${b.lines.map(x => `<li>${escapeHtml(x.replace(/^- /, ''))}</li>`).join('')}</ul>`)
    if (b.ai) {
      const aiText = cleanText(b.ai.text, 1500, ctx.consoleUrl)
      const mark = `${aiLabel(event, ctx.locale)} · ${cleanText(b.ai.model, 100)}${b.ai.digest ? ` (${cleanText(b.ai.digest, 19)})` : ''}`
      text.push('', `${mark} :`, aiText)
      html.push(`<blockquote style="border-left:3px solid #8b5cf6;margin:8px 0;padding:4px 10px"><p style="margin:0;font-size:12px;color:#6b21a8">${escapeHtml(mark)}</p><p style="margin:4px 0 0">${escapeHtml(aiText)}</p></blockquote>`)
    }
    if (b.link) {
      text.push(`${w.open}${ctx.locale === 'fr' ? ' : ' : ': '}${b.link}`)
      html.push(`<p><a href="${escapeHtml(b.link)}">${escapeHtml(w.open)}</a></p>`)
    }
    text.push('')
  }
  text.push('--', w.footer)
  html.push(`<hr><p style="font-size:12px;color:#6b7280">${escapeHtml(w.footer)}</p>`)
  return {
    subject,
    text: text.join('\n'),
    html: `<!doctype html><html lang="${ctx.locale}"><body style="font-family:sans-serif;font-size:14px;color:#111827">${html.join('')}</body></html>`,
  }
}

function cleanData(d: NotifyData, ctx: RenderContext, event: NotifyEvent): Record<string, unknown> {
  const c = (v: unknown, max = 300) => cleanText(v, max, ctx.consoleUrl)
  const facts: Record<string, string | number | boolean | null> = {}
  for (const [k, v] of Object.entries(d.facts ?? {}).slice(0, 30)) {
    if (!/^[a-z0-9_]{1,40}$/.test(k)) continue
    facts[k] = typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'boolean' || v === null ? v : c(v, 200)
  }
  const task = AI_NOTE_TASK[event]
  const subject = noteSubjectId(d)
  const ai = task && subject ? ctx.ai?.[subject] : undefined
  const aiOut = ai
    ? { text: cleanText(ai.text, 1500, ctx.consoleUrl), proposed_by_ai: true, model: cleanText(ai.model, 100), model_digest: ai.digest ? cleanText(ai.digest, 80) : null }
    : undefined
  return {
    title: d.title ? c(d.title, 200) : undefined,
    project: d.project ? { id: c(d.project.id, 40), slug: c(d.project.slug, 64), name: c(d.project.name, 100) } : undefined,
    scan: d.scan
      ? { id: c(d.scan.id, 40), number: Math.trunc(Number(d.scan.number) || 0), ref: d.scan.ref ? c(d.scan.ref, 200) : undefined, status: d.scan.status ? c(d.scan.status, 20) : undefined, verdict: d.scan.verdict ? c(d.scan.verdict, 20) : undefined }
      : undefined,
    facts: Object.keys(facts).length ? facts : undefined,
    items: d.items?.length
      ? d.items.slice(0, 50).map(it => ({
          kind: c(it.kind, 40), id: it.id ? c(it.id, 64) : undefined, label: c(it.label, 200),
          severity: it.severity && (SEVERITIES as readonly string[]).includes(it.severity) ? it.severity : undefined,
          detail: it.detail ? c(it.detail, 200) : undefined,
        }))
      : undefined,
    url: consoleLink(d.link, ctx.consoleUrl) ?? undefined,
    ai_summary: task === 'summarize-scan' ? aiOut : undefined,
    ai_diagnosis: task === 'diagnose-scan' ? aiOut : undefined,
  }
}

/** Corps du webhook (avant forme canonique) : schéma versionné, données nettoyées. */
export function webhookPayload(event: NotifyEvent, group: NotifyData[], ctx: RenderContext & { deliveryId: string, timestamp: number }): Record<string, unknown> {
  const l = EVENT_LABELS[ctx.locale][event]
  return {
    schema: 'scanoria-notification/1',
    event,
    delivery: ctx.deliveryId,
    sent_at: new Date(ctx.timestamp * 1000).toISOString(),
    locale: ctx.locale,
    text: l.subject,
    items: group.map(d => cleanData(d, ctx, event)),
  }
}

export function eventSubject(event: NotifyEvent, locale: 'fr' | 'en'): string {
  return EVENT_LABELS[locale][event].subject
}

/** Message d'essai (bouton « envoyer un test ») : aucun contenu d'analyse. */
export function renderTestEmail(locale: 'fr' | 'en'): RenderedEmail {
  const fr = locale === 'fr'
  const subject = fr ? '[Scanoria] Message d\'essai' : '[Scanoria] Test message'
  const body = fr
    ? 'Ce canal de notification fonctionne. Aucune action n\'est attendue.'
    : 'This notification channel works. No action is required.'
  return {
    subject,
    text: `${body}\n\n--\n${WORDS[locale].footer}`,
    html: `<!doctype html><html lang="${locale}"><body style="font-family:sans-serif;font-size:14px"><p>${escapeHtml(body)}</p><hr><p style="font-size:12px;color:#6b7280">${escapeHtml(WORDS[locale].footer)}</p></body></html>`,
  }
}

export const TEST_EVENT = 'notification.test'

export function testWebhookPayload(locale: 'fr' | 'en', deliveryId: string, timestamp: number): Record<string, unknown> {
  return { schema: 'scanoria-notification/1', event: TEST_EVENT, delivery: deliveryId, sent_at: new Date(timestamp * 1000).toISOString(), locale, text: renderTestEmail(locale).subject, items: [] }
}
