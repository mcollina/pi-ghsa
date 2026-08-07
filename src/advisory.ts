export interface AdvisoryReference {
  ghsaId: string;
  owner?: string;
  repo?: string;
  endpoint: string;
  source: string;
  key: string;
}

export interface GitHubAdvisory {
  ghsa_id: string;
  cve_id?: string | null;
  html_url?: string;
  summary?: string;
  description?: string;
  severity?: string;
  state?: string;
  created_at?: string | null;
  updated_at?: string | null;
  published_at?: string | null;
  closed_at?: string | null;
  withdrawn_at?: string | null;
  cvss?: Cvss;
  cvss_severities?: {
    cvss_v3?: Cvss;
    cvss_v4?: Cvss;
  };
  cwes?: Array<{ cwe_id?: string; name?: string }>;
  cwe_ids?: string[];
  vulnerabilities?: Vulnerability[];
  references?: Array<{ url?: string }>;
  credits?: Array<{ login?: string; type?: string }>;
  private_fork?: {
    full_name?: string;
    html_url?: string;
    ssh_url?: string;
    clone_url?: string;
    default_branch?: string;
  } | null;
}

interface Cvss {
  score?: number | null;
  vector_string?: string | null;
}

interface Vulnerability {
  package?: {
    ecosystem?: string;
    name?: string;
  };
  vulnerable_version_range?: string;
  patched_versions?: string;
  vulnerable_functions?: string[];
}

const GHSA_ID_PATTERN = "GHSA-[23456789CFGHJMPQRVWXY]{4}-[23456789CFGHJMPQRVWXY]{4}-[23456789CFGHJMPQRVWXY]{4}";
const GHSA_ID = new RegExp(`^${GHSA_ID_PATTERN}$`, "i");
const GHSA_ID_GLOBAL = new RegExp(GHSA_ID_PATTERN, "gi");
const ADVISORY_URL_GLOBAL = new RegExp(
  `https://(?:www\\.)?github\\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories/${GHSA_ID_PATTERN}`,
  "gi",
);
const API_URL_GLOBAL = new RegExp(
  `https://api\\.github\\.com/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security-advisories/${GHSA_ID_PATTERN}`,
  "gi",
);

function canonicalGhsaId(value: string): string {
  if (!GHSA_ID.test(value)) {
    throw new Error(`Invalid GHSA identifier: ${value}`);
  }
  return value.toUpperCase();
}

function repositoryReference(owner: string, repo: string, ghsaId: string, source: string): AdvisoryReference {
  const canonicalId = canonicalGhsaId(ghsaId);
  const endpoint = `repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/security-advisories/${canonicalId}`;
  return {
    ghsaId: canonicalId,
    owner,
    repo,
    endpoint,
    source,
    key: `${owner.toLowerCase()}/${repo.toLowerCase()}#${canonicalId}`,
  };
}

function publicReference(ghsaId: string, source: string): AdvisoryReference {
  const canonicalId = canonicalGhsaId(ghsaId);
  return {
    ghsaId: canonicalId,
    endpoint: `advisories/${canonicalId}`,
    source,
    key: canonicalId,
  };
}

function trimReference(value: string): string {
  return value.trim().replace(/^[<([{"']+/, "").replace(/[>\])},.;"']+$/, "");
}

export function parseAdvisoryReference(input: string): AdvisoryReference {
  const source = trimReference(input);
  if (!source) {
    throw new Error("A GitHub advisory URL, repository-qualified GHSA, or GHSA identifier is required");
  }

  if (GHSA_ID.test(source)) {
    return publicReference(source, source);
  }

  const shorthand = source.match(
    new RegExp(`^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:#|/security/advisories/)(${GHSA_ID_PATTERN})$`, "i"),
  );
  if (shorthand) {
    return repositoryReference(shorthand[1]!, shorthand[2]!, shorthand[3]!, source);
  }

  let url: URL;
  try {
    url = new URL(source);
  } catch {
    throw new Error(`Unsupported advisory reference: ${source}`);
  }

  const segments = url.pathname.split("/").filter(Boolean);
  if ((url.hostname === "github.com" || url.hostname === "www.github.com") && segments.length === 5) {
    const [owner, repo, security, advisories, ghsaId] = segments;
    if (security === "security" && advisories === "advisories" && owner && repo && ghsaId) {
      return repositoryReference(owner, repo, ghsaId, source);
    }
  }

  if (url.hostname === "api.github.com" && segments.length === 5) {
    const [repos, owner, repo, securityAdvisories, ghsaId] = segments;
    if (repos === "repos" && securityAdvisories === "security-advisories" && owner && repo && ghsaId) {
      return repositoryReference(owner, repo, ghsaId, source);
    }
  }

  throw new Error(`Unsupported GitHub advisory URL: ${source}`);
}

export function findAdvisoryReferences(text: string): AdvisoryReference[] {
  const references: AdvisoryReference[] = [];
  const repositoryIds = new Set<string>();

  for (const pattern of [ADVISORY_URL_GLOBAL, API_URL_GLOBAL]) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      const reference = parseAdvisoryReference(match[0]);
      references.push(reference);
      repositoryIds.add(reference.ghsaId);
    }
  }

  GHSA_ID_GLOBAL.lastIndex = 0;
  for (const match of text.matchAll(GHSA_ID_GLOBAL)) {
    const ghsaId = canonicalGhsaId(match[0]);
    if (!repositoryIds.has(ghsaId)) {
      references.push(publicReference(ghsaId, match[0]));
    }
  }

  const seen = new Set<string>();
  return references.filter((reference) => {
    if (seen.has(reference.key)) return false;
    seen.add(reference.key);
    return true;
  });
}

export function parseAdvisoryResponse(json: string): GitHubAdvisory {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw new Error("GitHub returned invalid JSON");
  }

  if (!value || typeof value !== "object") {
    throw new Error("GitHub returned an invalid advisory payload");
  }

  const advisory = value as Partial<GitHubAdvisory>;
  if (typeof advisory.ghsa_id !== "string" || !GHSA_ID.test(advisory.ghsa_id)) {
    throw new Error("GitHub response does not contain a valid ghsa_id");
  }

  return advisory as GitHubAdvisory;
}

function sanitizeText(value: string): string {
  return value
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, "");
}

function bullet(label: string, value: string | number | null | undefined): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  return `- **${label}:** ${value}`;
}

function formatCvss(advisory: GitHubAdvisory): string | undefined {
  const candidates = [
    ["CVSS v4", advisory.cvss_severities?.cvss_v4],
    ["CVSS v3", advisory.cvss_severities?.cvss_v3],
    ["CVSS", advisory.cvss],
  ] as const;

  for (const [label, cvss] of candidates) {
    if (cvss?.score !== undefined && cvss.score !== null) {
      return `${label} ${cvss.score}${cvss.vector_string ? ` (${cvss.vector_string})` : ""}`;
    }
  }
  return undefined;
}

function formatVulnerability(vulnerability: Vulnerability): string {
  const packageName = vulnerability.package?.name ?? "unknown package";
  const ecosystem = vulnerability.package?.ecosystem ? ` (${vulnerability.package.ecosystem})` : "";
  const lines = [`- **${packageName}**${ecosystem}`];
  if (vulnerability.vulnerable_version_range) {
    lines.push(`  - Vulnerable: ${vulnerability.vulnerable_version_range}`);
  }
  lines.push(`  - Patched: ${vulnerability.patched_versions || "not specified"}`);
  if (vulnerability.vulnerable_functions?.length) {
    lines.push(`  - Functions: ${vulnerability.vulnerable_functions.join(", ")}`);
  }
  return lines.join("\n");
}

export function formatAdvisoryContext(advisory: GitHubAdvisory, reference: AdvisoryReference): string {
  const repository = reference.owner && reference.repo ? `${reference.owner}/${reference.repo}` : undefined;
  const metadata = [
    bullet("GHSA", advisory.ghsa_id.toUpperCase()),
    bullet("Repository", repository),
    bullet("State", advisory.state),
    bullet("Severity", advisory.severity),
    bullet("CVE", advisory.cve_id),
    bullet("CVSS", formatCvss(advisory)),
    bullet("Created", advisory.created_at),
    bullet("Updated", advisory.updated_at),
    bullet("Published", advisory.published_at),
    bullet("Source", advisory.html_url ?? reference.source),
  ].filter((line): line is string => Boolean(line));

  const cwes = advisory.cwes?.length
    ? advisory.cwes.map((cwe) => `${cwe.cwe_id ?? "CWE"}${cwe.name ? ` (${cwe.name})` : ""}`).join(", ")
    : advisory.cwe_ids?.join(", ");
  if (cwes) metadata.push(bullet("Weaknesses", cwes)!);

  const sections = [`# GitHub security advisory: ${advisory.summary || advisory.ghsa_id}`, metadata.join("\n")];

  if (advisory.vulnerabilities?.length) {
    sections.push(`## Affected packages\n\n${advisory.vulnerabilities.map(formatVulnerability).join("\n")}`);
  }

  if (advisory.private_fork?.full_name) {
    const fork = advisory.private_fork;
    const forkLines = [
      bullet("Repository", fork.full_name),
      bullet("Web", fork.html_url),
      bullet("SSH", fork.ssh_url),
      bullet("Clone", fork.clone_url),
      bullet("Default branch", fork.default_branch),
    ].filter((line): line is string => Boolean(line));
    sections.push(`## Private fork\n\n${forkLines.join("\n")}`);
  }

  sections.push(`## Advisory details\n\n${advisory.description?.trim() || "No description supplied."}`);

  const references = advisory.references?.map((item) => item.url).filter((url): url is string => Boolean(url));
  if (references?.length) {
    sections.push(`## References\n\n${references.map((url) => `- ${url}`).join("\n")}`);
  }

  if (advisory.credits?.length) {
    const credits = advisory.credits
      .filter((credit) => credit.login)
      .map((credit) => `- @${credit.login}${credit.type ? ` — ${credit.type}` : ""}`);
    if (credits.length) sections.push(`## Credits\n\n${credits.join("\n")}`);
  }

  return sanitizeText(`${sections.join("\n\n")}\n`);
}
