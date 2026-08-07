import assert from "node:assert/strict";
import test from "node:test";

import {
  findAdvisoryReferences,
  formatAdvisoryContext,
  parseAdvisoryReference,
  parseAdvisoryResponse,
  type GitHubAdvisory,
} from "../src/advisory.ts";

const GHSA = "GHSA-2345-6789-cfgh";
const URL = `https://github.com/acme/widgets/security/advisories/${GHSA}`;

test("parses repository security-advisory URLs", () => {
  const reference = parseAdvisoryReference(`${URL}.`);

  assert.deepEqual(reference, {
    ghsaId: GHSA.toUpperCase(),
    owner: "acme",
    repo: "widgets",
    endpoint: `repos/acme/widgets/security-advisories/${GHSA.toUpperCase()}`,
    source: URL,
    key: `acme/widgets#${GHSA.toUpperCase()}`,
  });
});

test("parses API URLs and repository shorthand", () => {
  const api = parseAdvisoryReference(
    `https://api.github.com/repos/acme/widgets/security-advisories/${GHSA}`,
  );
  const shorthand = parseAdvisoryReference(`acme/widgets#${GHSA}`);

  assert.equal(api.endpoint, shorthand.endpoint);
  assert.equal(api.key, shorthand.key);
});

test("uses the public endpoint for an unqualified GHSA", () => {
  const reference = parseAdvisoryReference(GHSA.toLowerCase());

  assert.equal(reference.endpoint, `advisories/${GHSA.toUpperCase()}`);
  assert.equal(reference.owner, undefined);
});

test("rejects unrelated URLs and malformed identifiers", () => {
  assert.throws(() => parseAdvisoryReference("https://example.com/GHSA-2345-6789-cfgh"), /Unsupported/);
  assert.throws(() => parseAdvisoryReference("GHSA-nope"), /Unsupported/);
});

test("finds repository URLs and standalone identifiers without duplicating URL identifiers", () => {
  const references = findAdvisoryReferences(
    `Fix ${URL}, compare GHSA-3456-789c-fghj, then revisit ${URL}.`,
  );

  assert.equal(references.length, 2);
  assert.equal(references[0]?.key, `acme/widgets#${GHSA.toUpperCase()}`);
  assert.equal(references[1]?.key, "GHSA-3456-789C-FGHJ");
});

test("validates GitHub advisory JSON", () => {
  assert.equal(parseAdvisoryResponse(JSON.stringify({ ghsa_id: GHSA })).ghsa_id, GHSA);
  assert.throws(() => parseAdvisoryResponse("{"), /invalid JSON/);
  assert.throws(() => parseAdvisoryResponse(JSON.stringify({ message: "Not Found" })), /valid ghsa_id/);
});

test("formats the fields needed for security triage and fixing", () => {
  const advisory: GitHubAdvisory = {
    ghsa_id: GHSA,
    summary: "Example advisory",
    description: "### Impact\r\n\r\nExample impact.\u001b]8;;https://evil.example\u0007",
    severity: "high",
    state: "draft",
    cve_id: null,
    updated_at: "2026-08-06T16:58:32Z",
    cvss_severities: {
      cvss_v3: {
        score: 7.5,
        vector_string: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      },
    },
    cwes: [{ cwe_id: "CWE-459", name: "Incomplete Cleanup" }],
    vulnerabilities: [
      {
        package: { ecosystem: "npm", name: "@acme/widgets" },
        vulnerable_version_range: ">= 3.0.0",
        patched_versions: "",
      },
    ],
    private_fork: {
      full_name: "acme/widgets-security-fork",
      ssh_url: "git@github.com:acme/widgets-security-fork.git",
      default_branch: "main",
    },
    credits: [{ login: "reporter", type: "reporter" }],
  };
  const output = formatAdvisoryContext(advisory, parseAdvisoryReference(URL));

  assert.match(output, /Repository:\*\* acme\/widgets/);
  assert.match(output, /CVSS v3 7\.5/);
  assert.match(output, /CWE-459 \(Incomplete Cleanup\)/);
  assert.match(output, /@acme\/widgets/);
  assert.match(output, /Patched: not specified/);
  assert.match(output, /## Private fork/);
  assert.match(output, /Example impact/);
  assert.doesNotMatch(output, /\u001b|\u0007|\r/);
  assert.match(output, /@reporter — reporter/);
});
