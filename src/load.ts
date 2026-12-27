import { readdir } from "node:fs/promises";
import { basename, join } from "node:path";
import { phraseWords, polarTokens } from "./rank.ts";
import { type Corpus, type PlaybookFile, SERVED_STATUS, STATUSES, type Status } from "./types.ts";

const REQUIRED = ["playbook", "title", "platforms", "scenarios", "criteria", "steps", "actions"];
const MAX_CONTRADICTED_BY = 12;

// Lifecycle is validated per record, not trusted: loadCorpus filters on status,
// so a missing or typo'd status would silently unserve the record. Fail loud instead.
function assertLifecycle(
  kind: string,
  item: { id?: unknown; status?: unknown },
  path: string,
): void {
  if (typeof item.id !== "string" || item.id.length === 0) {
    throw new Error(`invalid ${kind} in ${basename(path)}: missing id`);
  }
  if (typeof item.status !== "string" || !STATUSES.has(item.status)) {
    throw new Error(
      `invalid ${kind} ${item.id} in ${basename(path)}: status must be one of ` +
        `${[...STATUSES].join("/")} — got ${JSON.stringify(item.status ?? null)}`,
    );
  }
}

export async function loadPlaybook(path: string): Promise<PlaybookFile> {
  const file = Bun.file(path);
  if (!(await file.exists())) throw new Error(`playbook file not found: ${path}`);
  return parsePlaybook(await file.text(), path);
}

/** The checks loadPlaybook applies, on text not yet written — promote verifies its output with it. */
export function parsePlaybook(text: string, path: string): PlaybookFile {
  const parsed = Bun.YAML.parse(text) as Record<string, unknown>;
  if (parsed === null || typeof parsed !== "object") {
    throw new Error(`invalid playbook file (not a mapping): ${path}`);
  }
  const missing = REQUIRED.filter((k) => parsed[k] === undefined);
  if (missing.length > 0) {
    throw new Error(`invalid playbook ${basename(path)}: missing keys ${missing.join(", ")}`);
  }
  const pb = parsed as unknown as PlaybookFile;
  for (const s of pb.scenarios) {
    assertLifecycle("scenario", s, path);
    assertContradictedBy(s, path);
  }
  for (const c of pb.criteria) assertLifecycle("criterion", c, path);
  // window and contradicted_by were added after migration; absent means "not authored", not "invalid".
  pb.scenarios = pb.scenarios.map((s) => ({
    ...s,
    window: s.window ?? null,
    contradicted_by: s.contradicted_by ?? [],
  }));
  return pb;
}

// Checked against what the ranker will match, not the raw text: a bare string would be iterated
// per character, and polarTokens drops short words and stopwords and folds a negator into the
// next word, so "C2" would never fire and "AD recon" would quietly fire on any "recon".
function assertContradictedBy(s: { id: string; contradicted_by?: unknown }, path: string): void {
  const v = s.contradicted_by;
  if (v === undefined || v === null) return;
  const intact = (p: unknown) => {
    if (typeof p !== "string") return false;
    // Word for word, not a count: "C2 lateral/movement" drops C2 and splits the slash, and the
    // two errors cancel out in a length comparison.
    const words = phraseWords(p);
    const kept = polarTokens(p);
    return words.length > 0 && kept.length === words.length && kept.every((t, i) => t === words[i]);
  };
  // Each distinct phrase is matched on every ir_classify call; the cap bounds that per scenario.
  if (Array.isArray(v) && v.length > MAX_CONTRADICTED_BY) {
    throw new Error(
      `invalid scenario ${s.id} in ${basename(path)}: contradicted_by holds at most ` +
        `${MAX_CONTRADICTED_BY} phrases — got ${v.length}`,
    );
  }
  if (!Array.isArray(v) || !v.every(intact)) {
    throw new Error(
      `invalid scenario ${s.id} in ${basename(path)}: contradicted_by must be a list of phrases ` +
        "whose every word is a content word of 3+ characters, not a stopword or a negation",
    );
  }
}

/**
 * Default is served-only. A caller that wants drafts or retired records must ask
 * for them by name — the fail-safe direction is that a draft never reaches an analyst.
 */
export async function loadCorpus(
  dir: string,
  include: Status[] = [SERVED_STATUS],
): Promise<Corpus> {
  // Top level only: criteria/_inbox/ is a subdirectory and must never be served.
  const names = (await readdir(dir)).filter((n) => n.endsWith(".yaml")).sort();
  if (names.length === 0)
    throw new Error(`no playbook YAML files in ${dir} — run 'bun run migrate'`);

  const keep = new Set<Status>(include);
  const corpus: Corpus = { playbooks: [], scenarios: [], criteria: [], steps: [], actions: [] };

  for (const name of names) {
    const pb = await loadPlaybook(join(dir, name));
    const scenarios = pb.scenarios.filter((s) => keep.has(s.status));
    const criteria = pb.criteria.filter((c) => keep.has(c.status));

    corpus.playbooks.push({
      slug: pb.playbook,
      title: pb.title,
      scenario_count: scenarios.length,
      platforms: pb.platforms,
    });
    for (const s of scenarios) corpus.scenarios.push({ ...s, playbook: pb.playbook });
    for (const c of criteria) corpus.criteria.push({ ...c, playbook: pb.playbook });
    for (const s of pb.steps) corpus.steps.push({ ...s, playbook: pb.playbook });
    for (const a of pb.actions) corpus.actions.push({ ...a, playbook: pb.playbook });
  }

  // Hand-edited ids collide silently otherwise: the vector lookup would serve one of the two.
  const seen = new Set<string>();
  for (const c of corpus.criteria) {
    if (seen.has(c.id)) throw new Error(`duplicate criterion id across corpus: ${c.id}`);
    seen.add(c.id);
  }
  return corpus;
}
