export interface AssetInput { name: string; asset_type: string; environment?: string; criticality?: string; exposure?: string; owner_team?: string; tags?: string[]; members?: string[] }

/** One CSV record per line; quoted fields may hold commas, quotes ("") and line breaks. */
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const row = rows[rows.length - 1];
    if (quoted) {
      if (c !== '"') row[row.length - 1] += c;
      else if (text[i + 1] === '"') { row[row.length - 1] += '"'; i++; }
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ",") row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[row.length - 1] += c;
  }
  const [head, ...body] = rows.filter((r) => r.some((v) => v.trim()));
  return (body ?? []).map((r) => Object.fromEntries(head.map((h, i) => [h.trim().replace(/^\uFEFF/, "").toLowerCase(), (r[i] ?? "").trim()])));
}

const LISTS = ["tags", "members"];
const FIELDS = ["name", "asset_type", "environment", "criticality", "exposure", "owner_team", ...LISTS];

export function readAssets(text: string, isJson: boolean): AssetInput[] {
  let rows: unknown;
  if (isJson) {
    try { rows = JSON.parse(text); } catch { throw new Error("This is not valid JSON."); }
    if (rows && typeof rows === "object" && !Array.isArray(rows)) rows = (rows as { assets?: unknown }).assets;
  } else rows = parseCsv(text);
  if (!Array.isArray(rows) || !rows.length) throw new Error("No assets found in this file.");
  if (rows.length > 500) throw new Error("Import up to 500 assets at a time.");
  return rows.map((r: Record<string, unknown>, i) => {
    if (!r?.name || !r.asset_type) throw new Error(`Row ${i + 1} needs a name and an asset_type.`);
    return Object.fromEntries(FIELDS.filter((f) => r[f] !== undefined && r[f] !== "").map((f) => [f, LISTS.includes(f) && typeof r[f] === "string" ? (r[f] as string).split(";").map((t) => t.trim()).filter(Boolean) : r[f]])) as unknown as AssetInput;
  });
}
